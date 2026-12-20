package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/servicestatus"
)

const serviceFile = "/run/axottle-source-health/services.json"

func systemdStatuses(raw []byte) map[string]productionService {
	status := make(map[string]productionService)
	for _, block := range strings.Split(strings.TrimSpace(string(raw)), "\n\n") {
		p := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if ok {
				p[k] = v
			}
		}
		name := p["Id"]
		if name == "" || p["LoadState"] == "" {
			continue
		}
		s := servicestatus.Service{Name: name, State: p["ActiveState"], SubState: p["SubState"]}
		if p["LoadState"] == "not-found" {
			s.State = "absent"
			s.SubState = ""
		}
		detail := ""
		if p["UnitFileState"] != "" {
			detail = "unit-file=" + p["UnitFileState"]
		}
		status[name] = productionService{Service: s, Detail: detail}
	}
	return status
}

func containerStates(ctx context.Context, socket string) (map[string]string, error) {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("Docker status unavailable")
	}
	var rows []struct {
		Names []string
		State string
	}
	const max = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || len(raw) > max || json.Unmarshal(raw, &rows) != nil || rows == nil {
		return nil, errors.New("invalid Docker inventory")
	}
	states := make(map[string]string)
	for _, r := range rows {
		for _, n := range r.Names {
			states[strings.TrimPrefix(n, "/")] = r.State
		}
	}
	return states, nil
}

func collectServices(ctx context.Context) servicestatus.Report {
	report := servicestatus.Report{CheckedAt: time.Now().UTC()}
	cmdCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	args := append([]string{"show", "--no-pager", "--property=Id,LoadState,ActiveState,SubState", "--"}, servicestatus.Units...)
	cmd := exec.CommandContext(cmdCtx, "systemctl", args...)
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
	raw, _ := cmd.Output() // systemctl can return partial records when a unit does not exist.
	cancel()
	units := systemdStatuses(raw)
	for _, name := range servicestatus.Units {
		s, ok := units[name]
		if !ok {
			s.Service = servicestatus.Service{Name: name, State: "unknown"}
		}
		report.Services = append(report.Services, s.Service)
	}
	dockerCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	states, err := containerStates(dockerCtx, "/var/run/docker.sock")
	for _, name := range servicestatus.Containers {
		s := servicestatus.Service{Name: "docker:" + name, State: "absent"}
		switch sub, ok := states[name]; {
		case err != nil:
			s.State = "unknown"
		case !ok:
		case sub == "running":
			s.State = "active"
			s.SubState = sub
		case sub == "restarting":
			s.State = "activating"
			s.SubState = sub
		case sub == "dead":
			s.State = "failed"
			s.SubState = sub
		case sub == "created" || sub == "paused" || sub == "removing" || sub == "exited":
			s.State = "inactive"
			s.SubState = sub
		default:
			s.State = "unknown"
		}
		report.Services = append(report.Services, s)
	}
	return report
}

func writeServiceReport(ctx context.Context, path string) error {
	r := collectServices(ctx)
	if !r.Valid(time.Now()) {
		return errors.New("invalid service inventory")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".services-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(r); err != nil {
		return err
	}
	if err = f.Chmod(0644); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// The unprivileged agent only forwards fresh reports produced by the systemd timer.
func sendServiceReport(ctx context.Context, s state, last time.Time) time.Time {
	f, err := os.Open(serviceFile)
	if err != nil {
		return last
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(raw) > 8192 {
		return last
	}
	var r servicestatus.Report
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || !r.Valid(time.Now()) || !r.CheckedAt.After(last) {
		return last
	}
	if _, err = post(ctx, s.Panel, "/agent/v1/service-status", s.Key, r, http.StatusNoContent); err != nil {
		return last
	}
	return r.CheckedAt
}
