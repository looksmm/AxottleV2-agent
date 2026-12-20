package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-agent/internal/remnabackup"
)

type nodeUpdateRequest struct {
	Image        string `json:"image"`
	Project      string `json:"project_dir"`
	ExpectedNode string `json:"expected_remnawave_node_id"`
	ExpectedPort uint16 `json:"expected_port"`
}
type nodeUpdateResult struct {
	Verdict       string `json:"verdict"`
	Mutated       bool   `json:"mutated"`
	RolledBack    bool   `json:"rolled_back"`
	RollbackError string `json:"rollback_error,omitempty"`
	Directory     string `json:"project_dir"`
	Source        string `json:"source_image,omitempty"`
	Target        string `json:"target_image,omitempty"`
	SourceDigest  string `json:"source_digest,omitempty"`
	TargetDigest  string `json:"target_digest,omitempty"`
	Container     string `json:"container_id,omitempty"`
	Port          uint16 `json:"node_port,omitempty"`
	ExpectedNode  string `json:"expected_remnawave_node_id,omitempty"`
	Identity      string `json:"config_fingerprint,omitempty"`
	Preserved     bool   `json:"identity_preserved"`
	Connected     bool   `json:"connectivity_verified"`
	Retained      bool   `json:"snapshot_retained"`
}
type nodeUpdateState struct {
	Task, Before, After, Restored, Phase string
	Result                               nodeUpdateResult
}

var nodeDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func repoDigest(ctx context.Context, image string) (string, error) {
	out, e := nodeDocker(ctx, "image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", image)
	if e != nil {
		return "", e
	}
	for _, v := range strings.Fields(out) {
		_, h, ok := strings.Cut(strings.TrimPrefix(v, "docker.io/"), "remnawave/node@")
		if ok && nodeDigest.MatchString(h) && strings.TrimPrefix(v, "docker.io/") == "remnawave/node@"+h {
			return h, nil
		}
	}
	return "", errors.New("Docker не подтвердил digest официального образа ноды")
}
func nodeIdentity(ctx context.Context, manifest string) (id, digest, identity string, port uint16, err error) {
	format := `{{.Id}} {{.Image}} {{.State.Running}} {{index .Config.Labels "com.docker.compose.project.working_dir"}} {{index .Config.Labels "com.docker.compose.project.config_files"}} {{index .Config.Labels "com.docker.compose.service"}}`
	line, e := nodeDocker(ctx, "inspect", "--format", format, "remnanode")
	if e != nil {
		err = e
		return
	}
	f := strings.Fields(line)
	if len(f) != 6 || len(f[0]) != 64 || !nodeDigest.MatchString(f[1]) || f[2] != "true" || f[3] != nodeProject || f[4] != manifest || f[5] != "remnanode" {
		err = errors.New("контейнер не соответствует действующему Compose-проекту ноды")
		return
	}
	key, p := "", ""
	env, e := nodeDocker(ctx, "inspect", "--format", `{{range .Config.Env}}{{println .}}{{end}}`, "remnanode")
	if e != nil {
		err = e
		return
	}
	for line := range strings.SplitSeq(env, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			switch k {
			case "SECRET_KEY":
				key = v
			case "NODE_PORT":
				p = v
			}
		}
	}
	n, e := strconv.ParseUint(p, 10, 16)
	if e != nil || n == 0 || key == "" {
		err = errors.New("рабочий контейнер не подтвердил свой ключ и порт")
		return
	}
	digest, err = repoDigest(ctx, f[1])
	id = f[0]
	port = uint16(n)
	identity = fmt.Sprintf("%x", sha256.Sum256([]byte(key+"\x00"+p)))
	return
}
func nodePortReady(ctx context.Context, port uint16) bool {
	d := net.Dialer{Timeout: time.Second}
	for _, addr := range []string{"127.0.0.1", "::1"} {
		c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(int(port))))
		if e == nil {
			c.Close()
			return true
		}
	}
	return false
}
func verifyNodeUpdate(ctx context.Context, path string, r *nodeUpdateResult, digest string) error {
	end := time.Now().Add(25 * time.Second)
	for {
		id, actual, fp, port, e := nodeIdentity(ctx, path)
		if e == nil && actual == digest && fp == r.Identity && port == r.Port && nodePortReady(ctx, port) {
			r.Container = id
			r.Preserved = true
			r.Connected = true
			return nil
		}
		if time.Now().After(end) || !warpSleep(ctx, time.Second) {
			return errors.New("контейнер не подтвердил прежний ключ, порт, соединение и ожидаемый образ")
		}
	}
}
func updateRemnaNode(ctx context.Context, p nativePolicy, t productionTask) (nodeUpdateResult, error) {
	var q nodeUpdateRequest
	r := nodeUpdateResult{Verdict: "failed", Directory: nodeProject}
	if e := strictTask(t.Payload, &q); e != nil {
		return r, e
	}
	if !p.nodeServices || p.ReceiptDir == "" || p.agentID == "" || !nativeTaskID.MatchString(t.ID) || q.Project != "" && q.Project != nodeProject || len(q.ExpectedNode) > 128 {
		return r, errors.New("для обновления требуется зарегистрированная нода и её каталог Compose")
	}
	r.Target = q.Image
	r.ExpectedNode = q.ExpectedNode
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return r, e
	}
	defer lock.Close()
	path := filepath.Join(nodeProject, remnaComposeName)
	receipt := filepath.Join(p.ReceiptDir, "remnanode-"+t.ID+".json")
	done, e := readBoundedRegularFile(receipt, 16<<10)
	if e == nil {
		var previous nodeUpdateResult
		if json.Unmarshal(done, &previous) != nil || previous.Target != q.Image || previous.ExpectedNode != q.ExpectedNode || q.ExpectedPort != 0 && q.ExpectedPort != previous.Port {
			return r, errors.New("задание обновления уже использовано")
		}
		// A confirmed result can outlive a crash immediately before journal cleanup.
		journal := filepath.Join(p.ReceiptDir, "remnanode-update.json")
		if bytes, e := readBoundedRegularFile(journal, 32<<10); e == nil {
			var interrupted nodeUpdateState
			if json.Unmarshal(bytes, &interrupted) == nil && interrupted.Task == t.ID {
				if e = os.Remove(journal); e != nil {
					return previous, e
				}
			}
		}
		if previous.Verdict != "updated" {
			return previous, errors.New("обновление откачено")
		}
		return previous, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return r, e
	}
	journal := filepath.Join(p.ReceiptDir, "remnanode-update.json")
	var st nodeUpdateState
	bytes, e := readBoundedRegularFile(journal, 32<<10)
	if e == nil {
		if json.Unmarshal(bytes, &st) != nil || st.Task != t.ID || st.Result.Target != q.Image || st.Result.ExpectedNode != q.ExpectedNode || q.ExpectedPort != 0 && q.ExpectedPort != st.Result.Port {
			return r, errors.New("сначала завершите начатую транзакцию обновления ноды")
		}
		r = st.Result
	} else if errors.Is(e, os.ErrNotExist) {
		source, before, _, e := remnabackup.NodeImage(path, q.Image, false, "")
		if e != nil {
			return r, e
		}
		r.Source = source
		r.Container, r.SourceDigest, r.Identity, r.Port, e = nodeIdentity(ctx, path)
		if e != nil {
			return r, e
		}
		if q.ExpectedPort != 0 && q.ExpectedPort != r.Port || !nodePortReady(ctx, r.Port) {
			return r, errors.New("проверка исходного порта ноды не прошла")
		}
		if _, e = nodeDocker(ctx, "pull", q.Image); e != nil {
			return r, e
		}
		if r.TargetDigest, e = repoDigest(ctx, q.Image); e != nil {
			return r, e
		}
		_, _, after, e := remnabackup.NodeImage(path, "remnawave/node@"+r.TargetDigest, false, "")
		if e != nil {
			return r, e
		}
		_, _, restored, e := remnabackup.NodeImage(path, "remnawave/node@"+r.SourceDigest, false, "")
		if e != nil {
			return r, e
		}
		r.Retained = true
		st = nodeUpdateState{Task: t.ID, Before: before, After: after, Restored: restored, Phase: "apply", Result: r}
		if e = persistServiceReceipt(p.ReceiptDir, journal, st); e != nil {
			return r, e
		}
	} else {
		return r, e
	}
	activate := func(ctx context.Context, target string, original, desired string) error {
		ref := "remnawave/node@" + target
		_, current, _, e := remnabackup.NodeImage(path, ref, false, "")
		if e != nil {
			return e
		}
		if current != desired {
			if current != original {
				return errors.New("Compose изменился вне транзакции")
			}
			if _, _, _, e = remnabackup.NodeImage(path, ref, true, current); e != nil {
				return e
			}
		}
		r.Mutated = true
		_, e = nodeDocker(ctx, "compose", "--project-directory", nodeProject, "-f", path, "up", "-d", "--no-deps", "--pull", "never", "remnanode")
		if e != nil {
			return e
		}
		return verifyNodeUpdate(ctx, path, &r, target)
	}
	var failure error
	if st.Phase == "apply" {
		failure = activate(ctx, r.TargetDigest, st.Before, st.After)
		if failure != nil {
			st.Phase = "rollback"
			st.Result = r
			if e = persistServiceReceipt(p.ReceiptDir, journal, st); e != nil {
				return r, errors.Join(failure, e)
			}
		} else {
			r.Verdict = "updated"
		}
	}
	if st.Phase == "rollback" {
		recovery, done := context.WithTimeout(context.WithoutCancel(ctx), 75*time.Second)
		defer done()
		_, current, _, check := remnabackup.NodeImage(path, "remnawave/node@"+r.SourceDigest, false, "")
		if check == nil && current == st.Before {
			check = verifyNodeUpdate(recovery, path, &r, r.SourceDigest)
		} else if check == nil {
			check = activate(recovery, r.SourceDigest, st.After, st.Restored)
		}
		if check != nil {
			r.RollbackError = check.Error()
			return r, errors.Join(failure, check)
		}
		r.RolledBack = true
		r.Verdict = "rolled_back"
		if failure == nil {
			failure = errors.New("восстановлена предыдущая версия ноды")
		}
	}
	if e = persistServiceReceipt(p.ReceiptDir, receipt, r); e != nil {
		return r, errors.Join(e, failure)
	}
	return r, errors.Join(os.Remove(journal), failure)
}
