package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var restartTargets = []string{"fail2ban.service", "crowdsec.service", "nginx.service", "caddy.service", "warp-svc.service", "wg-quick@warp.service", "axottle-psiphon.service", "axottle-haproxy.service", "remnanode.service", "xray.service", "docker:remnanode", "docker:warp", "docker:nginx", "docker:caddy"}
var systemdInvocation = regexp.MustCompile(`^[a-f0-9]{32}$`)

func (p nativePolicy) validateRestarts() error {
	if err := p.CascadeFirewall.validate(); err != nil {
		return err
	}
	if len(p.RestartServices) == 0 && len(p.SystemdActions) == 0 && p.CascadeFirewall == nil && p.ReceiptDir == "" {
		return nil
	}
	if (len(p.RestartServices) == 0 && len(p.SystemdActions) == 0 && p.CascadeFirewall == nil) || len(p.RestartServices) > len(restartTargets) || !filepath.IsAbs(p.ReceiptDir) {
		return errors.New("a receipt directory and a registered service or firewall operation are required")
	}
	if err := validateActionPolicy(p.SystemdActions); err != nil {
		return err
	}
	info, e := os.Lstat(p.ReceiptDir)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("a private local receipt directory is required")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() {
		return errors.New("receipt directory belongs to another account")
	}
	seen := map[string]bool{}
	for _, s := range p.RestartServices {
		if !slices.Contains(restartTargets, s) || seen[s] {
			return errors.New("unsupported or duplicate restart target")
		}
		seen[s] = true
	}
	return nil
}

type serviceIdentity struct {
	ID     string
	Active bool
}
type restartRecord struct{ Service, Before, After string }

// Both systemd InvocationID and Docker StartedAt are supplied by the supervisor.
// A PID alone can be reused before the task is delivered again.
func serviceInstance(ctx context.Context, s string) (serviceIdentity, error) {
	if container, ok := strings.CutPrefix(s, "docker:"); ok {
		raw, ok := nodeStatusCommand(ctx, "docker", "inspect", "--type", "container", "--format", "{{.State.StartedAt}} {{.State.Running}}", container)
		fields := strings.Fields(raw)
		if !ok || len(fields) != 2 {
			return serviceIdentity{}, errors.New("container identity unavailable")
		}
		if _, e := time.Parse(time.RFC3339Nano, fields[0]); e != nil {
			return serviceIdentity{}, errors.New("invalid container start time")
		}
		return serviceIdentity{fields[0], fields[1] == "true"}, nil
	}
	raw, ok := nodeStatusCommand(ctx, "systemctl", "show", "--property=LoadState,ActiveState,InvocationID", "--", s)
	fields := map[string]string{}
	for line := range strings.SplitSeq(raw, "\n") {
		k, v, found := strings.Cut(line, "=")
		if found {
			fields[k] = v
		}
	}
	id := fields["InvocationID"]
	if !ok || fields["LoadState"] != "loaded" || (id != "" && !systemdInvocation.MatchString(id)) {
		return serviceIdentity{}, errors.New("systemd unit identity unavailable")
	}
	return serviceIdentity{id, fields["ActiveState"] == "active"}, nil
}
func issueRestart(ctx context.Context, s string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if container, ok := strings.CutPrefix(s, "docker:"); ok {
		cmd = exec.CommandContext(ctx, "docker", "restart", "--time", "15", container)
	} else {
		cmd = exec.CommandContext(ctx, "systemctl", "restart", "--", s)
	}
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	cmd.WaitDelay = time.Second
	return cmd.Run()
}
func persistServiceReceipt(dir, path string, record any) error {
	f, e := os.CreateTemp(dir, ".restart-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(record)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

type restartOutcome struct {
	Service string `json:"service"`
	Stdout  string `json:"stdout"`
}

func restartNativeService(ctx context.Context, p nativePolicy, t productionTask, inspect func(context.Context, string) (serviceIdentity, error), restart func(context.Context, string) error) (restartOutcome, error) {
	var args struct {
		Service string `json:"service"`
		Reason  string `json:"reason"`
	}
	d := json.NewDecoder(bytes.NewReader(t.Payload))
	d.DisallowUnknownFields()
	if !nativeTaskID.MatchString(t.ID) || !json.Valid(t.Payload) || d.Decode(&args) != nil || !slices.Contains(p.RestartServices, args.Service) || len(args.Reason) > 256 {
		return restartOutcome{}, errors.New("restart target is not enabled for this registration")
	}
	if e := p.validateRestarts(); e != nil {
		return restartOutcome{}, e
	}
	// A receipt directory belongs to just one registration. Serialize service
	// transitions across workers and retain acknowledgements across process exit.
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return restartOutcome{}, e
	}
	defer lock.Close()
	path := filepath.Join(p.ReceiptDir, "task-"+t.ID+".json")
	data, e := os.ReadFile(path)
	record := restartRecord{Service: args.Service}
	existing := e == nil
	if existing {
		if len(data) > 4096 || json.Unmarshal(data, &record) != nil || record.Service != args.Service {
			return restartOutcome{}, errors.New("restart receipt belongs to a different operation")
		}
		if record.After != "" {
			return restartOutcome{Service: args.Service}, nil
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return restartOutcome{}, e
	}
	current, e := inspect(ctx, args.Service)
	if e != nil {
		return restartOutcome{}, e
	}
	if !existing {
		record.Before = current.ID
		if e = persistServiceReceipt(p.ReceiptDir, path, record); e != nil {
			return restartOutcome{}, e
		}
		// A timed-out restart may still finish. Reconcile against the supervisor
		// before reporting the result; never send a second restart on redelivery.
		_ = restart(ctx, args.Service)
	}
	until, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	for {
		current, e = inspect(until, args.Service)
		if e == nil && current.Active && current.ID != "" && current.ID != record.Before {
			record.After = current.ID
			if e = persistServiceReceipt(p.ReceiptDir, path, record); e != nil {
				return restartOutcome{}, e
			}
			return restartOutcome{Service: args.Service}, nil
		}
		select {
		case <-until.Done():
			return restartOutcome{}, fmt.Errorf("could not confirm a new active instance of %s", args.Service)
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func lockServiceChanges(dir string) (*os.File, error) {
	lock, e := os.OpenFile(filepath.Join(dir, "restart.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}

	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		lock.Close()
		return nil, errors.New("another service transition is in progress")
	}
	return lock, nil
}
