package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Package names and executables are local constants, never supplied to APT by a task.
var nodePackages = map[string]string{
	"wireguard-tools": "/usr/bin/wg-quick", "certbot": "/usr/bin/certbot", "ufw": "/usr/sbin/ufw", "fail2ban": "/usr/bin/fail2ban-client",
	"crowdsec": "/usr/bin/cscli", "nftables": "/usr/sbin/nft", "iproute2": "/usr/sbin/tc", "docker.io": "/usr/sbin/dockerd", "haproxy": "/usr/sbin/haproxy", "nginx": "/usr/sbin/nginx",
}

type packageState struct {
	Installed bool
	Version   string
}

func installedPackage(ctx context.Context, name string) (packageState, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}\\t${Version}", name)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	b, err := cmd.Output()
	var x *exec.ExitError
	if errors.As(err, &x) && x.ExitCode() == 1 {
		return packageState{}, nil
	}
	if err != nil {
		return packageState{}, fmt.Errorf("could not read package status for %s", name)
	}
	status, ver, _ := strings.Cut(strings.TrimSpace(string(b)), "\t")
	return packageState{Installed: status == "installed", Version: ver}, nil
}

type packageRuntime struct {
	status     func(context.Context, string) (packageState, error)
	executable func(string) bool
	apt        func(context.Context, ...string) error
}

func systemPackages() packageRuntime {
	return packageRuntime{installedPackage, func(p string) bool {
		i, e := os.Stat(p)
		return e == nil && i.Mode().IsRegular() && i.Mode().Perm()&0111 != 0
	}, runNodeAPT}
}

// Keep package manager diagnostics bounded and do not forward repository URLs or credentials.
type aptDiagnostics struct{ tail []byte }

func (w *aptDiagnostics) Write(b []byte) (int, error) {
	const size = 8192
	n := len(b)
	if n >= size {
		w.tail = append(w.tail[:0], b[n-size:]...)
	} else {
		cut := len(w.tail) + n - size
		if cut > 0 {
			w.tail = append(w.tail[:0], w.tail[cut:]...)
		}
		w.tail = append(w.tail, b...)
	}
	return n, nil
}
func runNodeAPT(ctx context.Context, args ...string) error {
	// systemd uses UMask=0077 for the Agent's credentials. Package post-install scripts
	// need the ordinary system umask. Only this fixed child process changes it.
	argv := []string{"-c", `umask 022; exec "$@"`, "axottle-apt", "/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=180", "-o", "Acquire::Retries=3", "-o", "Acquire::http::Timeout=20", "-o", "Acquire::https::Timeout=20", "-o", "Acquire::AllowInsecureRepositories=false", "-o", "APT::Get::AllowUnauthenticated=false", "-o", "Dpkg::Options::=--force-confold"}
	cmd := exec.CommandContext(ctx, "/bin/sh", append(argv, args...)...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "UCF_FORCE_CONFFOLD=1"}
	var w aptDiagnostics
	cmd.Stdout = &w
	cmd.Stderr = &w
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Run(); err != nil {
		out := strings.ToLower(string(w.tail))
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case strings.Contains(out, "unable to locate package") || strings.Contains(out, "no installation candidate"):
			return errors.New("package unavailable in enabled distribution repositories")
		case strings.Contains(out, "could not get lock") || strings.Contains(out, "unable to acquire") || strings.Contains(out, "unable to lock"):
			return errors.New("another package operation holds the APT/dpkg lock")
		case strings.Contains(out, "not signed") || strings.Contains(out, "no_pubkey"):
			return errors.New("distribution package index signature was not accepted")
		case strings.Contains(out, "failed to fetch") || strings.Contains(out, "resolve"):
			return errors.New("distribution package mirror could not be reached")
		default:
			return fmt.Errorf("APT failed (%w); see /var/log/apt/term.log on the node", err)
		}
	}
	return nil
}
func (r packageRuntime) ensure(ctx context.Context, name string) (packageState, bool, error) {
	path, ok := nodePackages[name]
	if !ok {
		return packageState{}, false, errors.New("package is not in the node service catalog")
	}
	state, err := r.status(ctx, name)
	if err != nil {
		return state, false, err
	}
	hasBinary := func() bool { return r.executable(path) || name == "docker.io" && r.executable("/usr/bin/dockerd") }
	if state.Installed && hasBinary() {
		return state, false, nil
	}
	timeout := 5 * time.Minute
	if name == "docker.io" {
		// The initial Docker download can be substantially larger than the
		// security packages. Leave time for Compose and the node image.
		timeout = 9 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err = r.apt(ctx, "update"); err != nil {
		if retryErr := r.apt(ctx, "-o", "Acquire::ForceIPv4=true", "update"); retryErr != nil {
			return state, false, fmt.Errorf("update package index for %s: %w", name, err)
		}
	}
	args := []string{"-y", "--no-install-recommends", "--no-remove"}
	if state.Installed {
		args = append(args, "--reinstall")
	}
	args = append(args, "install", name)
	if err = r.apt(ctx, args...); err != nil {
		return state, false, fmt.Errorf("install %s: %w", name, err)
	}
	state, err = r.status(ctx, name)
	if err != nil {
		return state, false, err
	}
	if !state.Installed || !hasBinary() {
		return state, false, fmt.Errorf("%s installation was not confirmed by dpkg and %s", name, filepath.Base(path))
	}
	return state, true, nil
}
func nodePackageSupport() error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("node package installation requires Linux and root")
	}
	for _, p := range []string{"/usr/bin/dpkg-query", "/usr/bin/apt-get"} {
		if _, e := os.Stat(p); e != nil {
			return errors.New("package installation requires a Debian or Ubuntu node with APT")
		}
	}
	return nil
}

func installSecurityService(ctx context.Context, policy nativePolicy, raw json.RawMessage) (any, error) {
	var p struct {
		Service string `json:"service"`
	}
	if err := strictTask(raw, &p); err != nil {
		return nil, err
	}
	switch p.Service {
	case "ufw", "crowdsec", "fail2ban":
	default:
		return nil, errors.New("choose ufw, crowdsec or fail2ban")
	}
	if !policy.manageNodePackages {
		return nil, errors.New("package installation is disabled for this agent registration")
	}
	if err := nodePackageSupport(); err != nil {
		return nil, err
	}
	if p.Service == "crowdsec" && policy.ReceiptDir != "" {
		lock, e := lockServiceChanges(policy.ReceiptDir)
		if e != nil {
			return nil, e
		}
		defer lock.Close()
		if e = prepareCrowdSec(ctx, policy); e != nil {
			return nil, e
		}
	}
	state, changed, err := systemPackages().ensure(ctx, p.Service)
	if err != nil {
		return nil, err
	}
	active, ok := nodeStatusCommand(ctx, "systemctl", "is-active", "--", p.Service+".service")
	started := ok && strings.TrimSpace(active) == "active"
	if p.Service == "crowdsec" {
		if !started {
			if _, err := runSystemctl(ctx, "start", "--", "crowdsec.service"); err != nil {
				return nil, errors.New("CrowdSec установлен, но не запустился. Проверьте журнал crowdsec.service и занятость 127.0.0.1:8080")
			}
			changed = true
		}
		if err = crowdSecReady(ctx, nodeStatusCommand); err != nil {
			return nil, err
		}
		started = true
	}
	if p.Service == "ufw" {
		status, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "status")
		started = ok && strings.HasPrefix(status, "Status: active")
	}
	return map[string]any{"service": p.Service, "package": p.Service, "package_manager": "apt-get", "installed": true, "started": started, "changed": changed, "checked_at": time.Now().UTC(), "version": state.Version}, nil
}
