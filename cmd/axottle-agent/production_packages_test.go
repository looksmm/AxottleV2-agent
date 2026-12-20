package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestNodePackageInstallVerifiedAndIdempotent(t *testing.T) {
	var installed, executable bool
	var actions [][]string
	r := packageRuntime{
		status:     func(context.Context, string) (packageState, error) { return packageState{installed, "1.0"}, nil },
		executable: func(string) bool { return executable },
		apt: func(_ context.Context, a ...string) error {
			actions = append(actions, slices.Clone(a))
			if slices.Contains(a, "install") {
				installed = true
				executable = true
			}
			return nil
		},
	}
	if _, _, e := r.ensure(t.Context(), "ufw;id"); e == nil || len(actions) != 0 {
		t.Fatal("unapproved package")
	}
	for i := 0; i < 2; i++ {
		s, changed, err := r.ensure(t.Context(), "ufw")
		if err != nil || !s.Installed || changed != (i == 0) {
			t.Fatal(s, changed, err)
		}
	}
	if len(actions) != 2 || !slices.Contains(actions[1], "--no-remove") || actions[1][len(actions[1])-1] != "ufw" {
		t.Fatal(actions)
	}
	executable = false
	if _, changed, err := r.ensure(t.Context(), "ufw"); err != nil || !changed || !slices.Contains(actions[3], "--reinstall") {
		t.Fatal(actions, err)
	}
	r.apt = func(context.Context, ...string) error { return errors.New("apt unavailable") }
	executable = false
	if _, _, err := r.ensure(t.Context(), "ufw"); err == nil {
		t.Fatal("accepted failed installation")
	}
	r.apt = func(context.Context, ...string) error { return nil }
	if _, _, err := r.ensure(t.Context(), "ufw"); err == nil {
		t.Fatal("accepted missing installed executable")
	}
}
func TestServiceInstallRequiresNodeRegistration(t *testing.T) {
	for _, raw := range []string{`{"service":"ufw"}`, `{"service":"crowdsec"}`, `{"service":"fail2ban"}`, `{"service":"nftables"}`, `{"service":"ufw","args":["enable"]}`} {
		r := executeProductionTask(t.Context(), productionTask{ID: "test", Kind: "security_services.install", Payload: []byte(raw)}, nativePolicy{})
		if r.Status != "failed" || strings.Contains(r.Error, "не поддерживается этой версией агента") {
			t.Fatalf("unexpected result: %+v", r)
		}
	}
}
func TestServiceConfigRejectsForeignPaths(t *testing.T) {
	for _, q := range []string{`{"service":"nginx.service","action":"inspect","path":"/etc/shadow"}`, `{"service":"ssh.service","action":"read"}`, `{"service":"nginx.service","action":"read","file":"elsewhere"}`} {
		if _, err := inspectWebConfig(t.Context(), nativePolicy{manageNodePackages: true}, []byte(q)); err == nil {
			t.Fatal("accepted outside managed config", q)
		}
	}
}
func TestMissingWarpIsAnInventoryResult(t *testing.T) {
	o, _ := decodeWarpOptions([]byte("{}"))
	e := warpEnvironment{regular: func(string) bool { return false }, run: func(context.Context, string, ...string) (string, bool) { return "", false }}
	r, err := inspectWarp(t.Context(), o, e)
	if err != nil || r.Installed || r.Status != "not_installed" {
		t.Fatal(r, err)
	}
}

func TestUbuntuDockerDaemonInUsrBin(t *testing.T) {
	r := packageRuntime{
		status:     func(context.Context, string) (packageState, error) { return packageState{Installed: true}, nil },
		executable: func(path string) bool { return path == "/usr/bin/dockerd" },
		apt:        func(context.Context, ...string) error { t.Fatal("unnecessary reinstall"); return nil },
	}
	if _, changed, e := r.ensure(t.Context(), "docker.io"); e != nil || changed {
		t.Fatal(changed, e)
	}
}

func TestUFWSSHAllowance(t *testing.T) {
	for rule, want := range map[string]bool{
		"ufw allow from 192.0.2.1 to any port 22 proto tcp": true,
		"ufw allow 22/tcp": true, "ufw limit OpenSSH": true,
		"ufw allow out 22/tcp": false, "ufw allow 22/udp": false, "ufw allow from any port 22 to any port 443": false,
		"ufw allow 443 comment 'ufw allow 22/tcp'": false,
	} {
		if got := allowsSSH(rule, []string{"22"}); got != want {
			t.Fatal(rule, got)
		}
	}
}
