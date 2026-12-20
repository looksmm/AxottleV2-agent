package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func recoveryPolicy(t *testing.T) nativePolicy {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return nativePolicy{nodeServices: true, agentID: "agent1", ReceiptDir: dir,
		SystemdActions: map[string][]string{"fail2ban.service": {"start"}, "crowdsec.service": {"start"}}}
}

func recoveryTask(service string) productionTask {
	return productionTask{ID: "tk_recover", Kind: "security.recover",
		Payload: []byte(fmt.Sprintf(`{"service":%q,"confirmed":true,"expires_at":%d}`, service, time.Now().Unix()+90))}
}

func unitFields(name, state string) string {
	return "Id=" + name + "\nLoadState=loaded\nUnitFileState=enabled\nActiveState=" + state + "\nCanStart=yes\nRefuseManualStart=no\n"
}

func TestSecurityRecoveryReadOnly(t *testing.T) {
	p := recoveryPolicy(t)
	if !nativeCapabilities(p)["can_recover_security_service"] {
		t.Fatal("missing recovery capability")
	}
	p.SystemdActions = map[string][]string{"crowdsec.service": {"restart"}}
	if nativeCapabilities(p)["can_recover_security_service"] {
		t.Fatal("restart is not local permission to start")
	}
	calls := 0
	ids := securityUnitReport(t.Context(), p, func(_ context.Context, args ...string) (string, error) {
		calls++
		if args[0] != "show" {
			t.Fatalf("unexpected operation %q", args)
		}
		if args[len(args)-1] == "fail2ban.service" {
			return unitFields("fail2ban.service", "active"), nil
		}
		return "", errors.New("unavailable")
	}, func(name string) bool { return name == "cscli" })
	if calls != 2 || len(ids) != 6 || ids["fail2ban_unit"] != "forbidden" || ids["fail2ban_active"] != true ||
		ids["crowdsec_unit"] != "unknown" || ids["crowdsec_active"] != false ||
		ids["fail2ban_present"] != false || ids["crowdsec_present"] != true {
		t.Fatal(ids)
	}
}

func TestSecurityRecoveryRequiresDefiniteFailure(t *testing.T) {
	const unit = "fail2ban.service"
	failed := unitFields(unit, "failed")
	for _, tc := range []struct{ name, raw, want string }{
		{"working", unitFields(unit, "active"), "healthy"},
		{"operator stop", unitFields(unit, "inactive"), "stopped"},
		{"transition", unitFields(unit, "activating"), "unknown"},
		{"no unit", "Id=" + unit + "\nLoadState=not-found", "absent"},
		{"masked", strings.Replace(failed, "loaded", "masked", 1), "disabled"},
		{"disabled", strings.Replace(failed, "enabled", "disabled", 1), "disabled"},
		{"wrong identity", unitFields("other.service", "failed"), "unknown"},
		{"no permission", strings.Replace(failed, "CanStart=yes", "CanStart=no", 1), "forbidden"},
		{"refusal", strings.Replace(failed, "Start=no", "Start=yes", 1), "forbidden"},
		{"incomplete", strings.Split(failed, "RefuseManualStart")[0], "unknown"},
		{"conflict", failed + "ActiveState=active", "unknown"},
		{"empty", "", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := recoveryPolicy(t)
			run := func(_ context.Context, args ...string) (string, error) {
				if args[0] != "show" {
					t.Fatal(args)
				}
				return tc.raw, nil
			}
			if got, _ := securityUnitState(t.Context(), p, unit, run); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if _, err := recoverSecurityService(t.Context(), p, recoveryTask("fail2ban"), run); err == nil {
				t.Fatal("unexpected success")
			}
		})
	}
}

func TestSecurityRecoveryEnrollmentAndScope(t *testing.T) {
	p := recoveryPolicy(t)
	// Any attempted systemctl operation would fail on this empty PATH.
	t.Setenv("PATH", p.ReceiptDir)
	task := recoveryTask("fail2ban")
	wire := strings.Replace(string(task.Payload), "{", `{"axottle_expected_agent_id":"agent1",`, 1)
	for _, raw := range []string{
		string(task.Payload), strings.Replace(wire, "agent1", "other", 1),
		strings.Replace(wire, "true", "false", 1), strings.Replace(wire, "fail2ban", "ssh", 1),
		strings.Replace(wire, "{", `{"action":"restart",`, 1),
		strings.Replace(wire, `"expires_at":`, `"expires_at":-`, 1),
		strings.Replace(wire, `"expires_at":`, `"expires_at":9`, 1),
	} {
		task.Payload = []byte(raw)
		if got := executeProductionTask(t.Context(), task, p); got.Status != "failed" {
			t.Fatalf("%s: %+v", raw, got)
		}
	}
	task.Payload = []byte(wire)
	for _, policy := range []nativePolicy{
		{agentID: p.agentID, ReceiptDir: p.ReceiptDir, SystemdActions: p.SystemdActions},
		{agentID: p.agentID, nodeServices: true, SystemdActions: p.SystemdActions},
		{agentID: p.agentID, nodeServices: true, ReceiptDir: p.ReceiptDir},
	} {
		if got := executeProductionTask(t.Context(), task, policy); got.Status != "failed" || nativeCapabilities(policy)["can_recover_security_service"] {
			t.Fatal(got)
		}
	}
	if entries, err := os.ReadDir(p.ReceiptDir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected effects: %v, %v", entries, err)
	}
}

func TestSecurityRecoveryStartOnce(t *testing.T) {
	for _, service := range []string{"fail2ban", "crowdsec"} {
		t.Run(service, func(t *testing.T) {
			p, task := recoveryPolicy(t), recoveryTask(service)
			commands := []string{}
			state, unit := "failed", service+".service"
			run := func(ctx context.Context, args ...string) (string, error) {
				commands = append(commands, args[0])
				if _, ok := ctx.Deadline(); !ok || args[len(args)-1] != unit {
					t.Fatal(args)
				}
				if args[0] == "show" {
					return unitFields(unit, state), nil
				}
				if !slices.Equal(args, []string{"start", "--no-pager", "--no-ask-password", "--", unit}) {
					t.Fatal(args)
				}
				if lock, err := lockServiceChanges(p.ReceiptDir); err == nil {
					lock.Close()
					t.Fatal("start outside service lock")
				}
				state = "active"
				return "", nil
			}
			for range 2 {
				got, err := recoverSecurityService(t.Context(), p, task, run)
				if err != nil || len(got) != 2 || got["service"] != service || got["state"] != "healthy" {
					t.Fatal(got, err)
				}
			}
			p.agentID = "another"
			if _, err := recoverSecurityService(t.Context(), p, task, run); err == nil {
				t.Fatal("receipt crossed registration")
			}
			if !slices.Equal(commands, []string{"show", "start", "show"}) {
				t.Fatal(commands)
			}
		})
	}
}

func TestSecurityRecoveryUncertainResult(t *testing.T) {
	for _, scenario := range []string{"timeout", "start failure", "still failed", "missing receipt", "busy"} {
		t.Run(scenario, func(t *testing.T) {
			p, task := recoveryPolicy(t), recoveryTask("fail2ban")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := 1
			switch scenario {
			case "timeout":
				want = 0
			case "missing receipt":
				want = 0
				if err := os.Symlink("missing", filepath.Join(p.ReceiptDir, "ids-recovery-"+task.ID+".json")); err != nil {
					t.Fatal(err)
				}
			case "busy":
				want = 0
				lock, err := lockServiceChanges(p.ReceiptDir)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
			}
			starts := 0
			run := func(_ context.Context, args ...string) (string, error) {
				if args[0] == "show" {
					if scenario == "timeout" {
						cancel()
					}
					return unitFields("fail2ban.service", "failed"), nil
				}
				starts++
				if scenario == "start failure" {
					return "", errors.New("private output")
				}
				return "", nil
			}
			for range 2 {
				got, err := recoverSecurityService(ctx, p, task, run)
				if got != nil || err == nil || strings.Contains(err.Error(), "private output") {
					t.Fatal(got, err)
				}
			}
			if starts != want {
				t.Fatalf("%d starts, want %d", starts, want)
			}
		})
	}
}
