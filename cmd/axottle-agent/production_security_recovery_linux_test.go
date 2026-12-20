package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSecurityRecoverySystemdLab stops real services. Run only on a disposable,
// isolated Debian/Ubuntu VM with no production clients, jails or bouncers.
// The selected packages must run offline with PrivateNetwork=yes and be enabled.
// Set AXOTTLE_RECOVERY_LAB and the root-only marker to the same
// value: fail2ban, crowdsec or fail2ban,crowdsec. Nothing is installed here.
func TestSecurityRecoverySystemdLab(t *testing.T) {
	selection := os.Getenv("AXOTTLE_RECOVERY_LAB")
	if selection == "" {
		t.Skip("requires an explicitly provisioned disposable systemd VM")
	}
	if os.Geteuid() != 0 || (selection != "fail2ban" && selection != "crowdsec" && selection != "fail2ban,crowdsec") {
		t.Fatal("invalid recovery lab selection or user")
	}
	f, err := os.OpenFile("/run/axottle-recovery-lab", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	fi, err := f.Stat()
	if err != nil || fi.Mode() != 0600 || fi.Size() > 64 {
		t.Fatal("expected a regular 0600 lab marker")
	}
	st := fi.Sys().(*syscall.Stat_t)
	if st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		t.Fatal("expected an exclusive root:root lab marker")
	}
	marker, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || strings.TrimSuffix(string(marker), "\n") != selection {
		t.Fatal("lab marker does not match the selected packages")
	}
	t.Setenv("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
	t.Setenv("LC_ALL", "C")
	if init, err := os.ReadFile("/proc/1/comm"); err != nil || strings.TrimSpace(string(init)) != "systemd" {
		t.Fatal("requires systemd as PID 1")
	}
	recoveryLabOutput(t, "systemd-detect-virt", "--vm", "--quiet")
	services := strings.Split(selection, ",")
	// Refuse the entire selection before stopping even the first service.
	for _, service := range services {
		checkRecoveryLabIsolation(t, service+".service")
		checkRecoveryLabPackage(t, service)
	}
	for _, service := range services {
		t.Run(service, func(t *testing.T) { testRecoveryLabService(t, service) })
	}
}

func recoveryLabOutput(t *testing.T, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s preflight failed: %v", name, err)
	}
	return strings.TrimSpace(string(out))
}

func checkRecoveryLabIsolation(t *testing.T, unit string) {
	t.Helper()
	if recoveryLabOutput(t, "systemctl", "show", "-p", "PrivateNetwork", "--value", "--", unit) != "yes" {
		t.Fatalf("%s requires PrivateNetwork=yes", unit)
	}
}

func checkRecoveryLabPackage(t *testing.T, service string) {
	t.Helper()
	if recoveryLabOutput(t, "dpkg-query", "-W", "-f=${db:Status-Status}", service) != "installed" {
		t.Fatal("requires the installed distribution package")
	}
	if service == "fail2ban" {
		empty := false
		for line := range strings.SplitSeq(recoveryLabOutput(t, "fail2ban-client", "status"), "\n") {
			if _, count, ok := strings.Cut(line, "Number of jail:"); ok {
				empty = strings.TrimSpace(count) == "0"
			}
		}
		if !empty {
			t.Fatal("requires Fail2Ban with zero active jails")
		}
	} else if recoveryLabOutput(t, "systemctl", "list-units", "--no-legend", "--no-pager", "--state=active", "*bouncer*.service") != "" {
		t.Fatal("requires CrowdSec without active bouncers")
	}
}

func testRecoveryLabService(t *testing.T, service string) {
	unit := service + ".service"
	p := recoveryPolicy(t)
	p.SystemdActions = map[string][]string{unit: {"start"}}
	denied := p
	denied.SystemdActions = map[string][]string{unit: {"reload"}}
	check := func(policy nativePolicy, want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		r := executeProductionTask(ctx, productionTask{Kind: "security.check", ID: "lab_check",
			Payload: []byte(fmt.Sprintf(`{"axottle_expected_agent_id":%q}`, p.agentID))}, policy)
		report, _ := r.Result.(map[string]any)
		ids, _ := report["ids"].(map[string]any)
		if r.Status != "succeeded" || ids[service+"_present"] != true ||
			ids[service+"_unit"] != want || ids[service+"_active"] != (want == "healthy") {
			t.Fatalf("security.check: status=%s, unit=%v, expected %s", r.Status, ids[service+"_unit"], want)
		}
		t.Logf("security.check: %s", want)
	}
	task := func(id string) productionTask {
		return productionTask{Kind: "security.recover", ID: id, Payload: []byte(fmt.Sprintf(
			`{"service":%q,"confirmed":true,"expires_at":%d,"axottle_expected_agent_id":%q}`,
			service, time.Now().Unix()+120, p.agentID))}
	}
	recoverTask := func(policy nativePolicy, q productionTask, want string) {
		t.Helper()
		r := executeProductionTask(t.Context(), q, policy)
		if r.Status != want {
			t.Fatalf("%s: got %s, expected %s (%s)", q.ID, r.Status, want, r.Error)
		}
		if want == "succeeded" {
			got, _ := r.Result.(map[string]string)
			if len(got) != 2 || got["service"] != service || got["state"] != "healthy" {
				t.Fatal("invalid recovery receipt")
			}
		}
		t.Logf("security.recover %s: %s", q.ID, want)
	}
	check(p, "healthy")

	// Reserve a fresh directory. A pre-existing runtime override is never
	// overwritten or removed, even on a failed or interrupted prior run.
	dir := filepath.Join("/run/systemd/system", unit+".d")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	drop := filepath.Join(dir, "99-axottle-recovery-lab.conf")
	ctl := func(args ...string) error {
		// t.Context() is already canceled when cleanup begins.
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		_, err := runSystemctl(ctx, args...)
		return err
	}
	restoreUnit := func() error {
		if err := os.Remove(drop); err != nil && !os.IsNotExist(err) {
			return err
		}
		return ctl("daemon-reload")
	}
	t.Cleanup(func() {
		if err := restoreUnit(); err != nil {
			t.Errorf("restore package unit: %v", err)
			return
		}
		if err := os.Remove(dir); err != nil {
			t.Errorf("remove empty drop-in directory: %v", err)
		}
		if err := ctl("start", "--", unit); err != nil {
			t.Errorf("restore running service: %v", err)
		} else if state, _ := securityUnitState(context.Background(), p, unit, runSystemctl); state != "healthy" {
			t.Errorf("service state after cleanup: %s", state)
		}
	})
	recoverTask(p, task("lab_healthy"), "failed")
	stop := func() {
		t.Helper()
		// A daemon-reload may have changed the effective unit since preflight.
		checkRecoveryLabIsolation(t, unit)
		if err := ctl("stop", "--", unit); err != nil {
			t.Fatal(err)
		}
	}
	stop()
	check(p, "stopped")
	recoverTask(p, task("lab_stopped"), "failed")
	check(p, "stopped")

	// Force one pre-start failure. Remove the fault before observing the
	// failed unit and let only the production recovery path start it again.
	const fault = "[Service]\nRestart=no\nExecStartPre=\nExecStartPre=/bin/false\n"
	if err := os.WriteFile(drop, []byte(fault), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ctl("daemon-reload"); err != nil {
		t.Fatal(err)
	}
	if err := ctl("start", "--", unit); err == nil {
		t.Fatal("expected the injected failure")
	}
	if err := restoreUnit(); err != nil {
		t.Fatal(err)
	}
	check(p, "failed")
	check(denied, "forbidden")
	recoverTask(denied, task("lab_forbidden"), "failed")
	check(p, "failed")
	q := task("lab_recovery")
	recoverTask(p, q, "succeeded")
	time.Sleep(2 * time.Second) // Also catch a simple service that exits immediately.
	check(p, "healthy")

	// The receipt confirms a past operation. Redelivery after an operator
	// stop must not turn that confirmation into another start.
	stop()
	recoverTask(p, q, "succeeded")
	check(p, "stopped")
}
