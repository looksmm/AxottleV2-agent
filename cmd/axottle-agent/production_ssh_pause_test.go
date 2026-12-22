package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pauseListenerFixture = `LISTEN 0 128 0.0.0.0:2202 0.0.0.0:* users:(("sshd",pid=10,fd=5))
LISTEN 0 128 [::]:2202 [::]:* users:(("sshd",pid=10,fd=6),("systemd",pid=1,fd=11))`

// A mock nftables instance is the only recipient of firewall commands.
type pauseFixture struct {
	t                            *testing.T
	h                            sshHost
	now                          time.Time
	q                            managementRequest
	listener, table, apply, fail string
	writes, deletes              int
}

func newPause(t *testing.T, seconds int) *pauseFixture {
	t.Helper()
	f := &pauseFixture{t: t, now: time.Unix(1000000000, 0), listener: pauseListenerFixture}
	f.h = sshHost{t.TempDir(), t.TempDir(), t.TempDir(), f.run, func() time.Time { return f.now }}
	f.q = managementRequest{Port: 2222, SSH: 2202, Guard: &sshChange{ID: strings.Repeat("a", 32), Step: "lock_plan", Seconds: seconds}}
	return f
}

func (f *pauseFixture) render(id string, seconds int, expires string) {
	el := ""
	if id != "" {
		el = fmt.Sprintf(`elements = { 2202 timeout %ds expires %s comment "axottle_%s" }`, seconds, expires, id)
	}
	f.table = fmt.Sprintf(`table inet axottle_ssh_pause {
 set ports {
  type inet_service
  flags timeout
  %s
 }
 chain input {
  type filter hook input priority -10; policy accept;
  iifname != "lo" tcp dport @ports tcp flags syn / syn,ack drop
 }
}`, el)
}

func (f *pauseFixture) run(ctx context.Context, bin string, args ...string) (string, bool) {
	f.t.Helper()
	line := strings.Join(args, " ")
	if bin == "/usr/bin/ss" && line == "-Hltnp sport = 2202" {
		return f.listener, true
	}
	if bin != sshPauseNFT {
		f.t.Fatal("unexpected command", bin, line)
	}
	switch line {
	case "-n -y list table inet axottle_ssh_pause":
		return f.table, f.table != "" && f.fail != "read"
	case "list tables inet":
		if f.fail == "permission" {
			return "", false
		}
		if f.table != "" {
			return "table inet axottle_ssh_pause\n", true
		}
		return "table inet unrelated\n", true
	case "delete element inet axottle_ssh_pause ports { 2202 }":
		f.deletes++
		if f.fail == "delete" {
			return "", false
		}
		f.render("", 0, "")
		return "", true
	}
	if len(args) == 2 && args[0] == "-c" {
		f.apply = args[1]
		return "", f.fail != "unsupported"
	}
	if len(args) != 1 || f.apply == "" || f.apply != line {
		f.t.Fatal("unexpected mutation", line)
	}
	expected := fmt.Sprintf(`create element inet axottle_ssh_pause ports { 2202 timeout %ds comment "axottle_%s" }`, f.q.Guard.Seconds, f.q.Guard.ID)
	if f.table == "" {
		expected = `create table inet axottle_ssh_pause; add set inet axottle_ssh_pause ports { type inet_service; flags timeout; }; add chain inet axottle_ssh_pause input { type filter hook input priority -10; policy accept; }; add rule inet axottle_ssh_pause input iifname != "lo" tcp dport @ports tcp flags & (syn | ack) == syn drop; ` + expected
	}
	if line != expected {
		f.t.Fatal("unexpected rule", line)
	}
	f.writes++
	if f.fail == "write" {
		return "", false
	}
	f.render(f.q.Guard.ID, f.q.Guard.Seconds, fmt.Sprintf("%ds", f.q.Guard.Seconds))
	return "", f.fail != "lost_ack"
}

func (f *pauseFixture) approve() {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.h.runtime, "axottle-ssh-backup-"+f.q.Guard.ID), nil, 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *pauseFixture) call(step string) (sshReply, error) {
	f.t.Helper()
	f.q.Guard.Step = step
	q := f.q
	change := *f.q.Guard
	q.Guard = &change
	if step == "lock_cancel" || step == "lock_status" || step == "plan" {
		change.Seconds = 0
	}
	kind := "ufw.management.inspect"
	if step == "lock_apply" || step == "lock_cancel" {
		kind = "ufw.management.apply"
	}
	q.Until = f.now.Unix() + 60
	return f.h.execute(f.t.Context(), q, kind)
}

func (f *pauseFixture) expect(step, phase string) sshReply {
	f.t.Helper()
	out, err := f.call(step)
	if err != nil || out.Phase != phase || out.SSH != f.q.SSH {
		f.t.Fatal(step, out, err)
	}
	return out
}

func TestSSHPauseLifetime(t *testing.T) {
	for _, seconds := range []int{300, 900, 3600} {
		t.Run(fmt.Sprint(seconds), func(t *testing.T) {
			f := newPause(t, seconds)
			ready := f.expect("lock_plan", "ready")
			if ready.ID != f.q.Guard.ID || f.writes != 0 {
				t.Fatal(ready)
			}
			f.approve()
			f.fail = "lost_ack"
			locked := f.expect("lock_apply", "locked")
			f.table = strings.Replace(f.table, "tcp dport @ports tcp flags syn / syn,ack", "tcp dport @ports tcp flags 0x2 / 0x2,0x10", 1)
			f.expect("lock_status", "locked")
			if locked.Until != f.now.Unix()+int64(seconds) || f.writes != 1 {
				t.Fatal(locked)
			}
			f.now = f.now.Add(time.Second * 2)
			f.render(locked.ID, seconds, fmt.Sprintf("%ds900ms", seconds-3))
			if again := f.expect("lock_apply", "locked"); again.Until > locked.Until || again.ID != locked.ID || f.writes != 1 {
				t.Fatal(again)
			}
			f.expect("lock_status", "locked")
			if _, err := f.call("plan"); err == nil {
				t.Fatal("overlap with IP-based guard")
			}
			f.q.Guard.ID = strings.Repeat("b", 32)
			if r := f.expect("lock_plan", "locked"); r.ID != locked.ID {
				t.Fatal("lost original ID", r)
			}
			for _, step := range []string{"lock_apply", "lock_cancel", "lock_status"} {
				if _, err := f.call(step); err == nil {
					t.Fatal("accepted foreign request", step)
				}
			}
			f.q.Guard.ID = locked.ID
			if seconds == 300 {
				f.fail = "delete"
				if _, err := f.call("lock_cancel"); err == nil {
					t.Fatal("reported false cancellation")
				}
				f.fail = ""
				f.expect("lock_cancel", "restored")
				if f.deletes != 2 {
					t.Fatal(f.deletes)
				}
			} else if seconds == 900 {
				f.now = f.now.Add(time.Duration(seconds) * time.Second)
				f.render("", 0, "") // timeout, without the agent
			} else {
				f.table = "" // host reboot
			}
			n := f.deletes
			f.expect("lock_cancel", "restored")
			f.expect("lock_status", "restored")
			f.expect("lock_apply", "restored")
			if f.writes != 1 || f.deletes != n {
				t.Fatal("replayed an expired operation")
			}
			f.q.Guard.ID = strings.Repeat("c", 32)
			f.expect("lock_plan", "ready")
			f.approve()
			f.expect("lock_apply", "locked")
			if f.writes != 2 {
				t.Fatal("fresh plan failed")
			}
		})
	}
}

func TestSSHPauseRefusals(t *testing.T) {
	for _, scenario := range []string{
		"backend", "duration", "wrong_port", "api_port", "invalid_id", "unsupported", "permission",
		"invalid_owner", "mixed_owner", "bare_systemd", "loopback", "missing", "wrong_step", "admin", "expired",
		"no_plan", "already_approved", "approval", "old_plan", "duration_drift", "port_drift", "plan_changed",
		"listener_changed", "wrong_kind", "pending", "write",
	} {
		t.Run(scenario, func(t *testing.T) {
			f := newPause(t, 300)
			step := "lock_plan"
			switch scenario {
			case "backend":
				f.q.API = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
			case "duration":
				f.q.Guard.Seconds = 600
			case "wrong_port":
				f.listener = strings.ReplaceAll(f.listener, ":2202", ":2203")
			case "api_port":
				f.q.Port = f.q.SSH
			case "invalid_id":
				f.q.Guard.ID = "invalid"
			case "unsupported", "permission":
				f.fail = scenario
			case "invalid_owner":
				f.listener += "\nLISTEN 0 128 10.1.0.1:2202 0.0.0.0:* users:((\"nginx\",pid=1,fd=2))"
			case "mixed_owner":
				f.listener = strings.ReplaceAll(f.listener, "systemd", "nginx")
			case "bare_systemd":
				f.listener = strings.ReplaceAll(f.listener, "sshd", "systemd")
			case "loopback":
				f.listener = `LISTEN 0 128 127.0.0.1:2202 0.0.0.0:* users:(("sshd",pid=10,fd=5))`
			case "missing":
				f.listener = ""
			case "wrong_step":
				step = "lock_confirm"
			case "admin":
				f.q.Admin = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
			case "already_approved":
				f.approve()
			case "expired", "wrong_kind":
				kind := "ufw.management.inspect"
				if scenario == "wrong_kind" {
					f.q.Until = f.now.Unix() + 60
					kind = "ufw.management.apply"
				}
				if _, err := f.h.execute(t.Context(), f.q, kind); err == nil {
					t.Fatal("invalid request accepted")
				}
				return
			default:
				step = "lock_apply"
				if scenario != "no_plan" {
					f.expect("lock_plan", "ready")
				}
				if scenario != "approval" {
					f.approve()
				}
				switch scenario {
				case "old_plan":
					f.now = f.now.Add(11 * time.Minute)
				case "duration_drift":
					f.q.Guard.Seconds = 900
				case "port_drift":
					f.q.Port = 4444
				case "plan_changed":
					f.q.Guard.ID = strings.Repeat("d", 32)
					f.approve()
				case "listener_changed":
					f.listener = ""
				case "pending":
					j := sshJournal{sshReply: sshReply{ID: strings.Repeat("b", 32), SSH: f.q.SSH, Phase: "pending"}}
					if e := persistServiceReceipt(f.h.receipts, filepath.Join(f.h.receipts, "ssh-guard.json"), j); e != nil {
						t.Fatal(e)
					}
					if e := os.WriteFile(f.h.marker(j.ID, "pending"), nil, 0600); e != nil {
						t.Fatal(e)
					}
				case "write":
					f.fail = "write"
				}
			}
			if _, err := f.call(step); err == nil || f.deletes != 0 || f.writes != 0 && scenario != "write" {
				t.Fatalf("expected refusal, writes %d, deletes %d", f.writes, f.deletes)
			}
		})
	}
}

func TestSSHPauseOwnership(t *testing.T) {
	f := newPause(t, 300)
	f.render("", 0, "")
	if _, err := f.call("lock_plan"); err == nil {
		t.Fatal("adopted existing table")
	}
	f.table = ""
	f.expect("lock_plan", "ready")
	f.approve()
	f.expect("lock_apply", "locked")
	f.fail = "read"
	if _, err := f.call("lock_status"); err == nil {
		t.Fatal("read error treated as expiry")
	}
	f.fail = ""
	orig := f.table
	for _, drift := range [][2]string{
		{"priority -10", "priority 10"}, {"tcp dport @ports tcp flags syn / syn,ack", "ct state new tcp dport @ports"}, {"syn / syn,ack", "ack / syn,ack"}, {"2202", "22"},
		{f.q.Guard.ID, strings.Repeat("f", 32)}, {"300s expires", "900s expires"}, {"expires 300s", "expires 350s"},
		{"drop", "accept"}, {"syn,ack drop", "syn,ack counter drop"}, {"comment", "22, comment"},
	} {
		f.table = strings.Replace(orig, drift[0], drift[1], 1)
		if _, err := f.call("lock_cancel"); err == nil || f.deletes != 0 {
			t.Fatal("changed foreign rules", drift)
		}
	}
}

func TestSSHPauseRequiresScopedAgent(t *testing.T) {
	tk := productionTask{ID: "tk_test", Kind: "ufw.management.inspect", Payload: []byte(`{"node_port":2222,"ssh_port":2202,"deadline":1,"ssh_guard":{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","step":"lock_plan","seconds":300}}`)}
	p := nativePolicy{agentID: "self", nodeServices: true, ReceiptDir: t.TempDir()}
	if got := executeProductionTask(t.Context(), tk, p); got.Status != "failed" || !strings.Contains(got.Error, "для этого агента") {
		t.Fatal(got)
	}
	if nativeCapabilities(nativePolicy{})["can_pause_new_ssh"] {
		t.Fatal("not a node")
	}
}
