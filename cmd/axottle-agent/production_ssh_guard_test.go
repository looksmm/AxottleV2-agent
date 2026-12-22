package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// All commands are synthetic. Even the timer is represented by files under
// t.TempDir; the fixture never starts systemd or changes the host firewall.
func TestSSHGuard(t *testing.T) {
	for _, scenario := range []string{"confirmed", "timer_failed", "no_backup", "omitted_source", "expired", "restored", "no_secondary", "no_confirmation", "drift", "repeat", "delete_failure", "premature", "busy"} {
		t.Run(scenario, func(t *testing.T) {
			id := strings.Repeat("a", 32)
			now := time.Now()
			host := sshHost{units: t.TempDir(), receipts: t.TempDir(), runtime: t.TempDir(), now: func() time.Time { return now }}
			var armed, second, allowed4, allowed6 bool
			broad := true
			removals := 0
			restore := func() {
				broad = true
				armed = false
				if err := os.Rename(host.marker(id, "pending"), host.marker(id, "restored")); err != nil {
					t.Fatal(err)
				}
			}
			host.run = func(_ context.Context, cmd string, args ...string) (string, bool) {
				line := strings.Join(args, " ")
				switch cmd {
				case "ss":
					if !strings.HasSuffix(line, "= 2202") {
						return "", true
					}
					s := "0 0 198.51.100.35:2202 192.0.2.1:3421 users:((\"sshd\",pid=7,fd=8))"
					if second {
						s += "\n0 0 [2001:db8::5]:2202 [2001:db8::2]:4455 users:((\"sshd\",pid=8,fd=9))"
					}
					return s, true
				case "/usr/bin/systemctl":
					switch args[0] {
					case "daemon-reload":
						return "", true
					case "enable":
						raw, err := os.ReadFile(filepath.Join(host.units, "axottle-ssh-"+id+".service"))
						if err != nil || !strings.Contains(string(raw), "ExecStart=/usr/sbin/ufw allow 2202/tcp\n") || !strings.Contains(string(raw), "ConditionPathExists="+host.marker(id, "pending")) {
							t.Fatal(err, string(raw))
						}
						timer, err := os.ReadFile(filepath.Join(host.units, "axottle-ssh-"+id+".timer"))
						if err != nil || !strings.Contains(string(timer), "OnActiveSec=240s") || !strings.Contains(string(timer), "WantedBy=timers.target") {
							t.Fatal(err, string(timer))
						}
						armed = scenario != "timer_failed"
						return "", true
					case "is-enabled", "is-active":
						return "", armed
					case "start":
						restore()
						return "", true
					case "disable":
						if nodeFileExists(host.marker(id, "pending")) {
							t.Fatal("timer disarmed before approval")
						}
						armed = false
						return "", true
					}
				case "/usr/sbin/ufw":
					switch line {
					case "status verbose":
						s := "Status: active\nDefault: deny (incoming), allow (outgoing)\n"
						if broad {
							s += "2202/tcp ALLOW IN Anywhere\n"
						}
						if allowed4 {
							s += "2202/tcp ALLOW IN 192.0.2.1\n"
						}
						if allowed6 {
							s += "2202/tcp (v6) ALLOW IN 2001:db8::2\n"
						}
						return s, true
					case "show added":
						if broad {
							return "ufw allow 2202/tcp\n", true
						}
						return "", true
					case "allow from 192.0.2.1 to any port 2202 proto tcp":
						if !armed {
							t.Fatal("unarmed mutation")
						}
						allowed4 = true
						return "", true
					case "allow from 2001:db8::2 to any port 2202 proto tcp":
						if !armed {
							t.Fatal("unarmed mutation")
						}
						allowed6 = true
						return "", true
					case "--force delete allow 2202/tcp":
						if !armed || !allowed4 || !allowed6 {
							t.Fatal("unsafe removal")
						}
						removals++
						broad = false
						return "", scenario != "delete_failure"
					case "allow 2202/tcp":
						broad = true
						return "", true
					}
				}
				t.Fatal(cmd, line)
				return "", false
			}
			q := managementRequest{Port: 2222, SSH: 2202, Until: now.Unix() + 60, Guard: &sshChange{ID: id, Step: "plan"}}
			call := func(step string) (sshReply, error) {
				q.Guard.Step = step
				q.Until = now.Unix() + 60
				kind := "ufw.management.inspect"
				if step == "apply" || step == "confirm" {
					kind = "ufw.management.apply"
				}
				return host.execute(context.Background(), q, kind)
			}
			approve := func(phase string) {
				if err := os.WriteFile(filepath.Join(host.runtime, "axottle-ssh-"+phase+"-"+id), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if reply, err := call("plan"); err != nil || reply.Phase != "ready" || !broad || armed {
				t.Fatal(reply, err)
			}
			q.Admin = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::2")}
			if scenario == "omitted_source" {
				q.Admin = q.Admin[1:]
			}
			if scenario != "no_backup" {
				approve("backup")
			}
			if scenario == "premature" {
				approve("confirm")
			}
			reply, err := call("apply")
			switch scenario {
			case "no_backup", "timer_failed", "omitted_source", "premature", "delete_failure":
				if err == nil || !broad || scenario != "delete_failure" && removals != 0 {
					t.Fatal(reply, err, removals)
				}
				return
			}
			if err != nil || reply.Phase != "pending" || !armed || broad || reply.Until != now.Unix()+240 {
				t.Fatal(reply, err, armed, broad)
			}
			if scenario == "repeat" {
				repeat, err := call("apply")
				if err != nil || repeat != reply || removals != 1 {
					t.Fatal(repeat, err, removals)
				}
			}
			if scenario == "busy" {
				q.Guard.ID = strings.Repeat("b", 32)
				if _, err := call("apply"); err == nil || removals != 1 {
					t.Fatal("overlapping operation")
				}
				return
			}
			q.Admin = nil
			if scenario == "restored" {
				restore()
				reply, err = call("status")
				if err != nil || reply.Phase != "restored" || !broad {
					t.Fatal(reply, err)
				}
				return
			}
			second = scenario != "no_secondary"
			if scenario != "no_confirmation" {
				approve("confirm")
			}
			if scenario == "expired" {
				now = now.Add(241 * time.Second)
			}
			if scenario == "drift" {
				allowed4 = false
			}
			reply, err = call("confirm")
			if scenario == "confirmed" || scenario == "repeat" {
				if err != nil || reply.Phase != "confirmed" || armed || broad {
					t.Fatal(reply, err)
				}
				again, err := call("confirm")
				if err != nil || again != reply || removals != 1 {
					t.Fatal(again, err)
				}
			} else if err == nil || !armed || !nodeFileExists(host.marker(id, "pending")) {
				t.Fatal("missing local rollback", reply, err)
			}
		})
	}
}
