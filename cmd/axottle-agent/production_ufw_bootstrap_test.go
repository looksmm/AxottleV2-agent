package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestFreshNodeUFW(t *testing.T) {
	var b bootstrapFirewall
	if err := json.Unmarshal([]byte(`{"ssh_port":2222,"node_port":3000,"http":true,"https":true,"confirmed":true,"inbounds":[{"port":1234,"protocol":"tcp"},{"port":1234,"protocol":"udp"},{"port":443,"protocol":"tcp"}]}`), &b); err != nil {
		t.Fatal(err)
	}
	rules, err := b.rules()
	if err != nil || strings.Join(rules, ",") != "2222/tcp,3000/tcp,80/tcp,443/tcp,1234/tcp,1234/udp" {
		t.Fatal(rules, err)
	}
	if !sshListener(`LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=10,fd=5))`, "2222") || sshListener(`LISTEN 0 128 127.0.0.1:2222 0.0.0.0:* users:(("sshd",pid=10,fd=5))`, "2222") {
		t.Fatal("SSH socket guard")
	}
	for _, scenario := range []string{"new", "active", "custom", "bad rule", "guard", "missing ssh", "invalid policy"} {
		t.Run(scenario, func(t *testing.T) {
			var ops []string
			run := func(ctx context.Context, args ...string) (string, bool) {
				s := strings.Join(args, " ")
				ops = append(ops, s)
				switch s {
				case "status":
					if scenario == "active" {
						return "Status: active\n", true
					}
					return "Status: inactive\n", true
				case "show added":
					if scenario == "custom" {
						return "ufw deny 22/tcp", true
					}
					return "Added user rules (see 'ufw status' for running firewall):\n(None)\n", true
				case "allow 1234/tcp":
					return "", scenario != "bad rule"
				case "status verbose":
					out := "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n"
					for _, r := range rules {
						if scenario != "missing ssh" || r != "2222/tcp" {
							out += r + "    ALLOW IN   Anywhere\n"
						}
					}
					if scenario == "invalid policy" {
						out = strings.Replace(out, "deny", "allow", 1)
					}
					return out, true
				default:
					return "", true
				}
			}
			_, err := configureFreshFirewall(t.Context(), rules, run, func(ctx context.Context) error {
				ops = append(ops, "guard")
				if scenario == "guard" {
					return context.Canceled
				}
				return nil
			})
			s := strings.Join(ops, ",")
			if (err == nil) != (scenario == "new" || scenario == "active") {
				t.Fatal(s, err)
			}
			if scenario == "active" || scenario == "custom" {
				if strings.Contains(s, "allow") || strings.Contains(s, "enable") {
					t.Fatal(s)
				}
			} else if !strings.HasPrefix(s, "status,show added,allow 2222/tcp,") || (strings.Contains(s, "--force enable") && !strings.Contains(s, ",guard,--force enable")) {
				t.Fatal(s)
			}
			if (scenario == "missing ssh" || scenario == "invalid policy") && !strings.Contains(s, "--force disable,--force delete allow") {
				t.Fatal(s)
			}
		})
	}
}

func TestBootstrapLinuxUFW(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_UFW_SANDBOX") != "1" {
		t.Skip("requires a disposable UFW + SSH container")
	}
	if raw, err := os.ReadFile("/run/axottle-ufw-sandbox"); err != nil || string(raw) != "isolated\n" {
		t.Fatal("missing sandbox marker")
	}
	p := nativePolicy{nodeServices: true, ReceiptDir: t.TempDir(), agentID: "test"}
	if err := os.Chmod(p.ReceiptDir, 0700); err != nil {
		t.Fatal(err)
	}
	task := productionTask{ID: "tk_test", Kind: "ufw.bootstrap", Payload: []byte(`{"axottle_expected_agent_id":"test","confirmed":true,"ssh_port":22,"node_port":3000,"http":true,"https":true,"inbounds":[{"port":1234,"protocol":"tcp"},{"port":1234,"protocol":"udp"}]}`)}
	for _, change := range []bool{true, false} {
		res := executeProductionTask(t.Context(), task, p)
		if res.Status != "succeeded" || res.Result.(map[string]any)["changed"] != change {
			t.Fatal(res)
		}
	}
}
