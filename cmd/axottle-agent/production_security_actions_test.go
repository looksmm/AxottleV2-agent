package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSecurityCommandsMatchPanel(t *testing.T) {
	for _, test := range []struct {
		kind     string
		q        securityRequest
		args     []string
		enhanced bool
	}{
		{"ufw.preview", securityRequest{Action: "allow_port", Port: 8443}, []string{"allow", "in", "from", "any", "to", "any", "port", "8443", "proto", "tcp"}, false},
		{"ufw.set_policy", securityRequest{Action: "set_policy", Direction: "incoming", Policy: "deny"}, []string{"default", "deny", "incoming"}, true},
		{"ufw.service_action", securityRequest{Action: "set_logging", Logging: "low"}, []string{"logging", "low"}, false},
		{"ufw.apply_rule", securityRequest{Action: "deny_port", Port: 22, Protocol: "tcp", Direction: "in"}, []string{"deny", "in", "from", "any", "to", "any", "port", "22", "proto", "tcp"}, true},
		{"fail2ban.set_jail_param", securityRequest{Action: "set_jail_param", Jail: "sshd", Param: "findtime", Value: "1h"}, []string{"set", "sshd", "findtime", "1h"}, false},
		{"crowdsec.service_action", securityRequest{Action: "reload"}, []string{"reload-or-restart", "crowdsec.service"}, false},
	} {
		c, e := securityPlan(test.kind, test.q)
		if e != nil || !slices.Equal(c.args, test.args) || c.plan.Enhanced != test.enhanced {
			t.Errorf("%s: %v %v", test.kind, c, e)
		}
	}
	for _, q := range []securityRequest{{Action: "ban_ip", Jail: "-s", IP: "192.0.2.1"}, {Action: "set_jail_param", Jail: "sshd", Param: "action", Value: "2"}, {Action: "set_jail_param", Jail: "sshd", Param: "maxretry", Value: "1h"}} {
		if _, e := securityPlan("fail2ban.preview", q); e == nil {
			t.Fatal(q)
		}
	}
	for _, q := range []securityRequest{{Action: "enable"}, {Action: "allow_port", Port: 53, Protocol: "tcp", Source: "fqdn.example"}, {Action: "allow_port", Port: 53, Source: "192.0.2.1", Destination: "2001:db8::1"}} {
		if _, e := securityPlan("ufw.apply_rule", q); e == nil {
			t.Fatal(q)
		}
	}
}
func TestTuningSnapshots(t *testing.T) {
	dir := t.TempDir()
	values := map[string]string{"net.ipv4.tcp_fastopen": "1", "net.core.netdev_max_backlog": "1024"}
	fail := false
	r := tuningRuntime{filepath.Join(dir, "tuning.conf"), func(k string) string { return values[k] }, func(k, v string) error {
		if fail && k == "net.ipv4.tcp_fastopen" {
			return errors.New("read only")
		}
		values[k] = v
		return nil
	}}
	p := nativePolicy{nodeServices: true, agentID: "node", ReceiptDir: dir}
	task := productionTask{ID: "first", Kind: "performance.apply", Payload: json.RawMessage(`{"profile":"custom","selections":["netdev_backlog","tcp_fastopen"]}`)}
	fail = true
	if _, e := r.run(context.Background(), p, task); e == nil || values["net.core.netdev_max_backlog"] != "1024" {
		t.Fatal(e, values)
	}
	fail = false
	task.ID = "second"
	for i := 0; i < 2; i++ {
		if _, e := r.run(t.Context(), p, task); e != nil {
			t.Fatal(e)
		}
	}
	b, e := os.ReadFile(r.file)
	if e != nil || !strings.Contains(string(b), "net.core.netdev_max_backlog = 65536") {
		t.Fatal(e, string(b))
	}
	roll := productionTask{ID: "rollback", Kind: "performance.rollback", Payload: json.RawMessage(`{}`)}
	values["net.ipv4.tcp_fastopen"] = "2"
	if _, e = r.run(t.Context(), p, roll); e == nil || values["net.ipv4.tcp_fastopen"] != "2" {
		t.Fatal("external change lost", e)
	}
	values["net.ipv4.tcp_fastopen"] = "3"
	if _, e = r.run(t.Context(), p, roll); e != nil || values["net.ipv4.tcp_fastopen"] != "1" || values["net.core.netdev_max_backlog"] != "1024" {
		t.Fatal(e, values)
	}
	if _, e = os.Stat(r.file); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
}
