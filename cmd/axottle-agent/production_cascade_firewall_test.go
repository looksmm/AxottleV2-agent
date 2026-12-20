package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCascadeFirewallScope(t *testing.T) {
	peer := netip.MustParseAddr("2001:db8:2::1")
	for _, p := range []cascadeFirewall{{}, {Peers: []netip.Addr{peer}, Ports: []uint16{22}}, {Peers: []netip.Addr{peer, peer}, Ports: []uint16{2053}}, {Peers: []netip.Addr{netip.MustParseAddr("::1")}, Ports: []uint16{2053}}, {Peers: []netip.Addr{peer}, Ports: []uint16{2053, 2053}}} {
		if p.validate() == nil {
			t.Fatal("invalid grant accepted", p)
		}
	}
	if ufwHost("2001:db8:2::1/128") != peer || ufwHost("2001:db8:2::/64").IsValid() {
		t.Fatal("non-host source recognized")
	}
	for _, payload := range []string{
		`{"action":"disable"}`,
		`{"action":"allow_port","direction":"in","port":22,"protocol":"tcp","source":"2001:db8:2::1","destination":"2001:db8:3::2","confirmed":true}`,
		`{"action":"allow_port","direction":"in","port":2053,"protected_ports":[2053],"protocol":"tcp","source":"2001:db8:2::1","destination":"2001:db8:3::2","confirmed":true}`,
		`{"action":"allow_port","direction":"in","port":2053,"protocol":"tcp","source":"2001:db8:2::/64","destination":"2001:db8:3::2","confirmed":true}`,
	} {
		r := executeProductionTask(t.Context(), productionTask{ID: "scope", Kind: "ufw.apply_rule", Payload: []byte(payload)}, nativePolicy{})
		if r.Status != "failed" {
			t.Fatal(r)
		}
	}
}
func TestCascadeThroughLinuxUFW(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_UFW_SANDBOX") != "1" {
		t.Skip("requires a network-isolated Linux test container with UFW")
	}
	if raw, err := os.ReadFile("/run/axottle-ufw-sandbox"); err != nil || string(raw) != "isolated\n" {
		t.Fatal("sandbox marker required")
	}
	peer := netip.MustParseAddr("2001:db8:2::1")
	p := nativePolicy{CascadeFirewall: &cascadeFirewall{Peers: []netip.Addr{peer, netip.MustParseAddr("198.51.100.1")}, Ports: []uint16{2053}}, ReceiptDir: t.TempDir()}
	if err := os.Chmod(p.ReceiptDir, 0700); err != nil {
		t.Fatal(err)
	}
	for i, pair := range [][2]string{{"2001:db8:2::1", "2001:db8:3::2"}, {"198.51.100.1", "198.51.100.2"}} {
		a := cascadeRuleRequest{Action: "allow_port", Source: netip.MustParseAddr(pair[0]), Destination: netip.MustParseAddr(pair[1]), Port: 2053, Protocol: "tcp", Direction: "in", Protected: []uint16{22}}
		b, _ := json.Marshal(a)
		id := []string{"v6", "v4"}[i]
		task := productionTask{ID: id, Payload: b, Kind: "ufw.preview"}
		if has, err := a.present(t.Context()); has || err != nil {
			t.Fatal("test requires a clean firewall", has, err)
		}
		r := executeProductionTask(t.Context(), task, p)
		if r.Status != "succeeded" {
			t.Fatal(r.Error)
		}
		v := r.Result.(cascadeFirewallPlan)
		if !v.Confirmation || v.Enhanced || v.Commands[0] != "ufw allow in from "+pair[0]+" to "+pair[1]+" port 2053 proto tcp" {
			t.Fatal(v)
		}
		if has, err := a.present(t.Context()); has || err != nil {
			t.Fatal("preview changed firewall", has, err)
		}
		task.Kind = "ufw.apply_rule"
		if r = executeProductionTask(t.Context(), task, p); r.Status != "failed" {
			t.Fatal("apply without confirmation")
		}
		a.Confirmed = true
		task.Payload, _ = json.Marshal(a)
		if r = executeProductionTask(t.Context(), task, nativePolicy{}); r.Status != "failed" {
			t.Fatal("apply without local policy")
		}
		if r = executeProductionTask(t.Context(), task, p); r.Status != "succeeded" {
			t.Fatal(r.Error)
		}
		if ok, err := a.present(t.Context()); !ok || err != nil {
			t.Fatal("rule missing", err)
		}
		tool := "ip6tables"
		if i == 1 {
			tool = "iptables"
		}
		raw, ok := nodeStatusCommand(t.Context(), tool, "-S")
		if !ok || !strings.Contains(raw, pair[0]) || !strings.Contains(raw, pair[1]) || !strings.Contains(raw, "--dport 2053") {
			t.Fatal("active Linux filter not found")
		}
		if r2 := executeProductionTask(t.Context(), task, p); r2.Status != "succeeded" || r2.Result.(cascadeFirewallResult).CheckedAt != r.Result.(cascadeFirewallResult).CheckedAt {
			t.Fatal("incorrect replay", r2)
		}
		del := []string{"--force", "delete", "allow", "in", "from", pair[0], "to", pair[1], "port", "2053", "proto", "tcp"}
		if err := runUFW(t.Context(), del...); err != nil {
			t.Fatal(err)
		}
		if r = executeProductionTask(t.Context(), task, p); r.Status != "succeeded" {
			t.Fatal(r.Error)
		}
		if has, err := a.present(t.Context()); has || err != nil {
			t.Fatal("old task restored a manually revoked rule", err)
		}
		if _, err := os.Stat(filepath.Join(p.ReceiptDir, "ufw-"+id+".json")); err != nil {
			t.Fatal(err)
		}
	}
}
