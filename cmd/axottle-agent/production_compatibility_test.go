package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"

	"github.com/looksmm/AxottleV2-sdk/contracttest"
)

func TestHAWireAndRetries(t *testing.T) {
	var q haRequest
	if e := json.Unmarshal(contracttest.HAProxyV1Request, &q); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(q.Contributions)
	if fmt.Sprintf("%x", sha256.Sum256(b)) != q.Desired {
		t.Fatal("HAProxy contribution serialization differs from original")
	}
	s := haState{Flows: map[string]haFlow{q.Flow: {q.Desired, q.Contributions}}}
	cfg, names, e := haConfig(s)
	if e != nil || len(names) != 1 || !bytes.Contains(cfg, []byte("bind 127.0.0.1:12345")) {
		t.Fatal(names, e)
	}
	tx := haTransaction{Token: "test", Flow: q.Flow, Hash: q.Desired}
	q.Token = tx.Token
	ack := tx.completed("haproxy.commit")
	if !ack.matches(q, "haproxy.commit") || ack.matches(q, "haproxy.rollback") {
		t.Fatal("terminal transaction mismatch")
	}
	q.Token = "mismatch"
	if ack.matches(q, "haproxy.commit") {
		t.Fatal("accepted a different token")
	}
}
func TestWebConfigCandidate(t *testing.T) {
	original := "worker_processes auto;\nevents {\n  worker_connections 512;\n}\n"
	if !bytes.Equal(webStructure("nginx.service", original), webStructure("nginx.service", "worker_processes 2;\nevents {\n  worker_connections 2048;\n}\n")) {
		t.Fatal("legitimate edit rejected")
	}
	if bytes.Equal(webStructure("nginx.service", original), webStructure("nginx.service", original+"include /tmp/other.conf;\n")) {
		t.Fatal("new unrelated directive accepted")
	}
}
func TestSecurityRulesRetainManagementAndLocalGrantScope(t *testing.T) {
	for _, test := range []struct {
		action, to string
		warn       bool
	}{
		{"ALLOW IN", "22/tcp", true}, {"ALLOW IN", "2001:db8::1 2053/tcp", true}, {"ALLOW IN", "8443/tcp", false}, {"ALLOW IN", "Anywhere", true}, {"DENY IN", "22/tcp", false}, {"ALLOW OUT", "22/tcp", false}} {
		if managementRule(test.action, test.to, []uint16{2053}) != test.warn {
			t.Fatal(test)
		}
	}
	p := cascadeFirewall{Peers: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Ports: []uint16{2053}}
	if !p.matches([]byte(`{"action":"allow_port","protocol":"tcp","direction":"in","port":2053,"source":"192.0.2.1","destination":"192.0.2.2"}`)) || p.matches([]byte(`{"action":"disable"}`)) {
		t.Fatal("invalid rule dispatch")
	}
}
func TestTBSTargetsCertbot(t *testing.T) {
	q := certRequest{Domain: "node.example", Email: "operator@example.org", Test: true}
	args, e := certArguments(q, true)
	if e != nil || args[len(args)-1] != "--nginx" || args[len(args)-2] != "--dry-run" {
		t.Fatal(args, e)
	}
	q.Email = "operator@example.org\n--help"
	if _, e = certArguments(q, false); e == nil {
		t.Fatal("invalid email")
	}
}
