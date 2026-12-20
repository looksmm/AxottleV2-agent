package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConntrackCountersOnly(t *testing.T) {
	m, err := countConnections(strings.NewReader(`ipv4 2 tcp 6 50 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=20000 dport=465 src=198.51.100.1 dst=192.0.2.1 sport=465 dport=20000
udp 17 20 src=192.0.2.1 dst=198.51.100.1 sport=20100 dport=53
udp 17 20 src=192.0.2.1 dst=198.51.100.1 sport=20300 dport=53
udp 17 20 src=192.0.2.1 dst=2001:db8::1 sport=20301 dport=53
tcp 6 30 dst=198.51.100.1 dport=0
`))
	raw, _ := json.Marshal(m)
	if err != nil || string(raw) != `{"smtp_count":1,"tcp_udp_count":4,"udp_dest_fanout":2,"unique_ports":2}` {
		t.Fatal(err, string(raw))
	}
}
