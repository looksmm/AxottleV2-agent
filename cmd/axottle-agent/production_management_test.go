package main

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestManagementFirewall(t *testing.T) {
	for _, test := range []string{"success", "wrong_peer", "occupied", "expired", "rollback", "no_listener", "unverified"} {
		t.Run(test, func(t *testing.T) {
			peer := netip.MustParseAddr("192.0.2.1")
			q := managementRequest{Port: 2222, SSH: 22, API: []netip.Addr{peer}, Cleanup: true, Until: time.Now().Unix() + 60}
			if test == "expired" {
				q.Until = 1
			}
			if test == "wrong_peer" {
				q.API[0] = netip.MustParseAddr("192.0.2.2")
			}
			broad := map[string]bool{"1234/tcp": true, "2222/tcp": true, "22/tcp": true}
			allowed := false
			run := func(ctx context.Context, cmd string, args ...string) (string, bool) {
				text := strings.Join(args, " ")
				if cmd == "ss" {
					if strings.Contains(text, "1234") {
						if test == "occupied" {
							return "udp UNCONN", true
						}
						return "", true
					}
					return `0 0 [::ffff:198.51.100.35]:2222 [::ffff:192.0.2.1]:3421 users:(("rw-node",pid=7,fd=8))`, test != "no_listener"
				}
				if cmd != "/usr/sbin/ufw" {
					t.Fatal(cmd)
				}
				switch text {
				case "status verbose":
					s := "Status: active\nDefault: deny (incoming), allow (outgoing)\n"
					for r, open := range broad {
						if open {
							s += r + " ALLOW IN Anywhere\n"
						}
					}
					if allowed && test != "unverified" {
						s += "2222/tcp ALLOW IN 192.0.2.1\n"
					}
					return s, true
				case "show added":
					return "ufw allow 22/tcp\nufw allow 2222/tcp\nufw allow 1234/tcp\nufw allow 1234/udp comment 'custom'", true
				case "allow from 192.0.2.1 to any port 2222 proto tcp":
					allowed = true
					return "", true
				case "--force delete allow 2222/tcp", "--force delete allow 1234/tcp":
					if !allowed {
						t.Fatal("removed before allowing source")
					}
					broad[args[3]] = false
					return "", test != "rollback" || args[3] != "1234/tcp"
				case "allow 2222/tcp", "allow 1234/tcp":
					broad[args[1]] = true
					return "", true
				default:
					t.Fatal(text)
					return "", false
				}
			}
			_, err := changeManagement(context.Background(), q, true, run)
			if (err == nil) != (test == "success") || broad["2222/tcp"] != (err != nil) || broad["1234/tcp"] != (err != nil) || !broad["22/tcp"] {
				t.Fatal(err, broad)
			}
		})
	}
}
func TestRestrictedBootstrapSources(t *testing.T) {
	b := bootstrapFirewall{Confirmed: true, SSH: 22, Node: 3000, SSHFrom: []netip.Addr{netip.MustParseAddr("192.0.2.2")}, NodeFrom: []netip.Addr{netip.MustParseAddr("2001:db8::1")}}
	rules, e := b.rules()
	if e != nil || len(rules) != 2 || rules[0] != "from 192.0.2.2 to any port 22 proto tcp" || rules[1] != "from 2001:db8::1 to any port 3000 proto tcp" {
		t.Fatal(e, rules)
	}
}
