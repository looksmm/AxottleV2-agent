package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Historical captures. Only the public addresses and domain names have
// been substituted. Retain the original formatting and block order.
func publicFixture(t *testing.T, name string) (string, siteBinding, []netip.Addr, bool, bool) {
	t.Helper()
	data, err := os.ReadFile("testdata/selfsteal-" + name + ".conf")
	if err != nil {
		t.Fatal(err)
	}
	binding := map[string]siteBinding{
		"po-1": {Slug: "pingpulse", Domain: "pl.example.org"},
		"ne-1": {Slug: "devbox", Domain: "nl.example.org"},
		"ne-2": {Slug: "jsonsmith", Domain: "second.example.org"},
	}[name]
	ips := []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2606:4700:4700::1111")}
	return string(data), binding, ips, name != "ne-2", name == "ne-1"
}

func TestLegacyPublicModes(t *testing.T) {
	for _, node := range []string{"po-1", "ne-1", "ne-2"} {
		t.Run(node, func(t *testing.T) {
			raw, b, ips, v4, v6 := publicFixture(t, node)
			want := "public"
			if node == "po-1" {
				want = "staged"
			}
			for _, text := range []string{raw, strings.ReplaceAll(raw, "\n", "\r\n\t")} {
				f, mode := flowSiteTemplates(b, text, ips, v4, v6)
				if mode != want || len(f.legacy.https) != 2 {
					t.Fatalf("got %q", mode)
				}
				for _, action := range []string{"normalize_local", "flow_stage", "flow_release", "flow_restore"} {
					if next, _ := f.next(mode, action); next != "" {
						t.Errorf("%s would change the legacy site", action)
					}
				}
				if _, _, err := movedSiteConfig(b, text, "new.example.org", ips); err == nil {
					t.Error("allowed implicit legacy rename")
				}
				next, m := f.next(mode, "normalize_public")
				if m != "public" || next != f.public || strings.Contains(next, ":8443") || strings.Contains(next, "reuseport") {
					t.Fatalf("incorrect target %q", next)
				}
				g, after := flowSiteTemplates(b, next, ips, v4, v6)
				if after != "public" || g.legacy.managed() {
					t.Fatal("normalization did not produce canonical public")
				}
				if next, _ = g.next(after, "normalize_public"); next != "" {
					t.Error("canonical site approved for normalization")
				}
				if next, _ = g.next("staged", "normalize_public"); next != "" {
					t.Error("canonical staged site approved for normalization")
				}
			}
		})
	}
}

func TestLegacyPublicTemplates(t *testing.T) {
	raw, b, ips, v4, v6 := publicFixture(t, "po-1")
	for _, tc := range []struct{ addr, mode string }{
		{"0.0.0.0:8443", "staged"}, {"127.0.0.1:8443", "staged"}, {"8.8.8.8:8443", "public"},
		{"[::]:8443", "public"}, {"[2606:4700:4700::1111]:8443", "public"},
	} {
		body := strings.Replace(raw, "0.0.0.0:8443", tc.addr, 1)
		if _, mode := flowSiteTemplates(b, strings.Join(strings.Fields(body), " "), ips, v4, v6); mode != tc.mode {
			t.Errorf("mode %q for %s", mode, tc.addr)
		}
	}
	root := "root " + nodeSiteDir + "/pingpulse/current;"
	redirect := "return 301 https://pl.example.org$request_uri;"
	for _, http := range []string{
		"location ^~ /.well-known/acme-challenge/ { " + root + " try_files $uri =404; } location / { " + redirect + " }",
		root + " location /.well-known/acme-challenge/ { try_files $uri =404; }",
		root + " index index.html; location / { try_files $uri $uri/ =404; }",
		"return 308 https://pl.example.org$request_uri;",
	} {
		body := strings.Replace(raw, redirect, http, 1)
		if _, state := flowSiteTemplates(b, body, ips, v4, v6); state != "staged" {
			t.Errorf("rejected %s", http)
		}
	}
	original, originalBinding, originalIPs := legacyFixture(t)
	with443 := strings.Replace(original, "8.8.8.8:8443", "8.8.8.8:443", 1)
	if _, state := flowSiteTemplates(originalBinding, with443, originalIPs, false, false); state != "staged" {
		t.Fatal("public 443 plus loopback 8443 must be staged")
	}
}

func TestPublicSiteRejectsUnmanaged(t *testing.T) {
	raw, b, ips, v4, v6 := publicFixture(t, "po-1")
	for name, edit := range map[string][2]string{
		"other secondary name":  {"listen 80;\n    server_name pl.example.org;", "listen 80; server_name bad.example.org;"},
		"second alias":          {"listen 80;", "listen 80; server_name other.example.org;"},
		"secondary TLS":         {"listen 80;", "listen 80; listen 443 ssl http2;"},
		"second root":           {"listen 80;", "listen 80; root /other;"},
		"redirect host":         {"https://pl.example.org", "https://pl.example.org.other.test"},
		"redirect variable":     {"https://pl.example.org", "https://$host"},
		"alias":                 {"return 301", "location /.well-known/acme-challenge/ { alias /tmp; } return 301"},
		"secondary location":    {"listen 80;", "listen 80; location /api { return 200; }"},
		"third server":          {"listen 80;", "listen 80; } server { listen 80;"},
		"foreign IPv4":          {"0.0.0.0:443", "8.8.4.4:443"},
		"foreign IPv6":          {"[2606:4700:4700::1111]", "[2606:4700:4700::2222]"},
		"foreign port":          {"0.0.0.0:8443", "8.8.4.4:8443"},
		"extra port":            {"listen 0.0.0.0:8443", "listen 1234; listen 0.0.0.0:8443"},
		"overlapping 443":       {"listen 0.0.0.0:443", "listen 8.8.8.8:443 ssl http2; listen 0.0.0.0:443"},
		"wrong ssl":             {"0.0.0.0:8443 ssl http2", "0.0.0.0:8443"},
		"extra option":          {"0.0.0.0:443 ssl http2", "0.0.0.0:443 ssl http2 reuseport"},
		"overlapping 8443":      {"listen 0.0.0.0:8443", "listen 127.0.0.1:8443 ssl http2; listen 0.0.0.0:8443"},
		"foreign certificate":   {"pl.example.org/fullchain", "bad.example.org/fullchain"},
		"foreign key":           {"pl.example.org/privkey", "bad.example.org/privkey"},
		"foreign root":          {"pingpulse/current", "pingpulse/../other/current"},
		"proxy":                 {"try_files", "proxy_pass http://app; try_files"},
		"include":               {"index index.html;", "index index.html; include mime.types;"},
		"extra location":        {"location /", "location /custom { return 404; } location /"},
		"index proxy":           {"location /", "location = /index.html { proxy_pass http://app; } location /"},
		"residual":              {"listen 80;", "listen 80; set $foo 1;"},
		"comment":               {"listen 80;", "listen 80; # ignore"},
		"missing closing brace": {";\n}\n", ";\n"},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(raw, edit[0], edit[1], 1)
			if _, state := flowSiteTemplates(b, bad, ips, v4, v6); raw == bad || state != "" {
				t.Fatalf("expected rejection, got %q", state)
			}
		})
	}
}

func fakeSiteSockets(site legacyFlowSite, worker int) siteSockets {
	s := siteSockets{owners: map[string]bool{"master": true}, master: "master", workers: map[string]bool{fmt.Sprint(worker): true}, counts: map[string]int{}}
	for _, addr := range site.https {
		s.counts[addr]++
	}
	for _, addr := range site.tls {
		s.counts[addr]++
	}
	if site.http4 {
		s.counts["0.0.0.0:80"]++
	}
	if site.http6 {
		s.counts["[::]:80"]++
	}
	if site.backend != "" {
		s.counts[site.backend+":8080"]++
	}
	return s
}

func TestLegacyPublicSiteCheck(t *testing.T) {
	for _, node := range []string{"po-1", "ne-1", "ne-2"} {
		raw, b, ips, v4, v6 := publicFixture(t, node)
		f, state := flowSiteTemplates(b, raw, ips, v4, v6)
		for _, failure := range []string{"none", "local", "public", "listeners"} {
			local, public := 0, 0
			fail := func(k string) error {
				if failure == k {
					return errors.New(k)
				}
				return nil
			}
			ops := flowSiteOps{
				sockets:     func(context.Context) (siteSockets, error) { return fakeSiteSockets(f.legacy, 1), fail("listeners") },
				probe:       func(context.Context) error { local++; return fail("local") },
				probePublic: func(context.Context) error { public++; return fail("public") },
			}
			r := webConfigResult{Content: raw}
			err := r.transitionSite(t.Context(), f, state, "flow_check", "", 0, 0600, ops)
			want := failure == "none" || failure == "local" && state != "staged"
			if (err == nil) != want || r.Valid != want || r.Applied || r.Content != raw || want && (r.FlowMode != state || !r.LegacyPublic || public != 1 || (local == 1) != (node == "po-1")) {
				t.Fatalf("%s %s local=%d public=%d err=%v", node, failure, local, public, err)
			}
		}
	}
}

func TestPublicNormalize(t *testing.T) {
	for _, tc := range []string{"success", "changed", "stale", "expired", "missing listeners", "wrong owner", "TLS", "bad backup", "nginx test", "reload", "worker", "public probe", "edited", "canceled"} {
		t.Run(tc, func(t *testing.T) {
			raw, b, ips, v4, v6 := publicFixture(t, "po-1")
			f, mode := flowSiteTemplates(b, raw, ips, v4, v6)
			stages := f.publicSteps(raw)
			if len(stages) != 4 || !strings.Contains(stages[1].body, "0.0.0.0:443 ssl http2 reuseport;") || !strings.Contains(stages[2].body, "8.8.8.8:443 ssl http2 reuseport;") {
				t.Fatal("unsafe wildcard handoff")
			}
			dir, path := t.TempDir(), filepath.Join(t.TempDir(), "site.conf")
			write := func(p, s string) {
				t.Helper()
				if err := os.WriteFile(p, []byte(s), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(path, raw)
			hash := fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
			backup := filepath.Join(dir, ".selfsteal-"+hash+".conf.bak")
			r := webConfigResult{Path: path, Revision: hash, Content: raw}
			deadline := time.Now().Unix() + 45
			rev := hash
			switch tc {
			case "stale":
				rev = "old"
			case "expired":
				deadline -= 90
			case "bad backup":
				write(backup, "other")
			case "changed":
				write(path, "custom")
			}
			failure := errors.New("injected")
			requests, tests, current := 0, 0, 0
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ops := flowSiteOps{
				dir:    dir,
				verify: func(context.Context, string, string) error { return nil },
				sockets: func(c context.Context) (siteSockets, error) {
					sockets := fakeSiteSockets(stages[current].site, requests)
					if tc == "missing listeners" {
						delete(sockets.counts, "0.0.0.0:8443")
					}
					if tc == "wrong owner" {
						return siteSockets{}, failure
					}
					if tc == "worker" && requests == 1 {
						cancel()
						return fakeSiteSockets(stages[0].site, 0), nil
					}
					return sockets, nil
				},
				probe: func(context.Context) error {
					if tc == "TLS" {
						return failure
					}
					return nil
				},
				probePublic: func(context.Context) error {
					if tc == "public probe" && current == 3 {
						return failure
					}
					return nil
				},
				check: func(context.Context) error {
					tests++
					info, e := os.Stat(backup)
					if e != nil || info.Mode().Perm() != 0600 || !siteStillMatches(backup, raw) {
						t.Fatal("missing or unsafe backup")
					}
					if tc == "nginx test" && tests == 2 {
						return failure
					}
					return nil
				},
				reload: func(c context.Context) error {
					requests++
					if tc == "reload" && requests == 2 {
						return failure
					}
					if tc == "edited" && requests == 2 {
						write(path, "custom")
						return failure
					}
					if tc == "canceled" && requests == 2 {
						cancel()
						return failure
					}
					if c.Err() != nil {
						t.Fatal("rollback inherited cancelled context")
					}
					for i, stage := range stages {
						if siteStillMatches(path, stage.body) {
							current = i
							return nil
						}
					}
					t.Fatal("unknown configuration")
					return nil
				},
			}
			err := r.transitionSite(ctx, f, mode, "normalize_public", rev, deadline, 0600, ops)
			success := tc == "success"
			if (err == nil) != success || r.Valid != success || r.Applied != success {
				t.Fatalf("unexpected result %v", err)
			}
			want := raw
			if success {
				want = f.public
				if requests != 3 || tests != requests || r.FlowMode != "public" || r.LegacyPublic || r.Content != want || r.Revision != fmt.Sprintf("%x", sha256.Sum256([]byte(want))) {
					t.Fatalf("invalid result %d", requests)
				}
			} else if tc == "edited" || tc == "changed" {
				want = "custom"
			} else if current != 0 {
				t.Fatal("original site not restored")
			}
			if !siteStillMatches(path, want) {
				t.Fatalf("wrong file after %v", err)
			}
		})
	}
}

func TestSiteOwnershipAndWorkerChange(t *testing.T) {
	line := "LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=10,fd=5),(\"nginx\",pid=11,fd=5))\n"
	s, err := parseSiteSockets(line, "443")
	if err != nil || !s.owners["10"] || !s.owners["11"] {
		t.Fatal("missing socket owners")
	}
	for _, bad := range []string{"", strings.Replace(line, "nginx", "other", 1), strings.Replace(line, "pid=10", "pid=?", 1), strings.Replace(line, "LISTEN", "UNKNOWN", 1)} {
		if _, err := parseSiteSockets(bad, "443"); err == nil {
			t.Errorf("accepted missing or unknown owner %q", bad)
		}
	}
	before := siteSockets{master: "10", workers: map[string]bool{"11": true}}
	after := siteSockets{master: "10", workers: map[string]bool{"12": true}}
	if !after.replacedWorkers(before) {
		t.Fatal("missed worker change")
	}
	after.workers["11"] = true
	if after.replacedWorkers(before) {
		t.Fatal("old worker still accepting")
	}
	delete(after.workers, "11")
	after.master = "13"
	if after.replacedWorkers(before) {
		t.Fatal("unexpected master replacement")
	}
}

func TestCDNReadOnlyPath(t *testing.T) {
	b := siteBinding{Domain: "cdn.example.org", Slug: "inkdown"}
	path := nodeNginxDir + "/axottle-cdn-cdn.example.org.conf"
	if !registeredSitePath(b, path, "read") || registeredSitePath(b, path+".bak", "read") ||
		registeredSitePath(b, strings.Replace(path, b.Domain, "other.example.org", 1), "read") {
		t.Fatal("wrong CDN path")
	}
	for _, action := range []string{"apply", "inspect", "validate", "flow_check", "flow_stage", "normalize_local", "normalize_public"} {
		if registeredSitePath(b, path, action) {
			t.Fatalf("allowed %s for CDN origin", action)
		}
	}
}

func TestPublicNormalizationNeedsRegistration(t *testing.T) {
	p := nativePolicy{nodeServices: true, ReceiptDir: t.TempDir()}
	for _, raw := range []string{
		`{"action":"normalize_public","service":"nginx.service","version":"v1"}`,
		`{"action":"normalize_public","service":"nginx.service","version":"v1","content":"server {}"}`,
		`{"action":"normalize_public","service":"nginx.service","version":"v1","path":"/etc/nginx/conf.d/unregistered.conf"}`,
		`{"action":"normalize_public","service":"nginx.service","version":""}`,
		`{"action":"normalize_public","service":"caddy.service","version":"v1"}`,
	} {
		if r, err := inspectWebConfig(t.Context(), p, []byte(raw)); err == nil || r.Valid || r.Applied {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestPreserveVerifiedIPv6ListenerWithAOnlyDNS(t *testing.T) {
	raw, b, ips, v4, v6 := publicFixture(t, "po-1")
	onlyA := ips[:1]
	onInterface := func(ip netip.Addr) bool { return ip == ips[1] }
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{raw, true},
		{strings.Replace(raw, "2606:4700:4700::1111", "2606:4700:4700::2222", 1), false},
		{strings.Replace(raw, "0.0.0.0:8443", "[2606:4700:4700::2222]:8443", 1), false},
		{strings.Replace(raw, "listen [", "include app.conf; listen [", 1), false},
	} {
		allowed := existingSiteIPv6(tc.raw, onlyA, onInterface)
		f, mode := flowSiteTemplates(b, tc.raw, allowed, v4, v6)
		if !tc.valid {
			if mode != "" {
				t.Fatal("unconfirmed binding")
			}
			continue
		}
		if mode != "staged" || !strings.Contains(f.public, "listen [2606:4700:4700::1111]:443 ssl http2;") {
			t.Fatal("dropped assigned IPv6")
		}
		canonical := existingSiteIPv6(f.public, onlyA, onInterface)
		again, state := flowSiteTemplates(b, f.public, canonical, v4, v6)
		if state != "public" || again.legacy.managed() {
			t.Fatal("canonical public did not round-trip")
		}
	}
	if len(existingSiteIPv6(raw, onlyA, func(netip.Addr) bool { return false })) != 1 ||
		len(existingSiteIPv6(strings.Replace(raw, "[2606:4700:4700::1111]", "[::]", 1), onlyA, onInterface)) != 1 ||
		len(existingSiteIPv6(raw, nil, onInterface)) != 0 {
		t.Fatal("extended DNS without interface proof")
	}
}
