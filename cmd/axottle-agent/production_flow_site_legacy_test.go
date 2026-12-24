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

func legacyFixture(t *testing.T) (string, siteBinding, []netip.Addr) {
	t.Helper()
	raw, err := os.ReadFile("testdata/selfsteal-legacy.conf")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), siteBinding{Slug: "fileforge", Domain: "ip.example.org"}, []netip.Addr{netip.MustParseAddr("8.8.8.8")}
}

func TestLegacyLocalSite(t *testing.T) {
	raw, b, ips := legacyFixture(t)
	for _, current := range []string{
		raw,
		strings.Join(strings.Fields(raw), " "),
		strings.ReplaceAll(raw, " ", "\r\n\t"),
		strings.Replace(raw, "127.0.0.1:8080", "127.0.0.2:8080", 1),
		strings.Replace(raw, "127.0.0.1:8080", "8.8.8.8:8080", 1),
		strings.Replace(raw, "listen 8.8.8.8:8443 ssl http2;", "", 1),
		strings.Replace(raw, "ssl_protocols TLSv1.3;", "", 1),
		strings.Replace(raw, "/index.html;", "/index.html =404;", 1),
		strings.Replace(raw, "/index.html;", "=404;", 1),
	} {
		f, mode := flowSiteTemplates(b, current, ips, false, false)
		if mode != "local" || f.legacy.backend == "" {
			t.Fatalf("missed legacy site %q", current)
		}
		for _, action := range []string{"flow_release", "flow_stage", "flow_restore"} {
			if next, _ := f.next(mode, action); next != "" {
				t.Fatalf("%s would change the legacy site", action)
			}
		}
		next, mode := f.next(mode, "normalize_local")
		if mode != "local" || next != f.local || !strings.Contains(next, "listen 127.0.0.1:8443 ssl http2;") ||
			strings.Count(next, "listen ") != 2 || strings.Contains(next, "ssl_protocols") || strings.Contains(next, "8.8.8.8") {
			t.Fatalf("wrong local template: %q", next)
		}
		want := primarySiteIP
		if !strings.Contains(current, "127.0.0.1:8080") {
			want = secondarySiteIP
		}
		if siteListenIP(next) != want {
			t.Fatal("wrong canonical HTTP backend")
		}
		again, mode := flowSiteTemplates(b, next, ips, false, false)
		if mode != "local" || again.legacy.backend != "" {
			t.Fatal("output not canonical")
		}
		for _, state := range []string{"plain", "public", "local", "staged"} {
			if next, _ := again.next(state, "normalize_local"); next != "" {
				t.Fatal("normalization accepted a non-legacy site")
			}
		}
	}
}

func TestLegacySiteRejectsOtherDirectives(t *testing.T) {
	raw, b, ips := legacyFixture(t)
	for name, change := range map[string][2]string{
		"proxy":              {"try_files", "proxy_pass http://app; try_files"},
		"include":            {"index index.html;", "index index.html; include /etc/nginx/*.conf;"},
		"location":           {"location /", "location /api { return 200; } location /"},
		"duplicate location": {"location /", "location / { try_files $uri $uri/ =404; } location /"},
		"server":             {"server {", "server {} server {"},
		"trailing":           {"\n}\n", "\n}\nserver {}"},
		"public":             {"8.8.8.8:8443", "8.8.4.4:8443"},
		"wildcard":           {"8.8.8.8:8443", "8443"},
		"foreign 443":        {"8.8.8.8:8443", "8.8.4.4:443"},
		"extra http":         {"listen 8.8.8.8", "listen 80; listen 8.8.8.8"},
		"remote backend":     {"127.0.0.1:8080", "8.8.4.4:8080"},
		"duplicate backend":  {":8080;", ":8080; listen 127.0.0.2:8080;"},
		"duplicate public":   {"listen 8.8.8.8", "listen 8.8.8.8:8443 ssl http2; listen 8.8.8.8"},
		"no local":           {"listen 127.0.0.1:8443 ssl http2;", ""},
		"certificate":        {"ip.example.org/fullchain", "other.example.org/fullchain"},
		"key":                {"ip.example.org/privkey", "other.example.org/privkey"},
		"domain":             {"server_name ip.", "server_name other."},
		"root":               {"/fileforge/current", "/other/current"},
		"TLS":                {"TLSv1.3", "TLSv1.2 TLSv1.3"},
		"repeated TLS":       {"TLSv1.3;", "TLSv1.3; ssl_protocols TLSv1.3;"},
		"comment":            {"location /", "# location /"},
		"control":            {"server_name ", "server_name\v"},
		"unicode":            {"server_name ", "server_name\u00a0"},
		"escape":             {"index.html;", "index.html\\;"},
		"missing semicolon":  {"index.html;", "index.html"},
		"missing brace":      {"\n}\n", "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(raw, change[0], change[1], 1)
			if _, mode := flowSiteTemplates(b, bad, ips, false, false); bad == raw || mode != "" {
				t.Fatalf("expected rejection of %q, got %q", bad, mode)
			}
		})
	}
}

func TestLegacySiteTransition(t *testing.T) {
	raw, b, ips := legacyFixture(t)
	f, mode := flowSiteTemplates(b, raw, ips, false, false)
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
	for _, tc := range []struct {
		name, calls string
		success     bool
	}{
		{"check", "probe", true},
		{"check failed", "probe", false},
		{"normalize", "probe before test reload after probe", true},
		{"stale", "", false},
		{"expired", "", false},
		{"too late", "", false},
		{"preflight", "probe", false},
		{"socket conflict", "probe before", false},
		{"backup conflict", "probe before", false},
		{"concurrent edit", "probe before", false},
		{"invalid nginx", "probe before test test reload probe", false},
		{"reload failed", "probe before test reload test reload probe", false},
		{"public still up", "probe before test reload after test reload probe", false},
		{"bad index", "probe before test reload after probe test reload probe", false},
		{"edited during reload", "probe before test reload", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(t.TempDir(), "site.conf")
			backup := filepath.Join(dir, ".selfsteal-"+hash+".conf.bak")
			write := func(name, text string) {
				t.Helper()
				if err := os.WriteFile(name, []byte(text), 0640); err != nil {
					t.Fatal(err)
				}
			}
			read := func(name string) string {
				t.Helper()
				data, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				return string(data)
			}
			write(path, raw)
			r := webConfigResult{Path: path, Content: raw, Revision: hash}
			action, revision, deadline := "normalize_local", hash, time.Now().Unix()+45
			switch tc.name {
			case "check", "check failed":
				action = "flow_check"
			case "stale":
				revision = "stale"
			case "expired":
				deadline -= 50
			case "too late":
				deadline += 60
			case "backup conflict":
				write(backup, "other")
			case "concurrent edit":
				write(path, "other")
			}
			var calls []string
			failure := errors.New("test failure")
			ops := flowSiteOps{
				dir: dir,
				probe: func(context.Context) error {
					calls = append(calls, "probe")
					if tc.name == "check failed" || tc.name == "preflight" || tc.name == "bad index" && read(path) == f.local {
						return failure
					}
					return nil
				},
				listeners: func(_ context.Context, site legacyFlowSite, after bool) error {
					if len(site.tls) != 2 || site.tls[1] != "8.8.8.8:8443" {
						t.Fatal("wrong listener")
					}
					if after {
						calls = append(calls, "after")
					} else {
						calls = append(calls, "before")
					}
					if tc.name == "socket conflict" || tc.name == "public still up" && after {
						return failure
					}
					return nil
				},
				check: func(context.Context) error {
					calls = append(calls, "test")
					if st, err := os.Stat(backup); err != nil || st.Mode().Perm() != 0600 || read(backup) != raw {
						t.Fatal("missing or incorrect backup")
					}
					if tc.name == "invalid nginx" && read(path) == f.local {
						return failure
					}
					return nil
				},
				reload: func(context.Context) error {
					calls = append(calls, "reload")
					if tc.name == "edited during reload" {
						write(path, "other")
						return failure
					}
					if tc.name == "reload failed" && read(path) == f.local {
						return failure
					}
					return nil
				},
			}
			err := r.transitionSite(t.Context(), f, mode, action, revision, deadline, 0640, ops)
			if (err == nil) != tc.success || r.Valid != tc.success || r.Applied != (tc.name == "normalize") ||
				strings.Join(calls, " ") != tc.calls || tc.success && r.FlowMode != "local" {
				t.Fatalf("valid=%t applied=%t calls=%v err=%v", r.Valid, r.Applied, calls, err)
			}
			want := raw
			switch tc.name {
			case "normalize":
				want = f.local
				if r.Content != want || r.Revision != fmt.Sprintf("%x", sha256.Sum256([]byte(want))) {
					t.Fatal("incorrect revision or content")
				}
			case "concurrent edit", "edited during reload":
				want = "other"
			case "check", "check failed":
				if _, err := os.Stat(backup); !os.IsNotExist(err) {
					t.Fatal("check was not read-only")
				}
			}
			if read(path) != want {
				t.Fatal("unexpected file after transition")
			}
		})
	}
}

func TestNormalizeRequiresRegisteredSite(t *testing.T) {
	p := nativePolicy{nodeServices: true, ReceiptDir: t.TempDir()}
	for _, task := range []string{
		`{"service":"nginx.service","action":"normalize_local","version":"v1"}`,
		`{"service":"nginx.service","action":"normalize_local","path":"/etc/nginx/conf.d/unregistered.conf","version":"v1"}`,
		`{"service":"nginx.service","action":"normalize_local","version":"v1","content":"server {}"}`,
		`{"service":"nginx.service","action":"normalize_local","version":""}`,
		`{"service":"caddy.service","action":"normalize_local","version":"v1"}`,
	} {
		if r, err := inspectWebConfig(t.Context(), p, []byte(task)); err == nil || r.Valid || r.Applied {
			t.Errorf("accepted %q", task)
		}
	}
}

func TestLocalSiteTLSListeners(t *testing.T) {
	local := "LISTEN 0 511 127.0.0.1:8443 0.0.0.0:* users:((\"nginx\",pid=12,fd=7),(\"nginx\",pid=14,fd=7))\n"
	public := strings.Replace(local, "127.0.0.1", "8.8.8.8", 1)
	if !siteTLSListenersMatch(local+public, "8.8.8.8:8443") || !siteTLSListenersMatch(local, "") {
		t.Fatal("expected Nginx")
	}
	for _, s := range []string{"", local + public, public, local + local, strings.Replace(local, "nginx", "other", 1), strings.Replace(local, "127.0.0.1", "*", 1)} {
		if siteTLSListenersMatch(s, "") {
			t.Fatalf("unexpected owner or address accepted: %q", s)
		}
	}
}
