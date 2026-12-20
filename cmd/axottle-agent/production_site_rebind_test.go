package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSiteRebindModes(t *testing.T) {
	b := siteBinding{Domain: "old.example.org", Slug: "textbench"}
	ips := []netip.Addr{netip.MustParseAddr("5.6.7.8")}
	f, _ := flowSiteTemplates(b, "listen 127.0.0.1:8080;", ips, true, true)
	for mode, body := range map[string]string{"public": f.public, "local": f.local, "plain": f.plain, "guarded": strings.Replace(f.plain, "    server_name", siteTLSConfig(b.Domain, ips[0].String())+"    server_name", 1)} {
		next, state, e := movedSiteConfig(b, body, "new.example.org", ips)
		if e != nil || state != mode || strings.Contains(next, b.Domain) || !strings.Contains(next, "server_name new.example.org;") || !strings.Contains(next, "127.0.0.2:8080;") || strings.Contains(next, "5.6.7.8:443") != (mode == "public") || strings.Contains(next, "127.0.0.1:8443") != (mode == "local") {
			t.Fatal(mode, e, next)
		}
	}
	for _, raw := range []string{f.staged, f.public + "# user", strings.Replace(f.public, "5.6.7.8", "8.7.6.5", 1)} {
		if _, _, e := movedSiteConfig(b, raw, "new.example.org", ips); e == nil {
			t.Fatal("unrecognized vhost changed")
		}
	}
}
func TestSiteRebindRollback(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "old.conf"), filepath.Join(dir, "new.conf")
	if e := os.WriteFile(from, []byte("original"), 0644); e != nil {
		t.Fatal(e)
	}
	count := 0
	rt := siteRuntime{check: func(context.Context) error { return nil }, reload: func(context.Context) error { count++; return nil }}
	verify := func() error { return errors.New("bad certificate") }
	if rt.switchVhost(t.Context(), from, to, "original", "new", verify) == nil || count != 2 {
		t.Fatal(count)
	}
	if raw, e := os.ReadFile(from); e != nil || string(raw) != "original" {
		t.Fatal(e)
	}
	if _, e := os.Stat(to); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	if e := os.WriteFile(to, []byte("foreign"), 0644); e != nil {
		t.Fatal(e)
	}
	if rt.switchVhost(t.Context(), from, to, "original", "new", verify) == nil || count != 2 {
		t.Fatal("overwrote a different file")
	}
}
func TestCrowdSecRequiresLAPI(t *testing.T) {
	for _, test := range []struct{ active, api bool }{{true, true}, {false, true}, {true, false}} {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		err := crowdSecReady(ctx, func(_ context.Context, prog string, args ...string) (string, bool) {
			calls++
			if prog == "systemctl" {
				if !test.active {
					cancel()
					return "failed", false
				}
				return "active", true
			}
			if prog != "/usr/bin/cscli" || strings.Join(args, " ") != "lapi status" {
				t.Fatal(prog, args)
			}
			cancel()
			return "", test.api
		})
		cancel()
		if (err == nil) != (test.active && test.api) || (calls == 2) != test.active {
			t.Fatal(test, calls, err)
		}
	}
}

// Only run with a disposable network namespace, Nginx and fixture certificates.
func TestSiteRebindLinux(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_REBIND_SANDBOX") != "1" {
		t.Skip("requires disposable Nginx with fixture certificates")
	}
	if raw, err := os.ReadFile("/run/axottle-site-sandbox"); err != nil || string(raw) != "isolated\n" {
		t.Fatal("sandbox marker")
	}
	ctx := t.Context()
	p := nativePolicy{nodeServices: true, ReceiptDir: t.TempDir()}
	b := siteBinding{Domain: "old.example.org", Slug: "textbench"}
	rt := productionSiteRuntime()
	dir := filepath.Join(rt.base, b.Slug)
	records := filepath.Join(dir, ".source-receipts")
	if e := os.MkdirAll(records, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(filepath.Join(dir, "versions", "v1"), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "versions", "v1", "index.html"), []byte("TextBench"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("versions/v1", filepath.Join(dir, "current")); e != nil {
		t.Fatal(e)
	}
	if e := persistServiceReceipt(p.ReceiptDir, filepath.Join(p.ReceiptDir, "published-sites.json"), sitePolicy{"site": b}); e != nil {
		t.Fatal(e)
	}
	if e := persistServiceReceipt(records, filepath.Join(records, "site-domain"), b.Domain); e != nil {
		t.Fatal(e)
	}
	f, _ := flowSiteTemplates(b, "listen 127.0.0.1:8080;", []netip.Addr{netip.MustParseAddr("5.6.7.8")}, true, true)
	if e := os.WriteFile(siteConfigPath(rt.conf, b.Domain), []byte(f.public), 0644); e != nil {
		t.Fatal(e)
	}
	if e := nginxCall(ctx, "nginx", "-t"); e != nil {
		t.Fatal(e)
	}
	if e := nginxCall(ctx, "nginx", "-g", "daemon on;"); e != nil {
		t.Fatal(e)
	}
	q := siteRebindRequest{Action: "site_rebind", DomainID: "nd_new", Domain: "new.example.org", From: b.Domain, Version: "v1", Deployment: "site", Deadline: time.Now().Unix() + 80}
	raw, _ := json.Marshal(q)
	for i := 0; i < 2; i++ {
		result, e := inspectWebConfig(ctx, p, raw)
		if e != nil || !result.Applied || result.Domain != q.Domain || result.FlowMode != "public" {
			t.Fatal(result, e)
		}
	}
	if _, e := os.Lstat(siteConfigPath(rt.conf, b.Domain)); !os.IsNotExist(e) {
		t.Fatal("old config left")
	}
	bindings, e := activeSiteBindings(p)
	if e != nil || bindings["site"].Domain != q.Domain || existingSiteIP(q.Domain) != secondarySiteIP {
		t.Fatal(bindings, e)
	}
	if e := replaceNodeFile(siteConfigPath(rt.conf, q.Domain), []byte(strings.ReplaceAll(f.public, b.Domain, q.Domain)), 0644); e != nil {
		t.Fatal(e)
	}
	if e := rt.reload(ctx); e != nil {
		t.Fatal(e)
	}
	time.Sleep(500 * time.Millisecond)
	if e := prepareCrowdSec(ctx, p); e != nil || existingSiteIP(q.Domain) != secondarySiteIP {
		t.Fatal("legacy port migration", e)
	}
}
