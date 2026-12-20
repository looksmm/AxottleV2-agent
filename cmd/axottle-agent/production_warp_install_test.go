package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestWarpInstallPolicyMatchesPanel(t *testing.T) {
	proxy := &warpControl{Backend: "cloudflare_proxy", ProxyPort: 40000}
	ok := []byte(`{"backend":"auto","port":40000,"check_only":false,"with_psiphon":true,"psiphon_host":"127.0.0.1","psiphon_port":1080}`)
	req, err := decodeWarpInstall(ok, proxy)
	if err != nil || req.Backend != "cloudflare_proxy" || !req.WithPsiphon {
		t.Fatal(req, err)
	}
	for _, raw := range []string{`{"backend":"native_wireguard"}`, `{"port":1234}`, `{"with_psiphon":true,"psiphon_port":40000}`, `{"port":0}`, `{"psiphon_host":"example.org"}`, `{"accept_cli_terms":true}`, `{"allow_install":true}`, `{"check_only":true,"install_url":"https://example.org"}`} {
		if _, err := decodeWarpInstall([]byte(raw), proxy); err == nil {
			t.Fatal(raw)
		}
	}
	wg := &warpControl{Backend: "native_wireguard", Interface: "warp"}
	if _, err := decodeWarpInstall([]byte(`{"interface":"other"}`), wg); err == nil {
		t.Fatal("unbound WireGuard interface")
	}
	if _, err := decodeWarpInstall(ok, nil); err == nil {
		t.Fatal("missing node enrollment")
	}
}

func TestWarpPackageSuite(t *testing.T) {
	for _, tc := range []struct {
		id, suite string
		allow     bool
	}{{"ubuntu", "resolute", true}, {"ubuntu", "noble", true}, {"debian", "trixie", true}, {"debian", "noble", false}, {"ubuntu", "other", false}} {
		got, err := warpSuite([]byte("ID=" + tc.id + "\nVERSION_CODENAME=\"" + tc.suite + "\"\n"))
		if (err == nil) != tc.allow || tc.allow && got != tc.suite {
			t.Fatal(tc, got, err)
		}
	}
}

// Explicit Linux integration. Fresh installation is restricted to an empty
// disposable container. The existing-node mode only has read permissions in
// the Agent policy and requires both real proxy exits to pass HTTPS.
func TestLinuxWarpInstallationQueue(t *testing.T) {
	mode := os.Getenv("AXOTTLE_TEST_WARP_INSTALL")
	if mode == "" {
		t.Skip("requires a dedicated WARP acceptance environment")
	}
	fresh := mode == "fresh-proxy"
	if !fresh && mode != "existing-proxy" {
		t.Fatal("unknown acceptance mode")
	}
	if fresh {
		if _, err := os.Stat("/.dockerenv"); err != nil || warpCLIPath() != "" {
			t.Fatal("fresh installation requires an empty Docker container")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	route := func() string {
		t.Helper()
		var out string
		for _, family := range []string{"-4", "-6"} {
			raw, ok := nodeStatusCommand(ctx, "ip", family, "-j", "route", "show", "default")
			if !ok {
				t.Fatal("cannot read default route")
			}
			out += raw
		}
		return out
	}
	initialRoute := route()
	c := &warpControl{Backend: "cloudflare_proxy", AcceptTerms: true, AllowInstall: fresh}
	identity := func() string {
		t.Helper()
		raw, ok := c.cli(ctx, warpCLIPath(), "--json", "registration", "show")
		var reg struct{ ID string }
		if !ok || json.Unmarshal([]byte(raw), &reg) != nil || reg.ID == "" {
			t.Fatal("missing device registration")
		}
		return reg.ID
	}
	before := ""
	if !fresh {
		before = identity()
	}
	jobs := make(chan productionTask, 1)
	results := make(chan productionResult, 1)
	const token = "axa_disposable_native_install_queue_registration"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/agent/v1/heartbeat":
			w.WriteHeader(200)
		case "/agent/v1/tasks/poll":
			json.NewEncoder(w).Encode(<-jobs)
		default:
			if !strings.HasPrefix(r.URL.Path, "/agent/v1/tasks/") || !strings.HasSuffix(r.URL.Path, "/result") {
				w.WriteHeader(404)
				return
			}
			var response productionResult
			if json.NewDecoder(r.Body).Decode(&response) != nil {
				w.WriteHeader(400)
				return
			}
			results <- response
			w.WriteHeader(200)
		}
	}))
	defer server.Close()
	run := func(id string, check, psiphon, want bool) {
		t.Helper()
		req, _ := json.Marshal(warpInstallRequest{Backend: "auto", Port: 40000, Interface: "warp", PsiphonHost: "127.0.0.1", PsiphonPort: 1080, WithPsiphon: psiphon, CheckOnly: check})
		jobs <- productionTask{ID: id, Kind: "warp.install", Payload: req}
		err := nativeQueueOnce(ctx, server.Client(), server.URL, token, nativePolicy{WarpControl: c})
		var response productionResult
		select {
		case response = <-results:
		default:
			t.Fatalf("missing result for %s: %v", id, err)
		}
		if (err == nil) != want || (response.Status == "succeeded") != want {
			t.Fatalf("queue task %s %s: %v", id, response.Status, err)
		}
		b, _ := json.Marshal(response.Result)
		if want && (!bytes.Contains(b, []byte("WARP HTTPS verified")) || (psiphon && !bytes.Contains(b, []byte("Psiphon HTTPS verified")))) {
			t.Fatal("missing proof of requested exit")
		}
	}
	if fresh {
		run("check-before-install", true, false, false)
		busy, err := net.Listen("tcp4", "127.0.0.1:40000")
		if err != nil {
			t.Fatal(err)
		}
		run("occupied-port", false, false, false)
		busy.Close()
		if warpCLIPath() != "" {
			t.Fatal("check_only installed a package")
		}
		run("missing-psiphon-check", true, true, false)
		if warpCLIPath() != "" {
			t.Fatal("combined task made partial changes")
		}
	}
	run("first-install", false, !fresh, true)
	registered := identity()
	if before != "" && registered != before {
		t.Fatal("replaced existing registration")
	}
	run("first-install", false, !fresh, true)
	run("check-after-install", true, !fresh, true)
	if identity() != registered || route() != initialRoute {
		t.Fatal("registration or host default route changed during replay")
	}
	if fresh {
		path := warpCLIPath()
		if _, ok := c.cli(ctx, path, "disconnect"); !ok {
			t.Fatal("fixture disconnect failed")
		}
		for i := 0; i < 20 && cliState(ctx, path, true) != "Disconnected"; i++ {
			time.Sleep(250 * time.Millisecond)
		}
		if _, ok := c.cli(ctx, path, "proxy", "port", "40001"); !ok {
			t.Fatal("could not simulate another operator's proxy port")
		}
		run("foreign-port", false, false, false)
		for _, k := range []string{"warp.connect", "warp.disconnect"} {
			r := executeProductionTask(ctx, productionTask{Kind: k, Payload: []byte(`{"backend":"cloudflare_proxy"}`)}, nativePolicy{WarpControl: c})
			if r.Status != "failed" {
				t.Fatalf("accepted %s for another proxy port", k)
			}
		}
		state, e := c.proxyState(ctx, path)
		if e != nil || state.Port != 40001 || state.Status != "Disconnected" || identity() != registered {
			t.Fatal("altered existing proxy settings", e)
		}
		if _, ok := c.cli(ctx, path, "proxy", "port", "40000"); !ok {
			t.Fatal("could not restore the fixture's port")
		}
		run("reconnect", false, false, true)
		if identity() != registered || route() != initialRoute {
			t.Fatal("changed the registration or host route after reconnect")
		}
	}

	t.Log("verified Cloudflare exit, stable registration and IPv4/IPv6 default routes; a repeated job completed")
}

func TestInstallDiagnosticsDoNotInventConsent(t *testing.T) {
	p := nativePolicy{WarpControl: &warpControl{Backend: "cloudflare_proxy"}}
	got := executeProductionTask(t.Context(), productionTask{Kind: "warp.install", Payload: []byte(`{"accept_cli_terms":true}`)}, p)
	if got.Status != "failed" || strings.Contains(got.Error, "https://") {
		t.Fatalf("unexpected result %+v", got)
	}
}
