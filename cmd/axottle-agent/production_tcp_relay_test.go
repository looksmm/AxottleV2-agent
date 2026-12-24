package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/AxottleV2-sdk/tcprelay"
)

func TestRelayRefusesUnknownOwnership(t *testing.T) {
	c := tcprelay.Config{ListenIP: "1.2.3.4", TargetIP: "5.6.7.8", ServerName: "bridge.example.org", Port: 443, Limit: 256}
	if !c.Valid() {
		t.Fatal("fixture")
	}
	m := relayManager{dir: t.TempDir(), unit: relayUnit, owner: "node"}
	paths := []string{filepath.Join(m.dir, m.unit+".socket"), filepath.Join(m.dir, m.unit+".service")}
	for i, body := range m.units(c) {
		if err := writeNewUnit(paths[i], body); err != nil {
			t.Fatal(err)
		}
		if err := writeNewUnit(paths[i], "new"); err == nil {
			t.Fatal("overwritten")
		}
	}
	q := c
	q.TargetIP = "1.1.1.1"
	if err := m.run(t.Context(), q, "relay.remove"); err == nil {
		t.Fatal("removed different destination")
	}
	m.owner = "someone-else"
	if err := m.run(t.Context(), c, "relay.apply"); err == nil {
		t.Fatal("updated foreign service")
	}
	b, _ := json.Marshal(c)
	for _, kind := range []string{"relay.apply", "relay.remove"} {
		if r := executeProductionTask(t.Context(), productionTask{Kind: kind, Payload: b}, nativePolicy{}); r.Status != "failed" {
			t.Fatal("replay allowed")
		}
	}
}

// Opt in only on a disposable Linux VM. The production task validates public
// addresses. This fixture calls the unit manager directly with loopback peers.
func TestRelaySystemdLoopback(t *testing.T) {
	if os.Getenv("AXOTTLE_RELAY_LAB") != "loopback-only" {
		t.Skip("requires disposable systemd VM")
	}
	l, e := net.Listen("tcp4", "127.0.0.2:443")
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "relay-ok") }))
	srv.Listener.Close()
	srv.Listener = l
	srv.StartTLS()
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 4 * time.Second
	client.Transport.(*http.Transport).DisableKeepAlives = true
	client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
	c := tcprelay.Config{ListenIP: "127.0.0.1", Port: 31887, TargetIP: "127.0.0.2", Limit: 32}
	probe := func(ctx context.Context, public bool) error {
		addr := "127.0.0.2:443"
		if public {
			addr = "127.0.0.1:31887"
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/", nil)
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if raw, e := io.ReadAll(res.Body); e != nil || string(raw) != "relay-ok" {
			return errors.New("bad payload")
		}
		return nil
	}
	m := relayManager{"/etc/systemd/system", fmt.Sprintf("axottle-test-relay-%d", os.Getpid()), "test", runSystemctl, probe}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if e := m.run(ctx, c, "relay.remove"); e != nil {
			t.Error(e)
		}
	}()
	occupied, err := net.Listen("tcp4", "127.0.0.1:31887")
	if err != nil {
		t.Fatal(err)
	}
	err = m.run(t.Context(), c, "relay.apply")
	occupied.Close()
	if err == nil || !strings.Contains(err.Error(), "занят") {
		t.Fatalf("port conflict: %v", err)
	}
	m.probe = func(_ context.Context, public bool) error {
		if public {
			return errors.New("test failure")
		}
		return nil
	}
	if e := m.run(t.Context(), c, "relay.apply"); e == nil || !strings.Contains(e.Error(), "test failure") {
		t.Fatalf("failed rollback: %v", e)
	}
	if _, err := os.Stat(filepath.Join(m.dir, m.unit+".socket")); !os.IsNotExist(err) {
		t.Fatal("socket survived rollback")
	}
	m.probe = probe
	for i := 0; i < 2; i++ {
		if e := m.run(t.Context(), c, "relay.apply"); e != nil {
			t.Fatal(e)
		}
	}
	if err = m.run(t.Context(), c, "relay.inspect"); err != nil {
		t.Fatal(err)
	}
	if err = probe(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("AXOTTLE_STREAM_LAB") == "install-packages" {
		ngx := c
		ngx.Backend = tcprelay.Nginx
		// A failed post-switch TLS proof must leave the previous socket usable.
		failed := false
		m.probe = func(ctx context.Context, public bool) error {
			if public && !failed {
				failed = true
				return errors.New("injected local mismatch")
			}
			return probe(ctx, public)
		}
		if err = m.run(t.Context(), ngx, "relay.apply"); err == nil || !strings.Contains(err.Error(), "Прежняя служба восстановлена") {
			t.Fatalf("restore after bad proof: %v", err)
		}
		m.probe = probe
		for _, cfg := range []tcprelay.Config{c, ngx, ngx, c, ngx} {
			if err = m.run(t.Context(), cfg, "relay.apply"); err != nil {
				t.Fatalf("apply %s: %v", cfg.Backend, err)
			}
			if err = m.run(t.Context(), cfg, "relay.inspect"); err != nil {
				t.Fatalf("inspect %s: %v", cfg.Backend, err)
			}
			if err = probe(t.Context(), true); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s HTTPS ok", cfg.Backend.Effective())
		}
		c = ngx
	}
	if err = m.run(t.Context(), c, "relay.remove"); err != nil {
		t.Fatal(err)
	}
	if err = m.run(t.Context(), c, "relay.inspect"); err == nil {
		t.Fatal("inspection started a retired service")
	}
	if err = probe(t.Context(), true); err == nil {
		t.Fatal("listener survived removal")
	}
}

func TestRelayIPv6TargetAndUpgrade(t *testing.T) {
	q := tcprelay.Config{Backend: tcprelay.Nginx, ListenIP: "1.2.3.4", Port: 443, TargetIP: "2606:4700:4700::1111", TargetPort: 9443, Limit: 256, ServerName: "bridge.example.org"}
	m := relayManager{dir: t.TempDir(), unit: relayUnit, owner: "node"}
	if !q.Valid() {
		t.Fatal(q)
	}
	for _, nginx := range []bool{false, true} {
		f := m.files(q, nginx)
		joint := strings.Join(f.contents[:], "\n")
		if !strings.Contains(joint, "[2606:4700:4700::1111]:9443") || !strings.Contains(joint, "AF_INET6") || nginx && !strings.Contains(joint, "worker_processes auto;") {
			t.Fatal(joint)
		}
	}
	q.Site = &tcprelay.Site{Domain: "site.example.org", Template: "inkdown", Unknown: "reject"}
	if !strings.Contains(m.files(q, true).contents[1], "[2606:4700:4700::1111]:9443;") {
		t.Fatal("lost SNI map upstream")
	}
	q.Site = nil
	q.TargetIP = "5.6.7.8"
	q.TargetPort = 0
	f := m.files(q, true)
	m.ctl = func(ctx context.Context, args ...string) (string, error) {
		return "FragmentPath=" + f.paths[0] + "\nDropInPaths=\n", nil
	}
	for i, s := range f.contents {
		if err := os.WriteFile(f.paths[i], []byte(strings.Replace(s, "worker_processes auto;", "worker_processes 1;", 1)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old, ok, err := m.installed(t.Context(), f)
	if !ok || err != nil || old.contents == f.contents {
		t.Fatal(ok, err)
	}
	if err := os.WriteFile(f.paths[1], []byte(old.contents[1]+"# changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := m.installed(t.Context(), f); ok || err == nil {
		t.Fatal("foreign edit")
	}
}

func TestHATunnelAndPriorConfig(t *testing.T) {
	for _, setting := range []string{"option tcpka", "timeout tunnel 1h", "timeout server 1h", "timeout client 1h"} {
		if !strings.Contains(haPreamble, setting) {
			t.Fatal(setting)
		}
	}
	want := []byte(haPreamble + "listener")
	if !matchesHAConfig(want, want) || !matchesHAConfig([]byte(haLegacyPreamble+"listener"), want) || matchesHAConfig([]byte(haLegacyPreamble+"changed"), want) {
		t.Fatal("HAProxy upgrade comparison")
	}
}
