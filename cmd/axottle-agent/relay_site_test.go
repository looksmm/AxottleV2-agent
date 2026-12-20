package main

import (
	"context"
	"crypto/tls"
	"fmt"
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

func TestRelaySiteDispatch(t *testing.T) {
	c := tcprelay.Config{Backend: tcprelay.Nginx, Port: 443, ServerName: "bridge.example.org", TargetIP: "5.6.7.8", ListenIP: "1.2.3.4", Limit: 32}
	m := relayManager{unit: relayUnit, dir: t.TempDir(), owner: "test"}
	orig := m.files(c, true).contents[1]
	if strings.Contains(orig, "preread") || !strings.Contains(orig, "proxy_pass 5.6.7.8:443;") {
		t.Fatal(orig)
	}
	s := tcprelay.Site{Domain: "www.example.org", Unknown: "reject", Template: "inkdown"}
	c.Site = &s
	conf := m.files(c, true).contents[1]
	for _, a := range []string{"ssl_preread on;", `"bridge.example.org" 5.6.7.8:443;`, "default 127.0.0.1:8443;", "proxy_pass $destination;"} {
		if !strings.Contains(conf, a) {
			t.Fatal(conf)
		}
	}
	if strings.Count(conf, "5.6.7.8") != 1 || strings.Contains(conf, "ssl_certificate") {
		t.Fatal(conf)
	}
	get := func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName != s.Domain {
			t.Fatal(h.ServerName)
		}
		return &tls.Certificate{}, nil
	}
	for _, name := range []string{"", "other.example.org", s.Domain} {
		_, err := relayCertificate(s, get)(&tls.ClientHelloInfo{ServerName: name})
		if (err == nil) != (name == s.Domain) {
			t.Fatalf("SNI: %q, err=%v", name, err)
		}
	}
	s.Unknown = "local"
	if _, err := relayCertificate(s, get)(&tls.ClientHelloInfo{ServerName: "other.example.org"}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/robots.txt", "/../etc/passwd", "/no"} {
		w := httptest.NewRecorder()
		relayHandler(s).ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if (w.Code == 200) != (path == "/" || path == "/robots.txt") {
			t.Fatal(path, w.Code)
		}
	}
}

// Opt in on a disposable VM with a cached test certificate and site binary.
// No public listeners, resolver lookups or production ACME account.
func TestRelaySiteLoopback(t *testing.T) {
	if os.Getenv("AXOTTLE_RELAY_SITE_LAB") != "loopback-only" {
		t.Skip("requires disposable Linux VM")
	}
	l, e := net.Listen("tcp4", "127.0.0.2:443")
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "bridge") }))
	srv.Listener.Close()
	srv.Listener = l
	srv.StartTLS()
	defer srv.Close()
	c := tcprelay.Config{Backend: tcprelay.Nginx, ListenIP: "127.0.0.1", TargetIP: "127.0.0.2", ServerName: "example.com", Port: 443, Limit: 32}
	next := c
	next.Site = &tcprelay.Site{Domain: "site.example.org", Template: "inkdown", Unknown: "reject"}
	probe := func(ctx context.Context, public bool) error {
		addr := "127.0.0.2:443"
		if public {
			addr = "127.0.0.1:443"
		}
		conn, err := (&tls.Dialer{Config: &tls.Config{ServerName: c.ServerName, RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}}).DialContext(ctx, "tcp4", addr)
		if err != nil {
			return err
		}
		return conn.Close()
	}
	m := relayManager{"/etc/systemd/system", "axottle-site-lab", "test", runSystemctl, probe}
	if _, err := os.Stat(filepath.Join(m.dir, m.siteUnit())); !os.IsNotExist(err) {
		t.Fatal("preexisting site")
	}
	if e = m.run(t.Context(), c, "relay.apply"); e != nil {
		t.Fatal(e)
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err := m.reconcileSite(clean, next, c); err != nil {
			t.Error(err)
		}
		if err := m.run(clean, c, "relay.remove"); err != nil {
			t.Error(err)
		}
	}()
	if e = m.changeSite(t.Context(), c, next); e != nil {
		t.Fatal(e)
	}
	if e = m.siteStatus(t.Context(), next); e != nil {
		t.Fatal(e)
	}
	if e = m.run(t.Context(), next, "relay.inspect"); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"bad.example.org", ""} {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp4", "127.0.0.1:443", &tls.Config{ServerName: name, InsecureSkipVerify: true}) // deliberately test rejection before certificate verification
		if err == nil {
			conn.Close()
			t.Fatalf("unexpected TLS reply %q", name)
		}
	}
	if e = m.changeSite(t.Context(), next, c); e != nil {
		t.Fatal(e)
	}
	if e = m.run(t.Context(), c, "relay.inspect"); e != nil {
		t.Fatal(e)
	}
	t.Log("verified HTTP, local HTTPS, unknown/missing SNI rejection, bridge TLS, disable and restore")
}
