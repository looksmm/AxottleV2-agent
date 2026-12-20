package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Simulate loss in one direction after TCP and TLS have already succeeded.
// A request can still reach the server, so replaying a POST is unsafe.
type panelBlackhole struct {
	net.Conn
	drop *atomic.Bool
}

func (c panelBlackhole) Read(b []byte) (int, error) {
	for {
		n, e := c.Conn.Read(b)
		if e != nil || !c.drop.Load() {
			return n, e
		}
	}
}

func TestNativePanelReconnectsAfterStalledHTTP2(t *testing.T) {
	t.Setenv("AXOTTLE_AGENT_PANEL_TRANSPORT", "")
	var drop atomic.Bool
	var requests, dials atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("expected HTTP/2")
		}
		io.Copy(io.Discard, r.Body)
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	c, err := nativePanelClient(3 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	tr := c.Transport.(*http.Transport)
	tr.Proxy = nil
	tr.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout <= 0 || tr.HTTP2.PingTimeout <= 0 || tr.HTTP2.WriteByteTimeout <= 0 || tr.HTTP2.SendPingTimeout+tr.HTTP2.PingTimeout >= 32*time.Second {
		t.Fatal("missing connection watchdog")
	}
	tr.HTTP2.SendPingTimeout = 120 * time.Millisecond
	tr.HTTP2.PingTimeout = 100 * time.Millisecond
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, n, a string) (net.Conn, error) {
		conn, e := dial(ctx, n, a)
		if e == nil && dials.Add(1) == 1 {
			return panelBlackhole{conn, &drop}, nil
		}
		return conn, e
	}
	post := func(ctx context.Context) error {
		r, e := nativeRequest(ctx, c, server.URL, "test", "POST", "/agent/v1/heartbeat", map[string]string{"health_hint": "ok"})
		if e == nil {
			r.Body.Close()
		}
		return e
	}
	if e := post(t.Context()); e != nil {
		t.Fatal(e)
	}
	drop.Store(true)
	if e := post(t.Context()); e == nil {
		t.Fatal("lost response should fail")
	}
	if requests.Load() != 2 {
		t.Fatal("unexpected POST replay", requests.Load())
	}
	if e := post(t.Context()); e != nil {
		t.Fatal("next heartbeat did not reconnect", e)
	}
	if dials.Load() != 2 || requests.Load() != 3 {
		t.Fatal(dials.Load(), requests.Load())
	}
}

func TestNativePanelStrictIPv6(t *testing.T) {
	t.Setenv("AXOTTLE_AGENT_PANEL_TRANSPORT", "ipv6-http1")
	client, e := nativePanelClient(2 * time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer client.CloseIdleConnections()
	tr := client.Transport.(*http.Transport)
	tr.Proxy = nil
	v4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected IPv4 request") }))
	defer v4.Close()
	if conn, e := tr.DialContext(t.Context(), "tcp", v4.Listener.Addr().String()); e == nil {
		conn.Close()
		t.Fatal("strict IPv6 accepted an IPv4 address")
	}
	ln, e := net.Listen("tcp6", "[::1]:0")
	if e != nil {
		t.Skip("no IPv6 loopback")
	}
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Proto != "HTTP/1.1" || !r.Close || !strings.HasPrefix(r.RemoteAddr, "[::1]") {
			t.Error("expected isolated HTTPS/1.1 over IPv6")
		}
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	server.Listener.Close()
	server.Listener = ln
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	tr.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	for i := 0; i < 4; i++ {
		if err := nativeHeartbeat(t.Context(), client, server.URL, "test", nativePolicy{}); err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 4 {
		t.Fatal(requests.Load())
	}
	if client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("redirects allowed")
	}
}

func TestNativePanelRejectsInvalidMode(t *testing.T) {
	t.Setenv("AXOTTLE_AGENT_PANEL_TRANSPORT", "ipv6-http")
	if _, e := nativePanelClient(time.Second); e == nil {
		t.Fatal("invalid transport silently accepted")
	}
}
