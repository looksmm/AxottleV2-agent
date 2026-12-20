package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"time"
)

// Only the Agent's control channel uses this transport. In particular, changing
// the panel protocol must never change probes, user traffic or the host DNS.
func nativePanelClient(timeout time.Duration) (*http.Client, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		Protocols:             new(http.Protocols),
	}
	tr.Protocols.SetHTTP1(true)
	switch os.Getenv("AXOTTLE_AGENT_PANEL_TRANSPORT") {
	case "":
		// A request timeout cancels an HTTP/2 stream, but another stream can
		// immediately reuse the same half-open connection. Probe the connection
		// itself, allowing a healthy 25-second task poll to stay open.
		tr.Protocols.SetHTTP2(true)
		tr.HTTP2 = &http.HTTP2Config{
			SendPingTimeout:  18 * time.Second,
			PingTimeout:      6 * time.Second,
			WriteByteTimeout: 10 * time.Second,
		}
	case "ipv6-http1":
		// An impaired multiplexed connection must not block heartbeats, metrics
		// and task receipts together. Keep the hostname for DNS, SNI and TLS.
		tr.DisableKeepAlives = true
		tr.DialContext = func(ctx context.Context, _ string, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp6", address)
		}
	default:
		return nil, errors.New("invalid AXOTTLE_AGENT_PANEL_TRANSPORT")
	}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// Long polls and task receipts should not share a stalled HTTP/2 session
// with telemetry. Keep the configured dialer, TLS and redirect policy.
func nativeQueueClient(timeout time.Duration) (*http.Client, error) {
	c, err := nativePanelClient(timeout)
	if err != nil {
		return nil, err
	}
	tr := c.Transport.(*http.Transport)
	tr.Protocols.SetHTTP2(false)
	tr.HTTP2 = nil
	tr.DisableKeepAlives = true
	return c, nil
}
