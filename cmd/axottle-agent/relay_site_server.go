package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/selfsteal"
	"github.com/looksmm/AxottleV2-sdk/tcprelay"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// This subcommand runs as an isolated DynamicUser, without an enrollment,
// agent environment, task queue or access to the bridge private key.
func serveRelaySite(ctx context.Context, args []string) error {
	if len(args) != 4 || !tcprelay.RelayIP(args[0]) || os.Geteuid() == 0 || os.Getenv("STATE_DIRECTORY") == "" {
		return errors.New("invalid relay site environment")
	}
	s := tcprelay.Site{Domain: args[1], Template: args[2], Unknown: args[3]}
	if !s.Valid() {
		return errors.New("invalid relay site")
	}
	certs := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(s.Domain), Cache: autocert.DirCache(os.Getenv("STATE_DIRECTORY"))}
	return runRelaySite(ctx, s, net.JoinHostPort(args[0], "80"), "127.0.0.1:8443", certs)
}

func relayCertificate(s tcprelay.Site, get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !strings.EqualFold(hello.ServerName, s.Domain) && (s.Unknown != "local" || len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto) {
			return nil, errors.New("unrecognized server name")
		}
		// Never request a certificate for a name supplied by an arbitrary client.
		fixed := *hello
		fixed.ServerName = s.Domain
		return get(&fixed)
	}
}

func relayHandler(s tcprelay.Site) http.Handler {
	files := selfsteal.Files(s.Template)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		file := strings.TrimPrefix(r.URL.Path, "/")
		if file == "" {
			file = "index.html"
		}
		body, ok := files[file]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if file == "index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		fmt.Fprint(w, body)
	})
}

func runRelaySite(ctx context.Context, s tcprelay.Site, addr, local string, certs *autocert.Manager) error {
	plain, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer plain.Close()
	tlsListener, err := net.Listen("tcp4", local)
	if err != nil {
		return err
	}
	defer tlsListener.Close()
	handler := relayHandler(s)
	config := certs.TLSConfig()
	config.MinVersion = tls.VersionTLS12
	config.GetCertificate = relayCertificate(s, certs.GetCertificate)
	server := func(h http.Handler) *http.Server {
		return &http.Server{Handler: h, ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	}
	a, b := server(certs.HTTPHandler(handler)), server(handler)
	b.TLSConfig = config
	defer a.Close()
	defer b.Close()
	done := make(chan error, 2)
	go func() { done <- a.Serve(plain) }()
	go func() { done <- b.ServeTLS(tlsListener, "", "") }()
	select {
	case <-ctx.Done():
		return nil
	case e := <-done:
		return e
	}
}
