package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOriginBoundToActiveDeployment(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dep := sampleSite("v1", "index")
	dir := filepath.Join(base, dep.Slug)
	source := filepath.Join(dir, "versions", "v1")
	if err = os.MkdirAll(source, 0750); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(source, "index.html"), []byte("index"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = atomicSiteLink(dir, "current", "v1"); err != nil {
		t.Fatal(err)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("index")))
	q := originCheck{Deployment: dep.Deployment, Domain: dep.Domain, Version: "v1", SHA: hash}
	var calls int
	run := func(q originCheck, owner, move bool) string {
		return q.inspect(t.Context(), base, testSitePolicy(), func(context.Context) bool { return owner },
			func(_ context.Context, domain, sum string) string {
				calls++
				if domain != exampleSiteDomain || sum != hash {
					t.Fatal("unbound site")
				}
				if move {
					if err := atomicSiteLink(dir, "current", "v2"); err != nil {
						t.Fatal(err)
					}
				}
				return "ok"
			})
	}
	for _, v := range []originCheck{
		{Domain: q.Domain, Version: q.Version},
		{Deployment: q.Deployment, Domain: "other.example.org", Version: "v1"},
		{Deployment: q.Deployment, Domain: q.Domain, Version: "v2"},
		{Deployment: q.Deployment, Domain: q.Domain, Version: "../v1"},
	} {
		if run(v, true, false) != "binding" {
			t.Fatal(v)
		}
	}
	wrong := q
	wrong.SHA = strings.Repeat("a", 64)
	if run(wrong, true, false) != "drift" || run(q, false, false) != "listener" || calls != 0 {
		t.Fatal("queried without a valid local listener and site")
	}
	if run(q, true, false) != "ok" || calls != 1 {
		t.Fatal("valid binding")
	}
	q.SHA = ""
	if run(q, true, true) != "binding" || calls != 2 {
		t.Fatal("sample crossed deployments")
	}
}
func TestOriginListenerEnvelope(t *testing.T) {
	p := nativePolicy{nodeServices: true, ReceiptDir: t.TempDir()}
	for _, raw := range []string{
		`{"targets":[{"port":443,"protocol":"tcp"}],"selfsteal":{"domain":"site.example.org","url":"https://other.invalid"}}`,
		`{"targets":[{"port":443,"protocol":"tcp","bind":"0.0.0.0"}],"selfsteal":{}}`,
		`{"targets":[],"selfsteal":{}}`, `{"targets":[{"port":443,"protocol":"tcp"}],"address":"127.0.0.1"}`,
	} {
		if _, err := inspectFlowListeners(t.Context(), json.RawMessage(raw), p); err == nil {
			t.Fatal(raw)
		}
	}
	if _, err := inspectFlowListeners(t.Context(), json.RawMessage(`{"targets":[{"port":443,"protocol":"tcp"}],"selfsteal":{}}`), nativePolicy{}); err == nil {
		t.Fatal("permitted on unmanaged agent")
	}
}
func TestOriginIndexTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.TLS.ServerName != "example.com" {
			t.Error("wrong Host or SNI")
			return
		}
		switch r.URL.Path {
		case "/index.html":
			fmt.Fprint(w, "expected")
		case "/other":
			fmt.Fprint(w, "wrong")
		case "/moved":
			http.Redirect(w, r, "/index.html", 302)
		case "/unavailable":
			w.WriteHeader(503)
		default:
			t.Error("followed redirect or unexpected URL")
		}
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	url := "https://example.com:" + port
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("expected")))
	untrusted, done := indexClient("127.0.0.1")
	defer done()
	if got := indexStatus(t.Context(), untrusted, "example.com", sum, url+"/index.html"); got != "certificate" {
		t.Fatal(got)
	}
	client, closeIdle := indexClient("127.0.0.1")
	defer closeIdle()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
	for path, want := range map[string]string{"/index.html": "ok", "/other": "index", "/moved": "http", "/unavailable": "http"} {
		if got := indexStatus(t.Context(), client, "example.com", sum, url+path); got != want {
			t.Fatal(path, got, want)
		}
	}
}
