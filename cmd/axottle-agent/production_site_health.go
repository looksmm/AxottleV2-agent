package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/looksmm/AxottleV2-sdk/networkstatus"
)

// Optional attachment to the existing read-only listener report. The caller
// can identify a deployment, never supply a dial address, path or URL.
type originCheck struct {
	Deployment string `json:"deployment_id"`
	Domain     string `json:"domain"`
	Version    string `json:"version"`
	SHA        string `json:"index_sha256"`
}

func inspectFlowListeners(ctx context.Context, raw json.RawMessage, p nativePolicy) (any, error) {
	var request struct {
		Targets json.RawMessage `json:"targets"`
		Origin  *originCheck    `json:"selfsteal"`
	}
	if err := strictTask(raw, &request); err != nil {
		return nil, err
	}
	if request.Origin == nil {
		return networkstatus.InspectNativeListeners(ctx, raw)
	}
	if !p.nodeServices || p.ReceiptDir == "" {
		return nil, errors.New("managed site required")
	}
	query, err := json.Marshal(map[string]json.RawMessage{"targets": request.Targets})
	if err != nil {
		return nil, err
	}
	sockets, err := networkstatus.InspectNativeListeners(ctx, query)
	if err != nil {
		return nil, err
	}
	// Leave the SDK's strict target validation and wire format unchanged.
	encoded, err := json.Marshal(sockets)
	if err != nil {
		return nil, err
	}
	var report map[string]json.RawMessage
	if err = json.Unmarshal(encoded, &report); err != nil {
		return nil, err
	}
	bindings, err := activeSiteBindings(p)
	status := "binding"
	if err == nil {
		limited, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		status = request.Origin.inspect(limited, nodeSiteDir, bindings, localNGINX, func(ctx context.Context, domain, hash string) string {
			client, closeIdle := indexClient("127.0.0.1")
			defer closeIdle()
			return indexStatus(ctx, client, domain, hash, "https://"+domain+":8443/index.html")
		})
	}
	report["selfsteal"], _ = json.Marshal(status)
	return report, nil
}

func localNGINX(ctx context.Context) bool {
	// Ignore other services bound to the same port on distinct public IPs.
	raw, ok := nodeStatusCommand(ctx, "ss", "-Hltnp", "src", "127.0.0.1", "sport", "=", "8443")
	sockets, err := inspectSiteSockets(raw, ok, "8443")
	return err == nil && sockets.counts["127.0.0.1:8443"] > 0
}

func (q originCheck) inspect(ctx context.Context, base string, bindings sitePolicy, listen func(context.Context) bool, probe func(context.Context, string, string) string) string {
	b, ok := bindings[q.Deployment]
	if !ok || !siteID.MatchString(q.Deployment) || !siteID.MatchString(q.Version) || b.Domain != q.Domain || !siteDomain(b.Domain) || !siteSlug.MatchString(b.Slug) {
		return "binding"
	}
	dir := filepath.Join(base, b.Slug)
	version, err := loadActive(dir, "current")
	if err != nil || version != q.Version {
		return "binding"
	}
	location := filepath.Join(dir, "versions", version)
	if trustedSiteDir(location) != nil {
		return "binding"
	}
	data, err := readBoundedRegularFile(filepath.Join(location, "index.html"), siteContentLimit)
	if err != nil || len(data) == 0 {
		return "binding"
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(data))
	if q.SHA != "" && !strings.EqualFold(q.SHA, hash) {
		return "drift"
	}
	if !listen(ctx) {
		return "listener"
	}
	status := probe(ctx, b.Domain, hash)
	if latest, err := loadActive(dir, "current"); err != nil || latest != version {
		return "binding"
	}
	return status
}

// Shared by deployment verification and the single, bounded Watch sample.
// No external resolver, proxy or redirects for a pinned listener.
func indexClient(bind string) (*http.Client, func()) {
	transport := &http.Transport{Proxy: nil, MaxResponseHeaderBytes: 32 << 10}
	if bind != "" {
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(bind, port))
		}
	}
	return &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, transport.CloseIdleConnections
}

func indexStatus(ctx context.Context, client *http.Client, domain, hash, url string) string {
	var connected, verified atomic.Bool
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
		TLSHandshakeDone: func(s tls.ConnectionState, err error) {
			if err == nil && len(s.VerifiedChains) > 0 {
				verified.Store(true)
			}
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, url, nil)
	if err != nil {
		return "binding"
	}
	req.Host = domain
	resp, err := client.Do(req)
	if err != nil {
		var cert *tls.CertificateVerificationError
		switch {
		case errors.As(err, &cert):
			return "certificate"
		case !connected.Load():
			return "tcp"
		case req.URL.Scheme == "https" && !verified.Load():
			return "tls"
		default:
			return "http"
		}
	}
	defer resp.Body.Close()
	if req.URL.Scheme == "https" && (resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0) {
		return "certificate"
	}
	if resp.StatusCode != http.StatusOK {
		return "http"
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(resp.Body, siteContentLimit+1))
	if err != nil {
		return "http"
	}
	if n > siteContentLimit || fmt.Sprintf("%x", h.Sum(nil)) != hash {
		return "index"
	}
	return "ok"
}
