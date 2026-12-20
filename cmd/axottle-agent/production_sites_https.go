package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/looksmm/AxottleV2-sdk/nodediag"
)

type siteEndpoint struct {
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	SNI    string `json:"sni,omitempty"`
}
type siteOrigin struct {
	Scheme  string `json:"scheme"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Name    string `json:"server_name,omitempty"`
}
type siteProbeResult struct {
	Scheme  string `json:"scheme"`
	Host    string `json:"host"`
	Address string `json:"address,omitempty"`
	Port    int    `json:"port"`
	SNI     string `json:"sni,omitempty"`
	URL     string `json:"url,omitempty"`
	TCP     bool   `json:"tcp_ok"`
	TLS     bool   `json:"tls_ok"`
	HTTP    int    `json:"http_status,omitempty"`
	Cert    bool   `json:"cert_ok,omitempty"`
	Match   bool   `json:"index_sha256_match,omitempty"`
	Error   string `json:"error,omitempty"`
}

func verifySiteEndpoints(ctx context.Context, a siteVerification, res *verifiedSite) error {
	digest, e := hex.DecodeString(a.SHA)
	if e != nil || len(digest) != 32 {
		return errors.New("public verification requires the expected SHA-256")
	}
	if len(a.Endpoints) > 8 {
		return errors.New("too many public site endpoints")
	}
	eps := a.Endpoints
	if len(eps) == 0 {
		port := a.Port
		if port == 0 {
			port = 443
		}
		eps = []siteEndpoint{{"https", a.Domain, port, a.Domain}}
	}
	// All public probes belong to the same locally enrolled site. Only the
	// node's fixed loopback site service may receive a private origin request.
	for _, ep := range eps {
		ip, ipErr := netip.ParseAddr(ep.Host)
		if ep.Host != a.Domain && (ipErr != nil || !nodediag.PublicNodeIP(ip)) || ep.SNI != "" && ep.SNI != a.Domain || !(ep.Scheme == "http" && ep.Port == 80 || ep.Scheme == "https" && ep.Port == 443) {
			return errors.New("requested endpoint is outside this site's public binding")
		}
	}
	if o := a.Origin; o != nil {
		ip, e := netip.ParseAddr(o.Address)
		if e != nil || !ip.IsLoopback() || o.Name != "" && o.Name != a.Domain || o.Port != 8080 || o.Scheme != "http" {
			return errors.New("unregistered site origin")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()
	var failure error
	for _, ep := range eps {
		probe, server := probeNodeSite(ctx, ep, a.Domain, "", a.SHA)
		res.Endpoints = append(res.Endpoints, probe)
		if res.URL == "" {
			res.URL = probe.URL
			res.Server = server
			res.Status = probe.HTTP
		}
		if !probe.Match {
			failure = errors.New("public endpoint did not return the expected site")
		}
	}
	if o := a.Origin; o != nil {
		p, _ := probeNodeSite(ctx, siteEndpoint{"http", a.Domain, o.Port, ""}, a.Domain, o.Address, a.SHA)
		res.Origin = &p
		if !p.Match {
			failure = errors.New("local origin did not return the expected site")
		}
	}
	res.PublicOK = failure == nil
	res.Drift = res.Drift || failure != nil
	return failure
}
func probeNodeSite(ctx context.Context, ep siteEndpoint, domain, origin, digest string) (siteProbeResult, string) {
	host := domain
	authority := host
	if ep.Port != 443 && ep.Port != 80 {
		authority = net.JoinHostPort(host, strconv.Itoa(ep.Port))
	}
	r := siteProbeResult{Scheme: ep.Scheme, Host: ep.Host, Port: ep.Port, SNI: ep.SNI, URL: ep.Scheme + "://" + authority + "/"}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, Proxy: nil, TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	requestedIP, _ := netip.ParseAddr(ep.Host)
	var connected atomic.Pointer[netip.Addr]
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var ips []netip.Addr
		if origin != "" {
			ips = []netip.Addr{netip.MustParseAddr(origin)}
		} else {
			var e error
			ips, e = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if e != nil {
				return nil, e
			}
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if ep.Host != domain && requestedIP.Unmap() != ip {
				continue
			}
			if origin == "" && !nodediag.PublicNodeIP(ip) {
				continue
			}
			hop, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			conn, err := (&net.Dialer{}).DialContext(hop, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(ep.Port)))
			cancel()
			if err == nil {
				connected.Store(&ip)
				return conn, nil
			}
		}
		return nil, errors.New("no reachable address for the enrolled site")
	}
	defer tr.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, "GET", r.URL, nil)
	if e != nil {
		r.Error = "invalid URL"
		return r, ""
	}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Do(req)
	if addr := connected.Load(); addr != nil {
		r.TCP = true
		r.Address = addr.String()
	}
	if e != nil {
		var certError *tls.CertificateVerificationError
		switch {
		case errors.As(e, &certError):
			r.Error = "site certificate validation failed"
		case errors.Is(e, context.DeadlineExceeded):
			r.Error = "site verification timed out"
		case !r.TCP:
			r.Error = "no reachable enrolled site address"
		default:
			r.Error = "site HTTPS request failed"
		}
		return r, ""
	}
	defer resp.Body.Close()
	r.TLS = resp.TLS != nil
	r.Cert = r.TLS && len(resp.TLS.VerifiedChains) > 0
	r.HTTP = resp.StatusCode
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(resp.Body, siteContentLimit+1))
	r.Match = e == nil && n <= siteContentLimit && r.HTTP == 200 && strings.EqualFold(fmt.Sprintf("%x", h.Sum(nil)), digest)
	if !r.Match {
		r.Error = "HTTP response did not match the deployed index"
	}
	return r, resp.Header.Get("Server")
}
