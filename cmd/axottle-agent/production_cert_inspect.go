package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type certCheckRequest struct {
	Domain   string `json:"domain,omitempty"`
	DomainID string `json:"node_domain_id,omitempty"`
	Path     string `json:"path"`
	Key      string `json:"key_path"`
	Expected string `json:"expected_server_name"`
	Address  string `json:"address"`
	Name     string `json:"servername"`
}

func certFile(path string, key bool) ([]byte, error) {
	// Certbot links from live/ to archive/. Resolve inside the approved root and
	// allow only certificate material with the expected purpose.
	root := "/etc/letsencrypt"
	name := filepath.Base(path)
	if !key && strings.HasPrefix(path, "/etc/ssl/certs/") {
		root = "/etc/ssl/certs"
	}
	if path != filepath.Clean(path) || !strings.HasPrefix(path, root+"/") || !strings.HasSuffix(name, ".pem") && !strings.HasSuffix(name, ".crt") || key && name != "privkey.pem" || !key && strings.HasPrefix(name, "privkey") {
		return nil, errors.New("выберите файл сертификата в /etc/letsencrypt или /etc/ssl/certs")
	}
	real, e := filepath.EvalSymlinks(path)
	if e != nil {
		return nil, e
	}
	if !strings.HasPrefix(real, root+"/") {
		return nil, errors.New("файл находится за пределами каталога сертификатов")
	}
	return readBoundedRegularFile(real, 512<<10)
}
func inspectNodeCert(ctx context.Context, p nativePolicy, raw json.RawMessage) (any, error) {
	var q certCheckRequest
	if e := strictTask(raw, &q); e != nil {
		return nil, e
	}
	if !p.nodeServices || (q.Path == "") == (q.Address == "") {
		return nil, errors.New("укажите файл или адрес этой ноды")
	}
	if q.DomainID != "" && !nativeTaskID.MatchString(q.DomainID) {
		return nil, errors.New("неверный идентификатор домена ноды")
	}
	if q.Domain != "" {
		if !siteDomain(q.Domain) || q.Expected != "" && !strings.EqualFold(q.Domain, q.Expected) {
			return nil, errors.New("ожидаемое имя сертификата отличается от домена ноды")
		}
		if q.Expected == "" {
			q.Expected = q.Domain
		}
	}
	name := q.Expected
	if name == "" {
		name = q.Name
	}
	if name != "" && !siteDomain(name) {
		return nil, errors.New("недопустимое имя для проверки")
	}
	r := map[string]any{"present": false, "days_left": 0, "is_ca": false, "self_signed": false, "auto_renew": false}
	certs := []*x509.Certificate{}
	keyOK := true
	if q.Path != "" {
		r["source"] = "file:" + q.Path
		body, e := certFile(q.Path, false)
		if errors.Is(e, os.ErrNotExist) {
			return r, nil
		}
		if e != nil {
			return nil, e
		}
		rest := body
		for len(rest) > 0 {
			b, left := pem.Decode(rest)
			if b == nil {
				break
			}
			rest = left
			if b.Type == "CERTIFICATE" {
				cert, e := x509.ParseCertificate(b.Bytes)
				if e != nil {
					return nil, e
				}
				certs = append(certs, cert)
			}
		}
		if q.Key != "" {
			if filepath.Dir(q.Path) != filepath.Dir(q.Key) {
				return nil, errors.New("ключ и сертификат должны относиться к одному сайту")
			}
			data, e := certFile(q.Key, true)
			r["key_present"] = e == nil
			keyOK = false
			if e == nil {
				_, e = tls.X509KeyPair(body, data)
				keyOK = e == nil
			}
			r["key_matches_certificate"] = keyOK
		}
		if strings.HasPrefix(q.Path, "/etc/letsencrypt/live/") {
			domain := filepath.Base(filepath.Dir(q.Path))
			if siteDomain(domain) {
				if _, e := os.Stat(filepath.Join("/etc/letsencrypt/renewal", domain+".conf")); e == nil {
					state, e := renewalState(ctx, domain)
					r["auto_renew"], r["renewal_method"], r["timer_active"], r["needs_nginx"] = state.Auto, state.Method, state.Timer, state.NeedsNginx
					if e != nil {
						r["renewal_error"] = e.Error()
					}
				}
			}
		}
	} else {
		host, port, e := net.SplitHostPort(q.Address)
		n, pe := strconv.ParseUint(port, 10, 16)
		if e != nil || pe != nil || n == 0 {
			return nil, errors.New("укажите адрес и порт TLS ноды")
		}
		ip, e := netip.ParseAddr(host)
		if e != nil {
			if e = certDomainForNode(ctx, host, nil); e != nil {
				return nil, e
			}
			ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if e != nil || len(ips) == 0 {
				return nil, errors.New("нет адреса ноды")
			}
			ip = ips[0].Unmap()
			if name == "" {
				name = host
			}
		}
		if !ip.IsLoopback() && !localCascadeAddress(ip) {
			return nil, errors.New("адрес TLS не назначен этой ноде")
		}
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		// Collect the peer chain even when invalid; verification and readiness are reported below.
		dial := tls.Dialer{Config: &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
		conn, e := dial.DialContext(cctx, "tcp", net.JoinHostPort(ip.String(), port))
		if e != nil {
			return nil, e
		}
		defer conn.Close()
		certs = conn.(*tls.Conn).ConnectionState().PeerCertificates
		r["source"] = "tls:" + q.Address
		r["handshake_ok"] = true
		if name == "" {
			name = ip.String()
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("в источнике нет сертификата X.509")
	}
	c := certs[0]
	now := time.Now()
	r["present"] = true
	r["subject"] = c.Subject.String()
	r["issuer"] = c.Issuer.String()
	r["serial_hex"] = c.SerialNumber.Text(16)
	r["is_ca"] = c.IsCA
	r["dns_names"] = c.DNSNames
	r["key_algorithm"] = c.PublicKeyAlgorithm.String()
	r["signature_algorithm"] = c.SignatureAlgorithm.String()
	r["not_before"] = c.NotBefore.UTC().Format(time.RFC3339)
	r["not_after"] = c.NotAfter.UTC().Format(time.RFC3339)
	r["days_left"] = int(c.NotAfter.Sub(now).Hours() / 24)
	r["self_signed"] = bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
	valid := !now.Before(c.NotBefore) && now.Before(c.NotAfter)
	r["validity_valid"] = valid
	hostnameOK := true
	if name != "" {
		hostnameOK = c.VerifyHostname(name) == nil
		r["expected_server_name"] = name
		r["hostname_valid"] = hostnameOK
	}
	pool := x509.NewCertPool()
	for _, ca := range certs[1:] {
		pool.AddCert(ca)
	}
	_, e := c.Verify(x509.VerifyOptions{Intermediates: pool, CurrentTime: now})
	r["chain_valid"] = e == nil
	r["tls_ready"] = keyOK && valid && hostnameOK && e == nil
	switch {
	case !keyOK:
		r["readiness_code"] = "TLS_KEY_MISMATCH"
	case !hostnameOK:
		r["readiness_code"] = "TLS_CERT_HOSTNAME_MISMATCH"
	case !valid:
		r["readiness_code"] = "TLS_CERT_VALIDITY_INVALID"
	case e != nil:
		r["readiness_code"] = "TLS_CERT_CHAIN_INVALID"
	}
	return r, nil
}
