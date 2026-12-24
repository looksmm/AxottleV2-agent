package main

import (
	"net"
	"net/netip"
	"strings"
)

// Only the registered site's two historical templates are eligible for
// migration. The caller has already checked every DNS address against the
// node's interfaces. Never infer ownership from a listen directive.
type legacyFlowSite struct {
	backend   string
	publicTLS string
}

func (s legacyFlowSite) localIP() string {
	if s.backend == primarySiteIP || s.backend == secondarySiteIP {
		return s.backend
	}
	// Match chooseSiteIP for an old public HTTP backend.
	return secondarySiteIP
}

func parseLegacyFlowSite(raw, domain, root string, ips []netip.Addr, v4, v6 bool) (legacyFlowSite, bool) {
	var site legacyFlowSite
	for _, c := range raw {
		if c > '~' || c < ' ' && c != '\t' && c != '\n' && c != '\r' {
			return legacyFlowSite{}, false
		}
	}
	// No comments, quoting, escaping or general Nginx expressions. Preserve
	// every statement and block boundary when normalizing whitespace.
	spaced := strings.NewReplacer("{", " { ", "}", " } ", ";", " ; ").Replace(raw)
	body, ok := strings.CutPrefix(strings.Join(strings.Fields(spaced), " "), "server { ")
	if !ok {
		return legacyFlowSite{}, false
	}
	cert := "/etc/letsencrypt/live/" + domain
	required := map[string]bool{
		"listen 127.0.0.1:8443 ssl http2":              true,
		"ssl_certificate " + cert + "/fullchain.pem":   true,
		"ssl_certificate_key " + cert + "/privkey.pem": true,
		"server_name " + domain:                        true,
		"root " + root:                                 true,
		"index index.html":                             true,
	}
	optional := map[string]bool{
		"listen 80": v4, "listen [::]:80": v6, "ssl_protocols TLSv1.3": true,
	}
	backends := map[string]string{
		"listen " + primarySiteIP + ":8080":   primarySiteIP,
		"listen " + secondarySiteIP + ":8080": secondarySiteIP,
	}
	public := make(map[string]string)
	for _, ip := range ips {
		backends["listen "+net.JoinHostPort(ip.String(), "8080")] = ip.String()
		addr := net.JoinHostPort(ip.String(), "8443")
		public["listen "+addr+" ssl http2"] = addr
	}
	location := false
	for body != "}" {
		stmt, rest, ok := strings.Cut(body, " ; ")
		if !ok {
			return legacyFlowSite{}, false
		}
		switch {
		case required[stmt]:
			delete(required, stmt)
		case optional[stmt]:
			delete(optional, stmt)
		case site.backend == "" && backends[stmt] != "":
			site.backend = backends[stmt]
		case site.publicTLS == "" && public[stmt] != "":
			site.publicTLS = public[stmt]
		case !location && (stmt == "location / { try_files $uri $uri/ /index.html" ||
			stmt == "location / { try_files $uri $uri/ /index.html =404" ||
			stmt == "location / { try_files $uri $uri/ =404"):
			if rest, ok = strings.CutPrefix(rest, "} "); !ok {
				return legacyFlowSite{}, false
			}
			location = true
		default:
			return legacyFlowSite{}, false
		}
		body = rest
	}
	return site, location && site.backend != "" && len(required) == 0
}
