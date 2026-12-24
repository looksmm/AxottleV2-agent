package main

import (
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Only the registered site's static layouts are eligible for migration.
// The caller has verified the DNS addresses against the node's interfaces.
// Never infer ownership of an address from a listen directive.
type legacyFlowSite struct {
	backend      string
	https        []string // public TCP/443
	tls          []string // TCP/8443, including any loopback listener
	http4, http6 bool
}

func (s legacyFlowSite) managed() bool {
	return len(s.https) != 0 || len(s.tls) != 0
}

func (s legacyFlowSite) localIP() string {
	if s.backend == primarySiteIP || s.backend == secondarySiteIP {
		return s.backend
	}
	return secondarySiteIP
}

func (s legacyFlowSite) mode() string {
	if len(s.https) == 0 {
		return "local"
	}
	// A bare IPv6 wildcard does not cover the IPv4 TLS probe.
	if slices.Contains(s.tls, "127.0.0.1:8443") || slices.Contains(s.tls, "0.0.0.0:8443") {
		return "staged"
	}
	return "public"
}

const indexComment = "# Serve the index once so filesystem errors retain their HTTP status."

// Parse a tiny closed grammar, not arbitrary Nginx syntax. The only comment
// in these templates is a complete line inside the empty static index block.
func legacySiteTokens(raw string) string {
	for _, c := range raw {
		if c > '~' || c < ' ' && c != '\t' && c != '\n' && c != '\r' {
			return ""
		}
	}
	if strings.Contains(raw, "#") {
		lines := strings.Split(raw, "\n")
		for i, line := range lines {
			if strings.Contains(line, "#") {
				if strings.TrimSpace(line) != indexComment {
					return ""
				}
				lines[i] = ""
			}
		}
		raw = strings.Join(lines, "\n")
	}
	spaced := strings.NewReplacer("{", " { ", "}", " } ", ";", " ; ").Replace(raw)
	return strings.Join(strings.Fields(spaced), " ")
}

// A statement is a single directive or an entire location without nested
// blocks. Keep delimiters so that e.g. a missing semicolon is never repaired.
func legacyServer(text string) ([]string, string, bool) {
	body, ok := strings.CutPrefix(text, "server { ")
	if !ok {
		return nil, "", false
	}
	var statements []string
	for len(statements) < 40 {
		if body == "}" {
			return statements, "", true
		}
		if rest, end := strings.CutPrefix(body, "} "); end {
			return statements, rest, true
		}
		terminator := "; "
		if strings.HasPrefix(body, "location ") {
			terminator = "} "
		}
		stmt, rest, found := strings.Cut(body, terminator)
		if !found || !strings.HasSuffix(stmt, " ") {
			break
		}
		statements = append(statements, stmt+strings.TrimSpace(terminator))
		body = rest
	}
	return nil, "", false
}

func staticLocation(stmt string) bool {
	switch stmt {
	case "location / { try_files $uri $uri/ /index.html ; }",
		"location / { try_files $uri $uri/ /index.html =404 ; }",
		"location / { try_files $uri $uri/ =404 ; }":
		return true
	}
	return false
}

// A second server may only serve the registered site's HTTP redirect,
// static tree or ACME challenge under exactly the same document root.
func (s *legacyFlowSite) httpServer(text, domain, root string) bool {
	statements, rest, ok := legacyServer(text)
	if !ok || rest != "" || s.http4 || s.http6 {
		return false
	}
	var named, rooted, index, acme, redirect, location, needsRoot bool
	for _, stmt := range statements {
		switch {
		case !named && stmt == "server_name "+domain+" ;":
			named = true
		case !s.http4 && stmt == "listen 80 ;":
			s.http4 = true
		case !s.http6 && stmt == "listen [::]:80 ;":
			s.http6 = true
		case !rooted && stmt == "root "+root+" ;":
			rooted = true
		case !index && stmt == "index index.html ;":
			index = true
		case !acme && challengeLocation(stmt, root):
			acme = true
			needsRoot = needsRoot || !strings.Contains(stmt, " root ")
		case !redirect && !location && staticLocation(stmt):
			location, needsRoot = true, true
		case !redirect && !location && httpSiteRedirect(stmt, domain):
			redirect = true
			location = strings.HasPrefix(stmt, "location / ")
		default:
			return false
		}
	}
	return named && (s.http4 || s.http6) && (redirect || rooted || acme) &&
		(!(index || needsRoot) || rooted) && (!acme || !redirect || location)
}

func httpSiteRedirect(stmt, domain string) bool {
	if inner, found := strings.CutPrefix(stmt, "location / { "); found {
		var ok bool
		if stmt, ok = strings.CutSuffix(inner, " }"); !ok {
			return false
		}
	}
	return stmt == "return 301 https://"+domain+"$request_uri ;" ||
		stmt == "return 308 https://"+domain+"$request_uri ;"
}

func challengeLocation(stmt, root string) bool {
	stmt = strings.Replace(stmt, "location ^~ ", "location ", 1)
	inner, ok := strings.CutPrefix(stmt, "location /.well-known/acme-challenge/ { ")
	return ok && (inner == "root "+root+" ; }" || inner == "root "+root+" ; try_files $uri =404 ; }" || inner == "try_files $uri =404 ; }")
}

// Never invent an AAAA from a wildcard or assume a literal belongs to this
// node. One explicit public IPv6 on 443 may supplement IPv4-only DNS.
// The complete server still has to pass the normal template validation.
func existingSiteIPv6(raw string, dns []netip.Addr, local func(netip.Addr) bool) []netip.Addr {
	if len(dns) == 0 || slices.ContainsFunc(dns, netip.Addr.Is6) || !strings.Contains(raw, "]:443") {
		return dns
	}
	statements, _, ok := legacyServer(legacySiteTokens(raw))
	if !ok {
		return dns
	}
	for _, stmt := range statements {
		addr, listen := strings.CutPrefix(stmt, "listen [")
		addr, tls := strings.CutSuffix(addr, "]:443 ssl http2 ;")
		if !listen || !tls {
			continue
		}
		ip, err := netip.ParseAddr(addr)
		if err == nil && ip.Is6() && !ip.Is4In6() && ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() && local(ip) {
			return append(slices.Clone(dns), ip)
		}
	}
	return dns
}

func addSiteAddress(addrs *[]string, addr string) bool {
	current := netip.MustParseAddrPort(addr).Addr()
	for _, existing := range *addrs {
		ip := netip.MustParseAddrPort(existing).Addr()
		if ip == current || ip.BitLen() == current.BitLen() && (ip.IsUnspecified() || current.IsUnspecified()) {
			return false
		}
	}
	*addrs = append(*addrs, addr)
	return true
}

func parseLegacyFlowSite(raw, domain, root string, ips []netip.Addr, v4, v6 bool) (legacyFlowSite, bool) {
	var site legacyFlowSite
	statements, rest, ok := legacyServer(legacySiteTokens(raw))
	if !ok {
		return site, false
	}
	cert := "/etc/letsencrypt/live/" + domain
	required := map[string]bool{
		"ssl_certificate " + cert + "/fullchain.pem ;":   true,
		"ssl_certificate_key " + cert + "/privkey.pem ;": true,
		"server_name " + domain + " ;":                   true,
		"root " + root + " ;":                            true,
		"index index.html ;":                             true,
	}
	backends := map[string]string{
		"listen " + primarySiteIP + ":8080 ;":   primarySiteIP,
		"listen " + secondarySiteIP + ":8080 ;": secondarySiteIP,
	}
	https := map[string]string{"443": "0.0.0.0:443", "0.0.0.0:443": "0.0.0.0:443", "[::]:443": "[::]:443"}
	tls := map[string]string{"127.0.0.1:8443": "127.0.0.1:8443", "0.0.0.0:8443": "0.0.0.0:8443", "[::]:8443": "[::]:8443"}
	for _, ip := range ips {
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
			return site, false
		}
		backends["listen "+net.JoinHostPort(ip.String(), "8080")+" ;"] = ip.String()
		public := net.JoinHostPort(ip.String(), "443")
		https[public] = public
		extra := net.JoinHostPort(ip.String(), "8443")
		tls[extra] = extra
	}
	var location, index, protocols bool
	for _, stmt := range statements {
		switch {
		case required[stmt]:
			delete(required, stmt)
		case !site.http4 && stmt == "listen 80 ;":
			site.http4 = true
		case !site.http6 && stmt == "listen [::]:80 ;":
			site.http6 = true
		case !protocols && stmt == "ssl_protocols TLSv1.3 ;":
			protocols = true
		case site.backend == "" && backends[stmt] != "":
			site.backend = backends[stmt]
		case !index && stmt == "location = /index.html { }":
			index = true
		case !location && staticLocation(stmt):
			location = true
		default:
			addr, listen := strings.CutPrefix(stmt, "listen ")
			addr, secure := strings.CutSuffix(addr, " ssl http2 ;")
			if !listen || !secure {
				return site, false
			}
			switch {
			case https[addr] != "":
				if !addSiteAddress(&site.https, https[addr]) {
					return site, false
				}
			case tls[addr] != "":
				if !addSiteAddress(&site.tls, tls[addr]) {
					return site, false
				}
			default:
				return site, false
			}
		}
	}
	if !location || len(required) != 0 {
		return site, false
	}
	if len(site.https) == 0 {
		// Keep the narrower flow-239 rules for local-only sites.
		if rest != "" || index || site.backend == "" || len(site.tls) > 2 || !slices.Contains(site.tls, "127.0.0.1:8443") || slices.Contains(site.tls, "[::]:8443") {
			return site, false
		}
	} else if rest != "" && !site.httpServer(rest, domain, root) {
		return site, false
	}
	return site, (!site.http4 || v4) && (!site.http6 || v6)
}
