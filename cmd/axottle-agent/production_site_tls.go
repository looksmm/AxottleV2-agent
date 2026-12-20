package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Only the node administrator may opt in and choose a bind address. An install
// task cannot request a public socket, change packet filtering or replace 443.
const siteTLSFile = "/etc/axottle-agent/site-local.ip"

func guardedSiteIP(raw, rules string) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return "", errors.New("invalid local site IPv4")
	}
	canonical := strings.Join(strings.Fields(rules), " ")
	const guard = `table inet axottle_site_local { chain input { type filter hook input priority filter - 5; policy accept; iifname != "lo" tcp dport 8443 counter drop } }`
	if canonical != guard && canonical != strings.Replace(guard, "filter - 5", "-5", 1) {
		return "", errors.New("local HTTPS requires the 8443 input guard")
	}
	return ip.String(), nil
}

func localSiteIP(ctx context.Context) (string, error) {
	raw, err := readBoundedRegularFile(siteTLSFile, 128)
	if err != nil {
		return "", err
	}
	out, ok := nodeStatusCommand(ctx, "nft", "-s", "list", "chain", "inet", "axottle_site_local", "input")
	if !ok {
		return "", errors.New("cannot verify local HTTPS input guard")
	}
	return guardedSiteIP(string(raw), out)
}

func siteTLSConfig(domain, ip string) string {
	return fmt.Sprintf(`    listen %s:8443 ssl;
    http2 on;
    ssl_certificate /etc/letsencrypt/live/%s/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/%s/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
`, ip, domain, domain)
}
