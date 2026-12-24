package main

import (
	"net"
	"slices"
	"strings"
)

// Nginx opens replacement sockets before releasing the old ones. A Linux
// wildcard would block the more specific bind. For that family only, first
// enable reuseport on the inherited socket, then bind the DNS addresses,
// then return to the exact SDK template. Reverse the same steps on rollback.
// Only the original backup contains text from the historical file.
func (f flowSiteForms) publicSteps(original string) []siteStep {
	steps := []siteStep{{body: original, site: f.legacy}}
	final := legacyFlowSite{backend: f.legacy.localIP(), http4: f.legacy.http4, http6: f.legacy.http6}
	bridged := final
	shared, specific := f.public, f.public
	for _, ip := range f.addresses {
		addr := net.JoinHostPort(ip.String(), "443")
		final.https = append(final.https, addr)
		wild := "0.0.0.0:443"
		if ip.Is6() {
			wild = "[::]:443"
		}
		if !slices.Contains(f.legacy.https, wild) {
			bridged.https = append(bridged.https, addr)
			continue
		}
		line := "    listen " + addr + " ssl http2;\n"
		replacement := ""
		if !slices.Contains(bridged.https, wild) {
			bridged.https = append(bridged.https, wild)
			replacement = "    listen " + wild + " ssl http2 reuseport;\n"
		}
		shared = strings.Replace(shared, line, replacement, 1)
		specific = strings.Replace(specific, line, "    listen "+addr+" ssl http2 reuseport;\n", 1)
	}
	if specific != f.public {
		steps = append(steps, siteStep{shared, bridged, true}, siteStep{specific, final, true})
	}
	return append(steps, siteStep{body: f.public, site: final})
}
