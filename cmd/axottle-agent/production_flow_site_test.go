package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/looksmm/AxottleV2-sdk/nodediag"
)

func TestManagedFlowSite(t *testing.T) {
	b := siteBinding{Slug: "inkdown", Domain: "site.example.com"}
	ips := []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2606:4700:4700::1111")}
	root := nodeSiteDir + "/inkdown/current"
	for _, ip := range []string{"127.0.0.1", "127.0.0.2"} {
		simple := "server {\n    listen " + ip + ":8080;\n    server_name site.example.com;\n    root " + root + ";\n    index index.html;\n    location / { try_files $uri $uri/ /index.html =404; }\n}\n"
		site, ok := nodediag.SiteHTTPSConfig(simple, b.Domain, root, ips, true, true)
		if !ok {
			t.Fatal("publish")
		}
		forms, state := flowSiteTemplates(b, site, ips, true, true)
		if state != "public" {
			t.Fatal("unknown generated site")
		}
		if _, mode := forms.next(state, "flow_release"); mode != "" {
			t.Fatal("skipped local verification")
		}
		staged, mode := forms.next(state, "flow_stage")
		if mode != "staged" || strings.Count(staged, ":443 ssl") != 2 || !strings.Contains(staged, "127.0.0.1:8443 ssl") {
			t.Fatal("staging changed public ports")
		}
		local, mode := forms.next(mode, "flow_release")
		if mode != "local" || strings.Contains(local, ":443 ") || !strings.Contains(local, "listen 80;") || !strings.Contains(local, "[::]:80;") || strings.Count(local, ":8443") != 1 || !strings.Contains(local, "listen 127.0.0.1:8443 ssl") {
			t.Fatal("handoff")
		}
		if restored, state := forms.next(mode, "flow_restore"); state != "staged" || restored != staged {
			t.Fatal("restore")
		}
		for src, want := range map[string]string{simple: "plain", staged: "staged", local: "local", site + "# managed manually\n": "", strings.Replace(site, "8.8.8.8", "8.8.4.4", 1): "", strings.Replace(site, "/inkdown/", "/other/", 1): ""} {
			if _, got := flowSiteTemplates(b, src, ips, true, true); got != want {
				t.Fatalf("expected %q got %q", want, got)
			}
		}
	}
}
