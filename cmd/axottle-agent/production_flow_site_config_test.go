package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestSiteConfigIncludes(t *testing.T) {
	body, b, _ := legacyFixture(t)
	path := siteConfigPath(nodeNginxDir, b.Domain)
	head := "# configuration file /etc/nginx/nginx.conf:\nhttp { include /etc/nginx/conf.d/*.conf; }\n\n"
	file := "# configuration file " + path + ":\n" + body + "\n"
	other := "# configuration file /etc/nginx/conf.d/other.conf:\n"
	for _, dump := range []string{head + file, head + file + other + "server { listen 8088; }\n", head + other + "server { listen 80; }\n" + file} {
		if err := checkSiteDump(dump, path, body); err != nil {
			t.Fatal(err)
		}
	}
	shared := other + "server { listen 8.8.8.8:8443 ssl; server_name other.example.org; }\n"
	for name, dump := range map[string]string{
		"inactive file":        head,
		"wrong path":           head + strings.Replace(file, path, path+".bak", 1),
		"stale content":        head + strings.Replace(file, "TLSv1.3", "TLSv1.2", 1),
		"duplicate":            head + file + file,
		"truncated":            head + strings.TrimSuffix(file, "\n"),
		"extra content":        head + file + "server {}\n",
		"shared socket before": head + shared + file,
		"shared socket after":  head + file + shared,
		"upstream":             head + file + other + "proxy_pass https://127.0.0.1:8443;\n",
	} {
		err := checkSiteDump(dump, path, body)
		if err == nil || strings.Contains(err.Error(), "other.example.org") || strings.Contains(err.Error(), "proxy_pass") {
			t.Errorf("%s: expected a safe rejection, got %v", name, err)
		}
	}
}

func TestLocalSiteReloadWindow(t *testing.T) {
	raw, b, ips := legacyFixture(t)
	f, _ := flowSiteTemplates(b, raw, ips, false, false)
	steps := f.localSteps(raw)
	for _, tc := range []string{"slow reload", "unchanged workers", "retained socket", "inspection failed", "deadline"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				old := fakeSiteSockets(steps[0].site, 1)
				target := steps[1].site
				ops := flowSiteOps{sockets: func(context.Context) (siteSockets, error) {
					switch tc {
					case "slow reload":
						if time.Since(start) >= 5*time.Second {
							return fakeSiteSockets(target, 2), nil
						}
					case "unchanged workers":
						return fakeSiteSockets(target, 1), nil
					case "retained socket":
						return fakeSiteSockets(steps[0].site, 2), nil
					case "inspection failed":
						return siteSockets{}, fmt.Errorf("ss failed")
					}
					return old, nil
				}}
				limit := 12 * time.Second
				if tc == "deadline" {
					limit = time.Second
				}
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				got, err := ops.waitSite(ctx, old, target, false)
				if tc == "slow reload" {
					if err != nil || time.Since(start) < 5*time.Second || time.Since(start) > 6*time.Second || !got.matches(target, false) || !got.replacedWorkers(old) {
						t.Fatalf("incorrect handoff: %v after %v", err, time.Since(start))
					}
				} else if err == nil || time.Since(start) != limit || !strings.Contains(err.Error(), "127.0.0.1:8443") || got.master != old.master {
					t.Fatalf("missing failure evidence: %v after %v", err, time.Since(start))
				}
			})
		})
	}
}
