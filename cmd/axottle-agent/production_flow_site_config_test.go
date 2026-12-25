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
		"missing section body": head + file + other,
		"empty section":        head + file + other + "# configuration file /etc/nginx/third.conf:\nlisten 80;\n",
		"broken header":        head + file + "# configuration file relative.conf:\nlisten 80;\n",
		"broken quote":         head + file + other + "set $v 'unterminated;\nlisten 8443;\n",
		"incomplete directive": head + file + other + "listen 8443\n",
		"incomplete server":    head + file + other + "server { listen 80;\n",
		"missing separator":    head + file + other + "listen 80;",
	} {
		err := checkSiteDump(dump, path, body)
		if err == nil || strings.Contains(err.Error(), "other.example.org") || strings.Contains(err.Error(), "proxy_pass") {
			t.Errorf("%s: expected a safe rejection, got %v", name, err)
		}
	}
}

func TestSiteConfigPortReferences(t *testing.T) {
	body, b, _ := legacyFixture(t)
	path := siteConfigPath(nodeNginxDir, b.Domain)
	head := "# configuration file /etc/nginx/nginx.conf:\nhttp { include conf.d/*.conf; }\n\n"
	file := "# configuration file " + path + ":\n" + body + "\n"
	const other = "/etc/nginx/conf.d/before-8443.conf"
	section := "# configuration file " + other + ":\n"
	for _, content := range []string{
		"# listen 8443 ssl;\nserver { listen 443; } # proxy_pass https://127.0.0.1:8443;",
		"server {\n# configuration file /old.conf used to listen on 8443\nlisten 443;\n}",
		"server { listen 18443 ssl; listen [::1]:84430; server_name mirror8443.example.org; }",
		"access_log /logs/8443; include /etc/nginx/include-8443.conf; keepalive_requests 8443;",
		"set $label 'listen 8443;'; add_header X-Test \"# ; } proxy_pass http://a:8443;\";",
		"set $banner 'listen 127.0.0.1:8443'; proxy_set_header Host $host:8443;",
		"return 200 \"listen 8443; # quoted\"; proxy_pass http://example.org:443/8443?port=8443;",
		"proxy_pass http://unix:/tmp/sock:8443.sock:/; server unix:/run/8443.sock;",
		"proxy_pass https://example.org/path:8443; listen [2001:db8::8443]:443;",
		"upstream web { server app:443 max_fails=8443; }",
		"listen # 8443\n  443 ssl; proxy_pass http://${backend}:8444;",
		"map $host $address { default 127.0.0.1:18443; }",
		"stream { server { listen [::]:8444-8449; } }",
	} {
		if err := checkSiteDump(head+file+section+content+"\n", path, body); err != nil {
			t.Errorf("false positive for %q: %v", content, err)
		}
	}
	for _, content := range []string{
		"listen 8443 ssl;",
		"server { listen [::]:8443 ssl; }",
		"listen # another line\n  \"*:8443\" ssl;",
		"listen 8440-8450;",
		"listen 0.0.0.0:08443 ssl;",
		"server { location /x { proxy_pass 'https://private:8443/token'; } }",
		"upstream pool { server [::1]:8443 max_fails=2; }",
		"proxy_pass https://${backend}:8443$request_uri;",
		"proxy_pass \"https://private:8443/a path\";",
		"proxy_pass 127.0.0.1:8443;",
		"stream { server { listen 12345; pass 127.0.0.1:8443; } }",
		"map $host $address { default 127.0.0.1:8443; }",
		"ssl_ocsp_responder http://private:8443;",
		"proxy_bind 127.0.0.1:8443;",
		"grpc_pass grpcs://private:8443;",
		"fastcgi_pass 127.0.0.1:8443;",
		"uwsgi_pass private:8443;",
		"scgi_pass private:8443;",
		"memcached_pass private:8443;",
		"resolver 192.0.2.1 [2001:db8::1]:8443;",
		"set $backend http://private:8443;",
		"return 308 https://$host:8443$request_uri;",
		"add_header X-Test 'a; # b'; listen 8443;",
		"add_header X-Test \"foo\\\"; # escaped\"; listen 8443;",
	} {
		conf := section + "# example\r\n\r\n  " + content + "\n"
		for _, dump := range []string{head + conf + file, head + file + conf} {
			err := checkSiteDump(dump, path, body)
			if err == nil || err.Error() != "Nginx port 8443 conflict in "+other+":3" {
				t.Errorf("missing file and directive line for %q: %v", content, err)
			}
		}
	}
	main := "# configuration file /etc/nginx/nginx.conf:\nhttp {\n  server {\n    listen 8443;\n  }\n}\n\n"
	if err := checkSiteDump(main+file, path, body); err == nil || !strings.HasSuffix(err.Error(), "/etc/nginx/nginx.conf:3") {
		t.Fatalf("main file location: %v", err)
	}
	dump := head + file + section + "\n# configuration file /etc/nginx/third.conf:\n# comment\nlisten 8443;\n"
	if err := checkSiteDump(dump, path, body); err == nil || !strings.HasSuffix(err.Error(), "/etc/nginx/third.conf:2") {
		t.Fatalf("line numbers must reset with each file: %v", err)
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
