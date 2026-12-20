package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Site selection in the node card may change after enrollment. Record the last
// published binding per domain without changing the administrator's policy.
func activeSiteBindings(p nativePolicy) (sitePolicy, error) {
	out := maps.Clone(p.Sites)
	if out == nil {
		out = sitePolicy{}
	}
	raw, err := readBoundedRegularFile(filepath.Join(p.ReceiptDir, "published-sites.json"), 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	var active sitePolicy
	if err = json.Unmarshal(raw, &active); err != nil {
		return nil, err
	}
	if err = active.validate(); err != nil {
		return nil, err
	}
	for id, b := range active {
		permitted := len(p.Sites) == 0
		b.AllowRemove = false
		for k, old := range p.Sites {
			if old.Domain == b.Domain {
				permitted = true
				b.AllowRemove = old.AllowRemove
				delete(out, k)
			}
		}
		if permitted {
			out[id] = b
		}
	}
	return out, out.validate()
}

func selectSiteBinding(ctx context.Context, base string, bindings, allowed sitePolicy, a siteInstall) (string, error) {
	if !siteDomain(a.Domain) || !siteSlug.MatchString(a.Slug) || !siteID.MatchString(a.Deployment) {
		return "", errors.New("неверная привязка сайта")
	}
	if b, ok := bindings[a.Deployment]; ok && b.Slug == a.Slug && b.Domain == a.Domain {
		return "", nil
	}
	if len(allowed) > 0 {
		found := false
		for _, b := range allowed {
			if b.Domain == a.Domain {
				found = true
			}
		}
		if !found {
			return "", errors.New("домен отсутствует в локальной политике сайтов")
		}
	}
	if a.CDN == nil {
		if err := certDomainForNode(ctx, a.Domain, nil); err != nil {
			return "", err
		}
	} else if err := checkCDNSite(a); err != nil {
		return "", err
	}
	var previous, oldID string
	var remove bool
	for id, b := range bindings {
		if b.Domain == a.Domain {
			previous, oldID, remove = b.Slug, id, b.AllowRemove
			continue
		}
		if id == a.Deployment || b.Slug == a.Slug {
			return "", errors.New("сайт уже привязан к другому домену")
		}
	}
	if a.Slug != previous {
		if _, err := os.Lstat(filepath.Join(base, a.Slug)); !errors.Is(err, os.ErrNotExist) {
			// A crash can leave this exact version staged before the binding receipt.
			marker := filepath.Join(base, a.Slug, ".source-receipts")
			if err != nil {
				return "", err
			}
			if e := trustedSiteDir(marker); e != nil {
				return "", errors.New("каталог нового шаблона уже занят другим сайтом")
			}
			raw, e := readBoundedRegularFile(filepath.Join(marker, "site-domain"), 1024)
			var domain string
			if e != nil || json.Unmarshal(raw, &domain) != nil || domain != a.Domain {
				return "", errors.New("каталог нового шаблона уже занят другим сайтом")
			}
		}
	}
	delete(bindings, oldID)
	bindings[a.Deployment] = siteBinding{Slug: a.Slug, Domain: a.Domain, AllowRemove: remove}
	return previous, bindings.validate()
}

func nodeSiteTask(ctx context.Context, p nativePolicy, t productionTask) (any, error) {
	r := productionSiteRuntime()
	bindings := p.Sites
	if p.nodeServices && p.ReceiptDir != "" {
		lock, err := lockServiceChanges(p.ReceiptDir)
		if err != nil {
			return nil, err
		}
		defer lock.Close()
		bindings, err = activeSiteBindings(p)
		if err != nil {
			return nil, err
		}
		if t.Kind == "decoy.install" {
			var a siteInstall
			if err = strictTask(t.Payload, &a); err != nil {
				return nil, err
			}
			r.previousSlug, err = selectSiteBinding(ctx, r.base, bindings, p.Sites, a)
			if err != nil {
				return nil, err
			}
			conf := siteConfigPath(r.conf, a.Domain)
			if a.CDN != nil {
				// The origin can be behind NAT. Verify the pinned local vhost and
				// its TLS identity instead of assuming its public IP is local.
				if _, _, _, err = r.cdnVHost(a); err != nil {
					return nil, err
				}
				conf = r.cdnPath(a.Domain)
				r.probe = func(ctx context.Context, domain, hash string) error {
					return siteIndexProbe(ctx, domain, hash, "https://"+domain+"/", "127.0.0.1")
				}
				r.reload = func(ctx context.Context) error { return nginxCall(ctx, "systemctl", "reload", "--", "nginx.service") }
			}
			r.prepare = func(ctx context.Context) error {
				if !nodeFileExists("/usr/sbin/nginx") {
					if !p.manageNodePackages {
						return errors.New("установка Nginx запрещена в политике ноды")
					}
					if _, _, e := systemPackages().ensure(ctx, "nginx"); e != nil {
						return e
					}
				}
				return nil
			}
			result, err := r.install(ctx, t, bindings)
			if err != nil {
				return nil, err
			}
			// A redelivered older install may return a cached receipt. Keep the
			// binding of the template that Nginx actually serves.
			raw, err := readBoundedRegularFile(conf, 256<<10)
			if err != nil {
				return nil, err
			}
			active, e := loadActive(filepath.Join(r.base, a.Slug), "current")
			if e != nil || active != a.Version {
				return result, nil
			}
			expected := "root " + filepath.Join(r.base, a.Slug, "current") + ";"
			for line := range strings.SplitSeq(string(raw), "\n") {
				if strings.TrimSpace(line) == expected {
					return result, persistServiceReceipt(p.ReceiptDir, filepath.Join(p.ReceiptDir, "published-sites.json"), bindings)
				}
			}
			return result, nil
		}
	}
	switch t.Kind {
	case "decoy.install":
		return r.install(ctx, t, bindings)
	case "decoy.remove":
		return r.remove(ctx, t, bindings)
	default:
		return r.verify(ctx, t.Payload, bindings)
	}
}

const primarySiteIP = "127.0.0.1"
const secondarySiteIP = "127.0.0.2"

func siteListenIP(raw string) string {
	for _, ip := range []string{primarySiteIP, secondarySiteIP} {
		for l := range strings.SplitSeq(raw, "\n") {
			if strings.Join(strings.Fields(l), " ") == "listen "+ip+":8080;" {
				return ip
			}
		}
	}
	return ""
}
func siteConfigPath(conf, domain string) string {
	return filepath.Join(conf, "axottle-decoy-domain-"+strings.ReplaceAll(domain, ".", "-")+".conf")
}
func existingSiteIP(domain string) string {
	raw, err := readBoundedRegularFile(siteConfigPath(nodeNginxDir, domain), 256<<10)
	if err == nil {
		return siteListenIP(string(raw))
	}
	return ""
}

// Keep 127.0.0.1:8080 free for CrowdSec LAPI, even when it is installed later.
func chooseSiteIP() (string, error) {
	ip := secondarySiteIP
	l, err := net.Listen("tcp4", ip+":8080")
	if err == nil {
		l.Close()
		return ip, nil
	}
	// A different managed Nginx vhost can share this listener. Verify
	// the socket owner too: an inactive config can outlive its service.
	raw, ok := nodeStatusCommand(context.Background(), "ss", "-Hltnp", "sport", "=", "8080")
	if ok {
		for l := range strings.SplitSeq(raw, "\n") {
			f := strings.Fields(l)
			if len(f) >= 6 && f[3] == ip+":8080" && strings.Contains(f[5], `("nginx",pid=`) {
				return ip, nil
			}
		}
	}
	return "", errors.New("локальный адрес сайта 127.0.0.2:8080 занят другой службой")
}
