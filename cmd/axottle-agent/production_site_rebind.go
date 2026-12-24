package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type siteRebindRequest struct {
	Action, From, Domain, Deployment, Version, DomainID string
	Deadline                                            int64
}

func (q siteRebindRequest) valid(now int64) bool {
	return q.Action == "site_rebind" && siteDomain(q.From) && siteDomain(q.Domain) && q.Domain != q.From &&
		nativeTaskID.MatchString(q.DomainID) && siteID.MatchString(q.Deployment) && siteID.MatchString(q.Version) &&
		q.Deadline > now && q.Deadline <= now+120
}

func siteAddresses(ctx context.Context, domain string) ([]netip.Addr, error) {
	lookup, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(lookup, "ip", domain+".")
	if err != nil || len(ips) == 0 {
		return nil, errors.New("DNS не вернул адреса нового домена")
	}
	for i, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || !localCascadeAddress(ip) {
			return nil, errors.New("не все адреса домена принадлежат ноде")
		}
		ips[i] = ip
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	return slices.Compact(ips), nil
}

// Only accept exact agent-generated forms. In particular a rename never
// acquires a public listener previously handed to Xray.
func movedSiteConfig(b siteBinding, current, domain string, ips []netip.Addr) (string, string, error) {
	forms, mode := flowSiteTemplates(b, current, ips, strings.Contains(current, "    listen 80;\n"), strings.Contains(current, "    listen [::]:80;\n"))
	if mode == "" && forms.plain != "" {
		for _, ip := range ips {
			if ip.Is4() && current == strings.Replace(forms.plain, "    server_name", siteTLSConfig(b.Domain, ip.String())+"    server_name", 1) {
				mode = "guarded"
				break
			}
		}
	}
	if mode == "" || mode == "staged" || forms.legacy.managed() || !siteDomain(domain) {
		return "", "", errors.New("конфигурация сайта изменена вручную, занята Flow или не совпадает с адресами DNS")
	}
	next := strings.Replace(current, "listen 127.0.0.1:8080;", "listen 127.0.0.2:8080;", 1)
	next = strings.Replace(next, "server_name "+b.Domain+";", "server_name "+domain+";", 1)
	next = strings.ReplaceAll(next, "/etc/letsencrypt/live/"+b.Domain+"/", "/etc/letsencrypt/live/"+domain+"/")
	return next, mode, nil
}

func siteIndexDigest(dir, version string) (string, error) {
	active, err := loadActive(dir, "current")
	if err != nil || active != version || trustedSiteDir(filepath.Join(dir, "versions", active)) != nil {
		return "", errors.New("изменилась версия сайта")
	}
	index, err := readBoundedRegularFile(filepath.Join(dir, "versions", active, "index.html"), siteContentLimit)
	if err != nil || len(index) == 0 {
		return "", errors.New("не найден index.html")
	}
	return fmt.Sprintf("%x", sha256.Sum256(index)), nil
}

// Hold the site lock through verification and recording the new ownership.
// Keep the original Nginx file until the replacement has been staged.
func (rt siteRuntime) switchVhost(ctx context.Context, oldPath, newPath, old, next string, verify func() error) (err error) {
	current, e := readBoundedRegularFile(oldPath, 256<<10)
	if e != nil || string(current) != old {
		return errors.New("конфигурация Nginx изменилась")
	}
	info, e := os.Lstat(oldPath)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return errors.New("небезопасный файл сайта")
	}
	if oldPath == newPath && old == next {
		return verify()
	}
	perm := info.Mode().Perm()
	if oldPath != newPath {
		file, e := os.OpenFile(newPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if e != nil {
			return errors.New("файл нового домена уже занят или недоступен")
		}
		file.Close()
	}
	if err = replaceNodeFile(newPath, []byte(next), perm); err != nil {
		if oldPath != newPath {
			_ = os.Remove(newPath)
		}
		return err
	}
	if oldPath != newPath {
		if err = os.Remove(oldPath); err != nil {
			return errors.Join(err, os.Remove(newPath))
		}
	}
	if err = rt.check(ctx); err == nil {
		err = rt.reload(ctx)
	}
	if err == nil {
		err = verify()
	}
	if err == nil {
		return nil
	}
	latest, e := readBoundedRegularFile(newPath, 256<<10)
	if e != nil || string(latest) != next {
		return errors.Join(err, errors.New("файл изменён извне, откат остановлен"))
	}
	if e = replaceNodeFile(oldPath, []byte(old), perm); e != nil {
		return errors.Join(err, e)
	}
	if oldPath != newPath {
		if e = os.Remove(newPath); e != nil {
			return errors.Join(err, e)
		}
	}
	recoverCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if e = rt.check(recoverCtx); e == nil {
		e = rt.reload(recoverCtx)
	}
	return errors.Join(err, e)
}

func rebindSite(ctx context.Context, p nativePolicy, raw json.RawMessage) (out webConfigResult, err error) {
	var q siteRebindRequest
	if !p.nodeServices || p.ReceiptDir == "" || len(p.Sites) > 0 || strictTask(raw, &q) != nil || !q.valid(time.Now().Unix()) {
		return out, errors.New("неверное или просроченное задание переноса сайта либо домен закреплён локально")
	}
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return out, e
	}
	defer lock.Close()
	rt := productionSiteRuntime()
	sites, e := rt.lockSites()
	if e != nil {
		return out, e
	}
	defer sites.Close()
	bindings, e := activeSiteBindings(p)
	if e != nil {
		return out, e
	}
	b, ok := bindings[q.Deployment]
	if !ok || (b.Domain != q.From && b.Domain != q.Domain) {
		return out, errors.New("изменилась привязка сайта")
	}
	dir := filepath.Join(rt.base, b.Slug)
	records := filepath.Join(dir, ".source-receipts")
	if trustedSiteDir(records) != nil || trustedSiteDir(rt.conf) != nil {
		return out, errors.New("не найден управляемый каталог сайта")
	}
	marker := filepath.Join(records, "site-domain")
	before, e := readBoundedRegularFile(marker, 1024)
	var owner string
	if e != nil || json.Unmarshal(before, &owner) != nil || (owner != q.From && owner != q.Domain) {
		return out, errors.New("сайт принадлежит другому домену")
	}
	hash, e := siteIndexDigest(dir, q.Version)
	if e != nil {
		return out, e
	}
	ips, e := siteAddresses(ctx, q.Domain)
	if e != nil {
		return out, e
	}
	path := filepath.Join("/etc/letsencrypt/live", q.Domain)
	chain, e := certFile(filepath.Join(path, "fullchain.pem"), false)
	if e != nil {
		return out, e
	}
	key, e := certFile(filepath.Join(path, "privkey.pem"), true)
	if e != nil {
		return out, e
	}
	pair, e := tls.X509KeyPair(chain, key)
	if e != nil || len(pair.Certificate) == 0 {
		return out, errors.New("ключ не соответствует сертификату")
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.VerifyHostname(q.Domain) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return out, errors.New("сертификат не соответствует новому домену или сроку действия")
	}
	oldPath, newPath := siteConfigPath(rt.conf, b.Domain), siteConfigPath(rt.conf, q.Domain)
	previous, e := readBoundedRegularFile(oldPath, 256<<10)
	// Reconcile a completed rename after an interrupted receipt write.
	if errors.Is(e, os.ErrNotExist) && oldPath != newPath {
		oldPath, b.Domain = newPath, q.Domain
		previous, e = readBoundedRegularFile(oldPath, 256<<10)
	}
	if e != nil {
		return out, e
	}
	next, mode, e := movedSiteConfig(b, string(previous), q.Domain, ips)
	if e != nil {
		return out, e
	}
	b.Domain = q.Domain
	bindings[q.Deployment] = b
	if e = bindings.validate(); e != nil {
		return out, e
	}
	if mode == "guarded" {
		tlsIP, err := localSiteIP(ctx)
		if err != nil || !strings.Contains(next, siteTLSConfig(q.Domain, tlsIP)) {
			return out, errors.New("не подтверждена защита локального HTTPS")
		}
	}
	if _, e = chooseSiteIP(); e != nil {
		return out, e
	}
	if !q.valid(time.Now().Unix()) {
		return out, errors.New("истекло время операции")
	}
	e = rt.switchVhost(ctx, oldPath, newPath, string(previous), next, func() error {
		if e := rt.probe(ctx, q.Domain, hash); e != nil {
			return e
		}
		if mode == "public" {
			for _, ip := range ips {
				if e := siteIndexProbe(ctx, q.Domain, hash, "https://"+q.Domain+"/index.html", ip.String()); e != nil {
					return e
				}
			}
		} else if mode == "local" || mode == "guarded" {
			ip := "127.0.0.1"
			if mode == "guarded" {
				var err error
				if ip, err = localSiteIP(ctx); err != nil {
					return err
				}
			}
			if e := siteIndexProbe(ctx, q.Domain, hash, "https://"+q.Domain+":8443/index.html", ip); e != nil {
				return e
			}
		}
		if e := persistServiceReceipt(records, marker, q.Domain); e != nil {
			return e
		}
		if e := persistServiceReceipt(p.ReceiptDir, filepath.Join(p.ReceiptDir, "published-sites.json"), bindings); e != nil {
			return errors.Join(e, persistServiceReceipt(records, marker, owner))
		}
		return nil
	})
	if e != nil {
		return out, e
	}
	return webConfigResult{Applied: true, Valid: true, FlowMode: mode, Service: "nginx.service", Path: newPath, Domain: q.Domain, Deployment: q.Deployment, Version: q.Version, ExpiresAt: leaf.NotAfter.UTC().Format(time.RFC3339), Issuer: leaf.Issuer.CommonName, Serial: fmt.Sprintf("%x", leaf.SerialNumber.Bytes())}, nil
}
