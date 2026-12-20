package main

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

// Called with the service lock. Only move a backend that belongs to a
// registered, unmodified site. Never stop an unknown owner of port 8080.
func prepareCrowdSec(ctx context.Context, p nativePolicy) error {
	if !p.nodeServices || p.ReceiptDir == "" {
		return nil
	}
	bindings, err := activeSiteBindings(p)
	if err != nil || len(bindings) == 0 {
		return err
	}
	rt := productionSiteRuntime()
	lock, err := rt.lockSites()
	if err != nil {
		return err
	}
	defer lock.Close()
	for _, b := range bindings {
		name := siteConfigPath(rt.conf, b.Domain)
		data, e := readBoundedRegularFile(name, 256<<10)
		if e != nil || siteListenIP(string(data)) != primarySiteIP {
			continue
		}
		if _, e = chooseSiteIP(); e != nil {
			return e
		}
		// Preserve the published addresses verbatim, including when DNS is down.
		var ips []netip.Addr
		for line := range strings.SplitSeq(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) == 4 && f[0] == "listen" {
				if addr, e := netip.ParseAddrPort(f[1]); e == nil && addr.Port() == 443 {
					ips = append(ips, addr.Addr())
				}
			}
		}
		if len(ips) == 0 {
			ips, e = siteAddresses(ctx, b.Domain)
			if e != nil {
				return e
			}
		}
		next, _, e := movedSiteConfig(b, string(data), b.Domain, ips)
		if e != nil {
			return e
		}
		dir := filepath.Join(rt.base, b.Slug)
		version, e := loadActive(dir, "current")
		if e != nil {
			return e
		}
		hash, e := siteIndexDigest(dir, version)
		if e != nil {
			return e
		}
		if e = rt.switchVhost(ctx, name, name, string(data), next, func() error { return rt.probe(ctx, b.Domain, hash) }); e != nil {
			return e
		}
	}
	return nil
}

func crowdSecReady(ctx context.Context, run func(context.Context, string, ...string) (string, bool)) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	for {
		state, ok := run(ctx, "systemctl", "is-active", "--", "crowdsec.service")
		if ok && strings.TrimSpace(state) == "active" {
			if _, ok = run(ctx, "/usr/bin/cscli", "lapi", "status"); ok {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("CrowdSec не подтвердил готовность локального API. Проверьте журнал crowdsec.service и занятость 127.0.0.1:8080")
		case <-time.After(400 * time.Millisecond):
		}
	}
}
