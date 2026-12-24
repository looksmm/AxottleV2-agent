package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

type publicSiteStep struct {
	body    string
	site    legacyFlowSite
	sharing bool
}

// Nginx opens replacement sockets before releasing the old ones. A Linux
// wildcard would block the more specific bind. For that family only, first
// enable reuseport on the inherited socket, then bind the DNS addresses,
// then return to the exact SDK template. Reverse the same steps on rollback.
// Only the original backup contains text from the historical file.
func (f flowSiteForms) publicSteps(original string) []publicSiteStep {
	steps := []publicSiteStep{{body: original, site: f.legacy}}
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
		steps = append(steps, publicSiteStep{shared, bridged, true}, publicSiteStep{specific, final, true})
	}
	return append(steps, publicSiteStep{body: f.public, site: final})
}

func siteStillMatches(path, expected string) bool {
	b, err := readBoundedRegularFile(path, 256<<10)
	return err == nil && string(b) == expected
}

func (ops flowSiteOps) installPublic(ctx context.Context, path string, perm os.FileMode, next publicSiteStep, before siteSockets) (siteSockets, error) {
	if err := replaceNodeFile(path, []byte(next.body), perm); err != nil {
		return before, err
	}
	if err := ops.check(ctx); err != nil {
		return before, err
	}
	if !siteStillMatches(path, next.body) {
		return before, errors.New("site edited during nginx -t")
	}
	if err := ops.reload(ctx); err != nil {
		return before, err
	}
	now, err := ops.waitPublic(ctx, before, next.site, next.sharing)
	if err != nil {
		return now, err
	}
	if !siteStillMatches(path, next.body) {
		return now, errors.New("site edited during Nginx reload")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := ops.probePublic(probeCtx); err != nil {
		return now, err
	}
	if !siteStillMatches(path, next.body) {
		return now, errors.New("site edited during HTTPS check")
	}
	return now, nil
}

func (ops flowSiteOps) restorePublic(parent context.Context, path string, perm os.FileMode, steps []publicSiteStep, before siteSockets) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 25*time.Second)
	defer cancel()
	var failures error
	for i := len(steps) - 1; i > 0; i-- {
		if siteStillMatches(path, steps[i-1].body) {
			continue
		}
		if !siteStillMatches(path, steps[i].body) {
			return errors.Join(failures, errors.New("site changed, rollback stopped"))
		}
		now, err := ops.installPublic(ctx, path, perm, steps[i-1], before)
		before = now
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("rollback step %d: %w", i, err))
		}
	}
	if steps[0].site.mode() == "staged" {
		failures = errors.Join(failures, ops.probe(ctx))
	}
	return failures
}

func (f flowSiteForms) normalizePublic(ctx context.Context, ops flowSiteOps, path, original string, perm os.FileMode, deadline int64) error {
	ctx, cancel := context.WithDeadline(ctx, time.Unix(deadline, 0))
	defer cancel()
	before, err := f.checkPublic(ctx, ops)
	if err != nil {
		return err
	}
	if f.legacy.mode() == "staged" {
		if err := ops.probe(ctx); err != nil {
			return err
		}
	}
	if f.legacy.backend != f.legacy.localIP() {
		if _, err := chooseSiteIP(); err != nil {
			return err
		}
	}
	if err := backupFlowSite(ops.dir, []byte(original)); err != nil {
		return err
	}
	steps := f.publicSteps(original)
	for i := 1; i < len(steps); i++ {
		if !siteStillMatches(path, steps[i-1].body) {
			return errors.New("site changed during public normalization")
		}
		if deadline <= time.Now().Unix() || ctx.Err() != nil {
			return errors.Join(errors.New("public site deadline expired"), ops.restorePublic(ctx, path, perm, steps[:i], before))
		}
		now, err := ops.installPublic(ctx, path, perm, steps[i], before)
		if err != nil {
			return errors.Join(fmt.Errorf("normalize public step %d: %w", i, err), ops.restorePublic(ctx, path, perm, steps[:i+1], now))
		}
		before = now
	}
	return nil
}
