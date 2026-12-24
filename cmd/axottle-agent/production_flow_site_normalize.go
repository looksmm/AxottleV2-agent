package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Keep the original in the trusted site directory, outside both the web
// root (current/) and the Nginx include tree. A retry never overwrites it.
func backupFlowSite(dir string, old []byte) error {
	path := filepath.Join(dir, fmt.Sprintf(".selfsteal-%x.conf.bak", sha256.Sum256(old)))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errors.New("unsafe site backup")
		}
		b, e := readBoundedRegularFile(path, 256<<10)
		if e != nil || !bytes.Equal(b, old) {
			return errors.New("site backup differs or is unreadable")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = f.Write(old); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

type siteStep struct {
	body    string
	site    legacyFlowSite
	sharing bool
}

func siteStillMatches(path, expected string) bool {
	b, err := readBoundedRegularFile(path, 256<<10)
	return err == nil && string(b) == expected
}

func (ops flowSiteOps) installSite(ctx context.Context, path string, perm os.FileMode, next siteStep, before siteSockets) (siteSockets, error) {
	if err := replaceNodeFile(path, []byte(next.body), perm); err != nil {
		return before, err
	}
	if err := ops.check(ctx); err != nil {
		return before, err
	}
	if err := ops.verify(ctx, path, next.body); err != nil {
		return before, err
	}
	if !siteStillMatches(path, next.body) {
		return before, errors.New("site edited during Nginx validation")
	}
	started := time.Now()
	if err := ops.reload(ctx); err != nil {
		return before, err
	}
	now, err := ops.waitSite(ctx, before, next.site, next.sharing)
	if err != nil {
		return now, err
	}
	if ops.confirmed != nil {
		ops.confirmed(before, now, time.Since(started))
	}
	if !siteStillMatches(path, next.body) {
		return now, errors.New("site edited during Nginx reload")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	probe := ops.probePublic
	if next.site.mode() == "local" {
		probe = ops.probe
	}
	if err := probe(probeCtx); err != nil {
		return now, err
	}
	if !siteStillMatches(path, next.body) {
		return now, errors.New("site edited during HTTPS check")
	}
	return now, nil
}

func (ops flowSiteOps) restoreSite(parent context.Context, path string, perm os.FileMode, steps []siteStep, before siteSockets) error {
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
		now, err := ops.installSite(ctx, path, perm, steps[i-1], before)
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

// Local normalization does not own the other ports of the host. Validate
// only TCP/8443, including the absence of all non-loopback binds afterwards.
func (f flowSiteForms) localSteps(original string) []siteStep {
	return []siteStep{
		{body: original, site: legacyFlowSite{tls: f.legacy.tls}},
		{body: f.local, site: legacyFlowSite{tls: []string{primarySiteIP + ":8443"}}},
	}
}

func (f flowSiteForms) normalizeSite(ctx context.Context, ops flowSiteOps, path, original string, perm os.FileMode, deadline int64) error {
	ctx, cancel := context.WithDeadline(ctx, time.Unix(deadline, 0))
	defer cancel()
	mode := f.legacy.mode()
	var steps []siteStep
	var before siteSockets
	var err error
	if mode == "local" || mode == "staged" {
		if err := ops.probe(ctx); err != nil {
			return err
		}
	}
	if mode == "local" {
		steps = f.localSteps(original)
		before, err = ops.sockets(ctx)
		if err == nil && !before.matches(steps[0].site, false) {
			return fmt.Errorf("unexpected TCP/8443 listeners before reload: %s", before.summary())
		}
	} else {
		steps = f.publicSteps(original)
		before, err = f.checkPublic(ctx, ops)
	}
	if err != nil {
		return err
	}
	if f.legacy.backend != f.legacy.localIP() {
		if _, err := chooseSiteIP(); err != nil {
			return err
		}
	}
	if !siteStillMatches(path, original) {
		return errors.New("site changed before normalization")
	}
	if err := ops.verify(ctx, path, original); err != nil {
		return err
	}
	if err := backupFlowSite(ops.dir, []byte(original)); err != nil {
		return err
	}
	for i := 1; i < len(steps); i++ {
		if !siteStillMatches(path, steps[i-1].body) {
			return errors.New("site changed during normalization")
		}
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), ops.restoreSite(ctx, path, perm, steps[:i], before))
		}
		now, err := ops.installSite(ctx, path, perm, steps[i], before)
		if err != nil {
			return errors.Join(fmt.Errorf("normalize %s step %d: %w", mode, i, err), ops.restoreSite(ctx, path, perm, steps[:i+1], now))
		}
		before = now
	}
	return nil
}
