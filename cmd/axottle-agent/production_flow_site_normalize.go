package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

func siteTLSListenersMatch(raw, public string) bool {
	want := map[string]bool{primarySiteIP + ":8443": true}
	if public != "" {
		want[public] = true
	}
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[0] != "LISTEN" || !want[f[3]] ||
			!strings.Contains(line, `("nginx",pid=`) || strings.Count(line, `("nginx",pid=`) != strings.Count(line, "pid=") {
			return false
		}
		delete(want, f[3])
	}
	return len(want) == 0
}

// A successful reload command can precede Nginx switching workers. Check
// the actual listeners so a still-live old worker cannot mask a bad reload.
func checkLocalSiteListeners(ctx context.Context, site legacyFlowSite, after bool) error {
	public := ""
	for _, addr := range site.tls {
		if addr != primarySiteIP+":8443" {
			public = addr
		}
	}
	if after {
		public = ""
	} else if site.backend != site.localIP() {
		if _, err := chooseSiteIP(); err != nil {
			return err
		}
	}
	for attempt := 0; ; attempt++ {
		out, ok := nodeStatusCommand(ctx, "ss", "-Hltnp", "sport", "=", "8443")
		if ok && siteTLSListenersMatch(out, public) {
			return nil
		}
		if !ok || !after || attempt >= 20 {
			return errors.New("unexpected Nginx listeners on TCP/8443")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}
