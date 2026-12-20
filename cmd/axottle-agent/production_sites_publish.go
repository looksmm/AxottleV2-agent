package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func ensureSiteDir(p string, mode os.FileMode) error {
	if _, e := os.Lstat(p); errors.Is(e, os.ErrNotExist) {
		parent := filepath.Dir(p)
		if e = ensureSiteDir(parent, mode); e != nil {
			return e
		}
		if e = os.Mkdir(p, mode); e != nil && !errors.Is(e, os.ErrExist) {
			return e
		}
	}
	return trustedSiteDir(p)
}
func sameSiteFiles(versionDir string, a siteInstall) bool {
	got := 0
	e := filepath.WalkDir(versionDir, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		n, e := filepath.Rel(versionDir, p)
		if e != nil {
			return e
		}
		v, ok := a.Files[n]
		if !ok {
			return errors.New("unexpected file")
		}
		data, e := readBoundedRegularFile(p, int64(len(v)))
		if e != nil || !bytes.Equal(data, []byte(v)) {
			return errors.New("different file")
		}
		got++
		return nil
	})
	return e == nil && got == len(a.Files)
}
func stageSite(dir string, a siteInstall, names []string) error {
	versionDir := filepath.Join(dir, "versions", a.Version)
	if _, e := os.Lstat(versionDir); e == nil {
		if trustedSiteDir(versionDir) != nil || !sameSiteFiles(versionDir, a) {
			return errors.New("site version already exists with different content")
		}
		return nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	temp, e := os.MkdirTemp(filepath.Join(dir, "versions"), ".stage-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(temp)
	for _, n := range names {
		p := filepath.Join(temp, n)
		if e = os.MkdirAll(filepath.Dir(p), 0755); e != nil {
			return e
		}
		// Daemons may run with UMask=0077. Set public permissions explicitly
		// inside the newly created version tree, never on a private parent.
		f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.WriteString(a.Files[n])
		if e == nil {
			e = f.Chmod(0644)
		}
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
	}
	if e = filepath.WalkDir(temp, func(p string, d os.DirEntry, e error) error {
		if e == nil && d.IsDir() {
			return os.Chmod(p, 0755)
		}
		return e
	}); e != nil {
		return e
	}
	return os.Rename(temp, versionDir)
}
func (r siteRuntime) vhost(a siteInstall, dir string) (filename, body string, create bool, e error) {
	if e = trustedSiteDir(r.conf); e != nil {
		return
	}
	if a.CDN != nil {
		return r.cdnVHost(a)
	}
	filename = siteConfigPath(r.conf, a.Domain)
	current := filepath.Join(dir, "current")
	body = fmt.Sprintf("server {\n    listen 127.0.0.1:8080;\n    server_name %s;\n    root %s;\n    index index.html;\n    location / { try_files $uri $uri/ /index.html =404; }\n}\n", a.Domain, current)
	if r.tlsIP != "" {
		body = strings.Replace(body, "    server_name", siteTLSConfig(a.Domain, r.tlsIP)+"    server_name", 1)
	}
	data, err := readBoundedRegularFile(filename, 256<<10)
	if errors.Is(err, os.ErrNotExist) {
		if r.chooseIP != nil {
			ip, err := r.chooseIP()
			if err != nil {
				e = err
				return
			}
			body = strings.Replace(body, primarySiteIP+":8080", ip+":8080", 1)
		}
		create = true
		return
	}
	if err != nil {
		e = err
		return
	}
	// Imported standalone sites can already own TLS or share their listener with
	// a Flow. Retain the complete vhost when it serves this bound domain and root.
	host, root := false, false
	oldRoot := filepath.Join(r.base, r.previousSlug, "current") + ";"
	text := string(data)
	if ip := siteListenIP(text); ip != "" {
		body = strings.Replace(body, primarySiteIP+":8080", ip+":8080", 1)
	}
	for l := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(l))
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "server_name":
			if len(fields) != 2 || fields[1] != a.Domain+";" {
				e = errors.New("Nginx file belongs to another host")
				return
			}
			host = true
		case "root":
			if len(fields) == 2 && fields[1] == oldRoot && r.previousSlug != "" && r.previousSlug != a.Slug {
				text = strings.ReplaceAll(text, l, strings.Replace(l, oldRoot, current+";", 1))
				create = true
			} else if len(fields) != 2 || fields[1] != current+";" {
				e = errors.New("Nginx file has a different document root")
				return
			}
			root = true
		}
	}
	if r.tlsIP != "" && !strings.Contains(text, siteTLSConfig(a.Domain, r.tlsIP)) {
		e = errors.New("existing site does not match the managed HTTPS binding")
		return
	}
	if create {
		body = text
	}
	if !root || !host {
		e = errors.New("could not identify managed site in existing Nginx file")
	}
	return
}

type siteIntent struct {
	Task, Deployment, Version, Old, Previous, ConfigSHA string
	CDNSite                                             bool   `json:",omitempty"`
	OldConfig                                           string `json:",omitempty"`
	CreatedVersion                                      bool
}
type siteReceipt struct {
	Digest string
	Result installedSite
}

func readOptionalLink(dir, name string) (string, error) {
	v, e := loadActive(dir, name)
	if errors.Is(e, os.ErrNotExist) {
		return "", nil
	}
	return v, e
}
func (r siteRuntime) undo(ctx context.Context, dir, pending, conf string, tx siteIntent) error {
	v, e := readOptionalLink(dir, "current")
	if e != nil {
		return e
	}
	if v != tx.Old && v != tx.Version {
		return errors.New("active site changed outside the interrupted deployment")
	}
	if e = atomicSiteLink(dir, "current", tx.Old); e != nil {
		return e
	}
	if e = atomicSiteLink(dir, "previous", tx.Previous); e != nil {
		return e
	}
	if tx.ConfigSHA != "" {
		data, e := readBoundedRegularFile(conf, 256<<10)
		if e == nil {
			if tx.OldConfig != "" && string(data) == tx.OldConfig {
				// Failed or interrupted before replacement.
			} else if fmt.Sprintf("%x", sha256.Sum256(data)) != tx.ConfigSHA {
				return errors.New("Nginx configuration changed after deployment")
			} else if tx.OldConfig != "" {
				mode := os.FileMode(0644)
				if tx.CDNSite {
					mode = 0600
				}
				if e = replaceNodeFile(conf, []byte(tx.OldConfig), mode); e != nil {
					return e
				}
			} else if e = os.Remove(conf); e != nil {
				return e
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	if e = r.check(ctx); e != nil {
		return e
	}
	if e = r.reload(ctx); e != nil {
		return e
	}
	if tx.CreatedVersion && tx.Version != tx.Old && tx.Version != tx.Previous {
		if e = os.RemoveAll(filepath.Join(dir, "versions", tx.Version)); e != nil {
			return e
		}
	}
	return os.Remove(pending)
}
func (r siteRuntime) lockSites() (*os.File, error) {
	if e := ensureSiteDir(filepath.Dir(r.base), 0700); e != nil {
		return nil, e
	}
	if e := ensureSiteDir(r.base, 0755); e != nil {
		return nil, e
	}
	lock, err := os.Open(r.base)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another site change is in progress")
	}
	return lock, nil
}
func (r siteRuntime) publish(ctx context.Context, task string, a siteInstall, names []string, total int64) (installedSite, error) {
	var zero installedSite
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	lock, e := r.lockSites()
	if e != nil {
		return zero, e
	}
	defer lock.Close()
	dir := filepath.Join(r.base, a.Slug)
	records := filepath.Join(dir, ".source-receipts")
	if e = ensureSiteDir(dir, 0755); e != nil {
		return zero, e
	}
	if e = ensureSiteDir(records, 0700); e != nil {
		return zero, e
	}
	if r.prepare != nil {
		bindingFile := filepath.Join(records, "site-domain")
		b, err := readBoundedRegularFile(bindingFile, 1024)
		var domain string
		switch {
		case errors.Is(err, os.ErrNotExist):
			if e = persistServiceReceipt(records, bindingFile, a.Domain); e != nil {
				return zero, e
			}
		case err != nil || json.Unmarshal(b, &domain) != nil || domain != a.Domain:
			return zero, errors.New("каталог сайта привязан к другому домену")
		}
	}
	if e = finishSiteRemoval(dir, records); e != nil {
		return zero, e
	}
	if e = ensureSiteDir(filepath.Join(dir, "versions"), 0755); e != nil {
		return zero, e
	}
	raw, _ := json.Marshal(a)
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	receipt := filepath.Join(records, task+".json")
	pending := filepath.Join(records, "pending")
	conf, body, create, e := r.vhost(a, dir)
	if e != nil {
		return zero, e
	}
	if data, e := readBoundedRegularFile(pending, 2<<20); e == nil {
		var tx siteIntent
		if json.Unmarshal(data, &tx) != nil || !nativeTaskID.MatchString(tx.Task) || !siteID.MatchString(tx.Version) || tx.Deployment != a.Deployment || tx.Old != "" && !siteID.MatchString(tx.Old) || tx.Previous != "" && !siteID.MatchString(tx.Previous) {
			return zero, errors.New("unrecognized pending site operation")
		}
		// Commit receipt is durable before intent removal. Recover that boundary without rollback.
		if b, err := readBoundedRegularFile(filepath.Join(records, tx.Task+".json"), 1<<18); err == nil {
			var rec siteReceipt
			if json.Unmarshal(b, &rec) != nil || rec.Result.Active != tx.Version {
				return zero, errors.New("invalid completion record")
			}
			if e = os.Remove(pending); e != nil {
				return zero, e
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return zero, err
		} else {
			if e = r.undo(ctx, dir, pending, conf, tx); e != nil {
				return zero, e
			}
		}
		conf, body, create, e = r.vhost(a, dir)
		if e != nil {
			return zero, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return zero, e
	}
	if data, e := readBoundedRegularFile(receipt, 1<<18); e == nil {
		var rec siteReceipt
		if json.Unmarshal(data, &rec) != nil || rec.Digest != digest {
			return zero, errors.New("task ID belongs to another site request")
		}
		return rec.Result, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return zero, e
	}
	if e = r.check(ctx); e != nil {
		return zero, e
	}
	old, e := readOptionalLink(dir, "current")
	if e != nil {
		return zero, e
	}
	prev, e := readOptionalLink(dir, "previous")
	if e != nil {
		return zero, e
	}
	_, statErr := os.Lstat(filepath.Join(dir, "versions", a.Version))
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return zero, statErr
	}
	tx := siteIntent{CDNSite: a.CDN != nil, Task: task, Deployment: a.Deployment, Version: a.Version, Old: old, Previous: prev, CreatedVersion: errors.Is(statErr, os.ErrNotExist)}
	if create {
		if previous, err := readBoundedRegularFile(conf, 256<<10); err == nil {
			if tx.CDNSite {
				if next, checkErr := r.cdnContent(a, string(previous)); checkErr != nil || next != body {
					return zero, errors.New("конфигурация CDN изменилась во время установки")
				}
			} else if r.previousSlug == "" {
				return zero, errors.New("конфигурация Nginx изменилась во время установки")
			}
			tx.OldConfig = string(previous)
		} else if tx.CDNSite || !errors.Is(err, os.ErrNotExist) {
			return zero, err
		}
		tx.ConfigSHA = fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	}
	if e = persistServiceReceipt(records, pending, tx); e != nil {
		return zero, e
	}
	apply := func() error {
		if e := stageSite(dir, a, names); e != nil {
			return e
		}
		if create {
			tmp, e := os.CreateTemp(r.conf, ".site-")
			if e != nil {
				return e
			}
			defer os.Remove(tmp.Name())
			_, e = tmp.WriteString(body)
			if e == nil {
				if !tx.CDNSite {
					e = tmp.Chmod(0644)
				}
			}
			if e == nil {
				e = tmp.Sync()
			}
			ce := tmp.Close()
			if e != nil {
				return e
			}
			if ce != nil {
				return ce
			}
			if tx.OldConfig != "" {
				b, err := readBoundedRegularFile(conf, 256<<10)
				if err != nil || string(b) != tx.OldConfig {
					return errors.New("конфигурация сайта изменилась во время установки")
				}
				e = os.Rename(tmp.Name(), conf)
			} else {
				e = os.Link(tmp.Name(), conf)
			}
			if e != nil {
				return e
			}
		}
		if e := r.check(ctx); e != nil {
			return e
		}
		if old != a.Version {
			if e := atomicSiteLink(dir, "current", a.Version); e != nil {
				return e
			}
			if e := atomicSiteLink(dir, "previous", old); e != nil {
				return e
			}
		}
		if e := r.reload(ctx); e != nil {
			return e
		}
		if e := r.repair(ctx, a.Slug); e != nil {
			return e
		}
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(a.Files["index.html"])))
		if err := r.probe(ctx, a.Domain, digest); err != nil {
			return err
		}
		if r.tlsIP != "" {
			if err := siteIndexProbe(ctx, a.Domain, digest, "https://"+a.Domain+":8443/index.html", r.tlsIP); err != nil {
				return fmt.Errorf("local HTTPS verification failed: %w", err)
			}
		}
		return nil
	}
	if e = apply(); e != nil {
		rb, stop := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
		defer stop()
		if er := r.undo(rb, dir, pending, conf, tx); er != nil {
			return zero, fmt.Errorf("%w; previous site recovery incomplete: %v", e, er)
		}
		return zero, e
	}
	previous := old
	if old == a.Version {
		previous = prev
	}
	result := installedSite{CDNSite: tx.CDNSite, LocalTLS: r.tlsIP != "", Slug: a.Slug, Deployment: a.Deployment, Path: filepath.Join(dir, "current"), Active: a.Version, Previous: previous, Bytes: total, Files: names, Log: []string{"Nginx configuration validated", "Nginx served the expected index from the active release"}}
	// Mark versions successfully published by this Agent. Retention must leave
	// unrelated directories in imported deployments alone.
	if e = ensureSiteDir(filepath.Join(records, "versions"), 0700); e != nil {
		return zero, e
	}
	if e = persistServiceReceipt(filepath.Join(records, "versions"), filepath.Join(records, "versions", a.Version), a.Version); e != nil {
		return zero, e
	}
	if e = persistServiceReceipt(records, receipt, siteReceipt{digest, result}); e != nil {
		return zero, e
	}
	if e = os.Remove(pending); e != nil {
		return zero, e
	}
	pruneSite(dir, a.Version, previous, a.Keep)
	return result, nil
}
func pruneSite(dir, active, previous string, keep int) {
	if keep == 0 {
		keep = 3
	}
	keep = max(2, keep)
	vs := filepath.Join(dir, "versions")
	dirs, e := os.ReadDir(vs)
	if e != nil {
		return
	}
	type version struct {
		name string
		time time.Time
	}
	rest := []version{}
	count := 1
	if previous != "" && previous != active {
		count++
	}
	for _, d := range dirs {
		if !d.IsDir() || !siteID.MatchString(d.Name()) || d.Name() == active || d.Name() == previous {
			continue
		}
		marker := filepath.Join(dir, ".source-receipts", "versions", d.Name())
		raw, e := readBoundedRegularFile(marker, 256)
		var owned string
		if e != nil || json.Unmarshal(raw, &owned) != nil || owned != d.Name() {
			continue
		}
		i, e := d.Info()
		if e == nil {
			rest = append(rest, version{d.Name(), i.ModTime()})
		}
	}
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].time.After(rest[j].time) })
	for _, v := range rest {
		if count < keep {
			count++
			continue
		}
		if os.RemoveAll(filepath.Join(vs, v.name)) == nil {
			_ = os.Remove(filepath.Join(dir, ".source-receipts", "versions", v.name))
		}
	}
}
