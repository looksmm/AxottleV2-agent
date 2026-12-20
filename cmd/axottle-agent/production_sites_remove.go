package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type removedSite struct {
	Slug       string `json:"slug"`
	Deployment string `json:"deployment_id"`
	Path       string `json:"deployed_path"`
	Removed    bool   `json:"removed"`
}
type removalIntent struct {
	Task, Version, Previous string
	Result                  removedSite
}

func syncSiteDir(dir string) error {
	f, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func checkSiteMounts(dir string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	f, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return e
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 4096), 1<<20)
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, "\\")
	for scan.Scan() {
		parts := strings.Fields(scan.Text())
		if len(parts) < 6 {
			return errors.New("unrecognized Linux mount table")
		}
		point := unescape.Replace(parts[4])
		if point == dir || strings.HasPrefix(point, dir+string(filepath.Separator)) {
			return errors.New("site contains a separate filesystem mount")
		}
	}
	return scan.Err()
}

// Both publisher and remover hold the site lock. An interrupted removal is
// completed before a new publication can reuse the same version directory.
// Task receipts survive removal to prevent stale installs from republishing.
func finishSiteRemoval(dir, records string) error {
	pending := filepath.Join(records, "pending-removal")
	raw, e := readBoundedRegularFile(pending, 8192)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	var op removalIntent
	if json.Unmarshal(raw, &op) != nil || !nativeTaskID.MatchString(op.Task) || !siteID.MatchString(op.Version) || op.Previous != "" && !siteID.MatchString(op.Previous) || op.Result.Slug != filepath.Base(dir) || op.Result.Path != filepath.Join(dir, "current") || !op.Result.Removed {
		return errors.New("unrecognized site removal intent")
	}
	if e = checkSiteMounts(dir); e != nil {
		return e
	}
	versions := filepath.Join(dir, "versions")
	tomb := filepath.Join(records, "detached-"+op.Task)
	receipt := filepath.Join(records, "removed."+op.Task+".json")
	data, e := readBoundedRegularFile(receipt, 8192)
	switch {
	case e == nil:
		var done removedSite
		if json.Unmarshal(data, &done) != nil || done != op.Result {
			return errors.New("site removal receipt mismatch")
		}
	case errors.Is(e, os.ErrNotExist):
		if _, err := os.Lstat(tomb); errors.Is(err, os.ErrNotExist) {
			current, err := loadActive(dir, "current")
			if err != nil || current != op.Version {
				return errors.New("site changed before removal")
			}
			if err = trustedSiteDir(versions); err != nil {
				return err
			}
			if err = os.Rename(versions, tomb); err != nil {
				return err
			}
			if err = syncSiteDir(dir); err != nil {
				return err
			}
			if err = syncSiteDir(records); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if err = trustedSiteDir(tomb); err != nil {
			return err
		}
		for _, link := range []struct{ name, want string }{{"current", op.Version}, {"previous", op.Previous}} {
			v, err := readOptionalLink(dir, link.name)
			if err != nil {
				return err
			}
			if v != "" {
				if v != link.want {
					return errors.New("site link changed while removing")
				}
				if err = os.Remove(filepath.Join(dir, link.name)); err != nil {
					return err
				}
			}
		}
		if e = syncSiteDir(dir); e != nil {
			return e
		}
		if e = persistServiceReceipt(records, receipt, op.Result); e != nil {
			return e
		}
	default:
		return e
	}
	if e = os.RemoveAll(tomb); e != nil {
		return e
	}
	if e = os.Remove(pending); e != nil {
		return e
	}
	return syncSiteDir(records)
}

// Upgrade only the byte-identical loopback template emitted by the first
// source publisher. A missing index in that template caused a redirect loop.
func (r siteRuntime) prepareRemoval(ctx context.Context, binding siteBinding, dir string) error {
	conf, newBody, create, err := r.vhost(siteInstall{Domain: binding.Domain}, dir)
	if err != nil || create {
		return err
	}
	legacy := strings.Replace(newBody, "/index.html =404;", "/index.html;", 1)
	raw, err := readBoundedRegularFile(conf, 256<<10)
	if err != nil {
		return err
	}
	if string(raw) != legacy {
		return nil
	}
	swap := func(from, to string) error {
		f, err := os.CreateTemp(r.conf, ".site-vhost-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.WriteString(to)
		if err == nil {
			err = f.Chmod(0644)
		}
		if err == nil {
			err = f.Sync()
		}
		ce := f.Close()
		if err != nil {
			return err
		}
		if ce != nil {
			return ce
		}
		current, err := readBoundedRegularFile(conf, 256<<10)
		if err != nil {
			return err
		}
		if string(current) != from {
			return errors.New("Nginx configuration changed during removal")
		}
		if err = os.Rename(f.Name(), conf); err != nil {
			return err
		}
		return syncSiteDir(r.conf)
	}
	if err = swap(legacy, newBody); err != nil {
		return err
	}
	if err = r.check(ctx); err == nil {
		err = r.reload(ctx)
	}
	if err != nil {
		rb, done := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer done()
		if restoreErr := swap(newBody, legacy); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		if checkErr := r.check(rb); checkErr != nil {
			return errors.Join(err, checkErr)
		}
		return errors.Join(err, r.reload(rb))
	}
	return nil
}
func (r siteRuntime) remove(ctx context.Context, t productionTask, p sitePolicy) (removedSite, error) {
	var q struct {
		Slug       string `json:"slug"`
		Deployment string `json:"deployment_id"`
	}
	var result removedSite
	if !nativeTaskID.MatchString(t.ID) || strictTask(t.Payload, &q) != nil || !siteSlug.MatchString(q.Slug) || p.validate() != nil {
		return result, errors.New("invalid site removal request")
	}
	id := q.Deployment
	if id == "" {
		for k, b := range p {
			if b.Slug == q.Slug {
				id = k
				break
			}
		}
	}
	binding, ok := p[id]
	if !ok || binding.Slug != q.Slug || !binding.AllowRemove {
		return result, errors.New("site removal is not enabled for this deployment on this node")
	}
	lock, e := r.lockSites()
	if e != nil {
		return result, e
	}
	defer lock.Close()
	dir := filepath.Join(r.base, q.Slug)
	records := filepath.Join(dir, ".source-receipts")
	if e = ensureSiteDir(dir, 0755); e != nil {
		return result, e
	}
	if e = ensureSiteDir(records, 0700); e != nil {
		return result, e
	}
	if e = finishSiteRemoval(dir, records); e != nil {
		return result, e
	}
	result = removedSite{Slug: q.Slug, Deployment: q.Deployment, Path: filepath.Join(dir, "current")}
	receipt := filepath.Join(records, "removed."+t.ID+".json")
	if raw, err := readBoundedRegularFile(receipt, 8192); err == nil {
		var done removedSite
		if json.Unmarshal(raw, &done) != nil || done.Slug != q.Slug || done.Path != result.Path || done.Deployment != q.Deployment {
			return result, errors.New("site removal receipt does not match task")
		}
		return done, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	if _, err := os.Lstat(filepath.Join(records, "pending")); err == nil {
		return result, errors.New("an interrupted site publication needs recovery before removal")
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	version, e := readOptionalLink(dir, "current")
	if e != nil {
		return result, e
	}
	if version == "" {
		return result, persistServiceReceipt(records, receipt, result)
	}
	previous, e := readOptionalLink(dir, "previous")
	if e != nil {
		return result, e
	}
	if e = trustedSiteDir(filepath.Join(dir, "versions", version)); e != nil {
		return result, e
	}
	if e = checkSiteMounts(dir); e != nil {
		return result, e
	}
	if e = r.prepareRemoval(ctx, binding, dir); e != nil {
		return result, e
	}
	result.Removed = true
	op := removalIntent{Task: t.ID, Version: version, Previous: previous, Result: result}
	if e = persistServiceReceipt(records, filepath.Join(records, "pending-removal"), op); e != nil {
		return result, e
	}
	if e = finishSiteRemoval(dir, records); e != nil {
		return result, fmt.Errorf("could not finish site removal: %w", e)
	}
	return result, nil
}
