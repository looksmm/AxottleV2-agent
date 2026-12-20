package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/agenttasks"

	"golang.org/x/sys/unix"
)

const defaultGeoDir = "/opt/remnanode/geo"
const maxGeoBytes = 128 << 20

var geoName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}\.dat$`)

type geoPolicy struct {
	Directory string            `json:"directory,omitempty"`
	Sources   map[string]string `json:"sources,omitempty"`
}

func (g *geoPolicy) dir() string {
	if g != nil && g.Directory != "" {
		return g.Directory
	}
	return defaultGeoDir
}
func validGeoURL(v string) bool {
	u, e := url.Parse(v)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(v) <= 2048
}
func (g *geoPolicy) validate() error {
	if g == nil {
		return nil
	}
	if !filepath.IsAbs(g.dir()) || filepath.Clean(g.dir()) != g.dir() || g.dir() == "/" || len(g.Sources) > 64 {
		return errors.New("invalid GeoData directory or source count")
	}
	for n, u := range g.Sources {
		if !geoName.MatchString(n) || !validGeoURL(u) {
			return errors.New("invalid GeoData filename or HTTPS source in local policy")
		}
	}
	return nil
}

type geoFile = agenttasks.GeoFile
type geoCheck struct {
	Name     string `json:"name"`
	Present  bool   `json:"present"`
	SHA      string `json:"sha256,omitempty"`
	Expected string `json:"expected_sha256,omitempty"`
	Match    bool   `json:"hash_match"`
	Bytes    int64  `json:"bytes"`
}
type geoWrite struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	SHA    string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Time   string `json:"written_at,omitempty"`
	Error  string `json:"error,omitempty"`
}
type geoResult[T any] struct {
	Dir   string `json:"dir"`
	Files []T    `json:"files"`
}

func geoDigest(root *os.Root, f geoFile) (geoCheck, error) {
	r := geoCheck{Name: f.Name, Expected: f.SHA}
	if !geoName.MatchString(f.Name) || root == nil {
		return r, nil
	}
	file, e := root.OpenFile(f.Name, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if errors.Is(e, os.ErrNotExist) {
		return r, nil
	}
	if e != nil {
		return r, errors.New("cannot inspect GeoData file")
	}
	defer file.Close()
	st, e := file.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > maxGeoBytes {
		return r, errors.New("invalid or oversized GeoData file")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(file, maxGeoBytes+1))
	if e != nil || n != st.Size() {
		return r, errors.New("GeoData changed during inspection")
	}
	r.Present = true
	r.Bytes = n
	r.SHA = hex.EncodeToString(h.Sum(nil))
	r.Match = f.SHA == "" || strings.EqualFold(f.SHA, r.SHA)
	return r, nil
}
func syncGeo(ctx context.Context, root *os.Root, file geoFile, client *http.Client, allowed bool) (geoWrite, error) {
	r := geoWrite{Name: file.Name, Status: "failed"}
	if !geoName.MatchString(file.Name) {
		return r, errors.New("invalid filename")
	}
	if !allowed {
		return r, errors.New("GeoData source is not registered for this file on this node")
	}
	if file.Size < 0 || file.Size > maxGeoBytes {
		return r, errors.New("invalid GeoData file size")
	}
	if file.SHA != "" {
		v, e := hex.DecodeString(file.SHA)
		if e != nil || len(v) != sha256.Size {
			return r, errors.New("invalid expected SHA-256")
		}
	}
	prev, e := geoDigest(root, file)
	if e != nil {
		return r, e
	}
	if root == nil {
		return r, errors.New("GeoData directory unavailable")
	}
	if prev.Present && file.SHA != "" && prev.Match && (file.Size == 0 || prev.Bytes == file.Size) {
		r.SHA = prev.SHA
		r.Bytes = prev.Bytes
		r.Status = "skipped_same_hash"
		return r, nil
	}
	req, e := http.NewRequestWithContext(ctx, "GET", file.URL, nil)
	if e != nil {
		return r, errors.New("invalid GeoData URL")
	}
	resp, e := client.Do(req)
	if e != nil {
		return r, errors.New("GeoData HTTPS download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return r, fmt.Errorf("GeoData server returned HTTP %d", resp.StatusCode)
	}
	limit := int64(maxGeoBytes)
	if file.Size > 0 {
		limit = file.Size
	}
	if resp.ContentLength > limit {
		return r, errors.New("GeoData exceeds expected size")
	}
	tmp := ".axottle-geo-" + rand.Text()
	dest, e := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return r, e
	}
	defer root.Remove(tmp)
	defer dest.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(dest, h), io.LimitReader(resp.Body, limit+1))
	if e != nil || n == 0 || n > limit || (file.Size > 0 && n != file.Size) {
		return r, errors.New("incomplete or oversized GeoData response")
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if file.SHA != "" && !strings.EqualFold(file.SHA, digest) {
		return r, errors.New("GeoData SHA-256 mismatch")
	}
	if prev.Present && prev.SHA == digest {
		r.Status = "skipped_same_hash"
		r.Bytes = n
		r.SHA = digest
		return r, nil
	}
	if e = dest.Chmod(0644); e == nil {
		e = dest.Sync()
	}
	if e != nil {
		return r, e
	}
	if e = dest.Close(); e != nil {
		return r, e
	}
	if e = root.Rename(tmp, file.Name); e != nil {
		return r, e
	}
	r.Status = "ok"
	r.Bytes = n
	r.SHA = digest
	r.Time = time.Now().UTC().Format(time.RFC3339)
	return r, nil
}
func geoHTTPClient() *http.Client {
	return &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("unapproved GeoData redirect")
		}
		origin := via[0].URL
		if req.URL.Host == origin.Host {
			return nil
		}
		// GitHub signs expiring URLs on its release-asset CDN.
		if origin.Host == "github.com" && (req.URL.Host == "release-assets.githubusercontent.com" || req.URL.Host == "objects.githubusercontent.com") {
			return nil
		}
		return errors.New("GeoData redirect left its registered origin")
	}}
}
func nativeGeo(ctx context.Context, task productionTask, g *geoPolicy, client *http.Client) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	var args agenttasks.GeoRequest
	if strictTask(task.Payload, &args) != nil || len(args.Files) > 64 || args.Dir != "" && args.Dir != g.dir() {
		return nil, errors.New("invalid GeoData task or unregistered directory")
	}
	if e := g.validate(); e != nil {
		return nil, e
	}
	write := task.Kind == agenttasks.GeoSync
	authorized := func(f geoFile) bool { return g != nil && f.URL != "" && g.Sources[f.Name] == f.URL }
	dir := g.dir()
	root, e := os.OpenRoot(dir)
	if errors.Is(e, os.ErrNotExist) && write {
		for _, f := range args.Files {
			if authorized(f) {
				if e = os.MkdirAll(dir, 0755); e != nil {
					return nil, e
				}
				root, e = os.OpenRoot(dir)
				break
			}
		}
	}
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	if root != nil {
		defer root.Close()
	}
	if !write {
		result := geoResult[geoCheck]{dir, []geoCheck{}}
		for _, f := range args.Files {
			if e := ctx.Err(); e != nil {
				return nil, e
			}
			v, e := geoDigest(root, f)
			if e != nil {
				return nil, e
			}
			result.Files = append(result.Files, v)
		}
		return result, nil
	}
	var lock *os.File
	if root != nil {
		lock, e = root.Open(".")
		if e != nil {
			return nil, e
		}
		defer lock.Close()
		if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
			return nil, errors.New("GeoData synchronization already in progress")
		}
	}
	result := geoResult[geoWrite]{dir, []geoWrite{}}
	for _, f := range args.Files {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		v, e := syncGeo(ctx, root, f, client, authorized(f))
		if e != nil {
			v.Error = e.Error()
		} else if v.Status == "ok" {
			if e = lock.Sync(); e != nil {
				return nil, e
			}
		}
		result.Files = append(result.Files, v)
	}
	return result, nil
}
