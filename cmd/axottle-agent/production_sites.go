package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/looksmm/AxottleV2-sdk/flowconfig"
	"github.com/looksmm/AxottleV2-agent/siterecovery"
)

const nodeSiteDir = "/var/lib/axottle/decoy-sites"
const nodeNginxDir = "/etc/nginx/conf.d"
const siteContentLimit = 8 << 20

var siteSlug = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
var siteID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}$`)

func siteDomain(s string) bool {
	if len(s) > 253 || net.ParseIP(s) != nil || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) > 63 || !siteSlug.MatchString(l) {
			return false
		}
	}
	return true
}

type siteBinding struct {
	AllowRemove bool   `json:"allow_remove,omitempty"`
	Slug        string `json:"slug"`
	Domain      string `json:"domain"`
}
type sitePolicy map[string]siteBinding

func (p sitePolicy) validate() error {
	slugs, domains := map[string]bool{}, map[string]bool{}
	if len(p) > 64 {
		return errors.New("too many site bindings")
	}
	for id, b := range p {
		if !siteID.MatchString(id) || !siteSlug.MatchString(b.Slug) || !siteDomain(b.Domain) || slugs[b.Slug] || domains[b.Domain] {
			return errors.New("invalid or duplicate site binding")
		}
		slugs[b.Slug] = true
		domains[b.Domain] = true
	}
	return nil
}

type siteVerification struct {
	Port       int            `json:"public_port,omitempty"`
	Kind       string         `json:"public_probe_kind,omitempty"`
	Endpoints  []siteEndpoint `json:"public_endpoints,omitempty"`
	Origin     *siteOrigin    `json:"origin,omitempty"`
	Slug       string         `json:"slug"`
	Deployment string         `json:"deployment_id"`
	Version    string         `json:"expected_version"`
	SHA        string         `json:"expected_index_sha256,omitempty"`
	Domain     string         `json:"domain,omitempty"`
}
type verifiedSite struct {
	URL        string            `json:"public_url,omitempty"`
	Status     int               `json:"public_http_status,omitempty"`
	Server     string            `json:"public_server,omitempty"`
	PublicOK   bool              `json:"public_ok,omitempty"`
	Endpoints  []siteProbeResult `json:"endpoints,omitempty"`
	Origin     *siteProbeResult  `json:"origin,omitempty"`
	Slug       string            `json:"slug"`
	Deployment string            `json:"deployment_id"`
	Path       string            `json:"deployed_path"`
	Version    string            `json:"active_version"`
	Files      []string          `json:"files"`
	Bytes      int64             `json:"bytes_on_disk"`
	SHA        string            `json:"local_index_sha256"`
	Drift      bool              `json:"drift_detected"`
}
type siteInstall struct {
	CDN        *flowconfig.YandexOrigin `json:"yandex_cdn,omitempty"`
	CDNNode    string                   `json:"cdn_node_id,omitempty"`
	LocalTLS   bool                     `json:"local_tls,omitempty"`
	Slug       string                   `json:"slug"`
	Deployment string                   `json:"deployment_id"`
	Version    string                   `json:"version"`
	Domain     string                   `json:"domain"`
	Web        string                   `json:"web_server"`
	Keep       int                      `json:"keep_versions"`
	Files      map[string]string        `json:"files"`
	Metadata   struct {
		ID       string `json:"deployment_id"`
		Template string `json:"template_id"`
		Name     string `json:"template_name"`
		At       string `json:"scheduled_at"`
		By       string `json:"scheduled_by"`
	} `json:"metadata"`
}
type installedSite struct {
	CDNSite    bool     `json:"cdn_site,omitempty"`
	LocalTLS   bool     `json:"local_tls,omitempty"`
	Slug       string   `json:"slug"`
	Deployment string   `json:"deployment_id"`
	Path       string   `json:"deployed_path"`
	Active     string   `json:"active_version"`
	Previous   string   `json:"previous_version,omitempty"`
	Bytes      int64    `json:"bytes_written"`
	Files      []string `json:"files_written"`
	Log        []string `json:"install_log"`
}

func publicAsset(s string) bool {
	if len(s) > 240 || !fs.ValidPath(s) || s == "." || strings.Count(s, "/") > 8 {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if !siteID.MatchString(part) {
			return false
		}
	}
	return slices.Contains([]string{".html", ".css", ".js", ".json", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".woff", ".woff2", ".mp4", ".webm", ".xml", ".txt"}, strings.ToLower(path.Ext(s)))
}
func loadActive(dir, name string) (string, error) {
	target, e := os.Readlink(filepath.Join(dir, name))
	if e != nil {
		return "", e
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(dir, target)
	}
	target = filepath.Clean(target)
	if filepath.Dir(target) != filepath.Join(dir, "versions") || !siteID.MatchString(filepath.Base(target)) {
		return "", errors.New("site link points outside managed versions")
	}
	return filepath.Base(target), nil
}

// Require a real tree owned by the account performing publication. Existing
// deployments use absolute links for current and previous, handled separately.
func trustedSiteDir(dir string) error {
	for p := dir; ; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil {
			return e
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (owner.Uid != 0 && int(owner.Uid) != os.Geteuid()) {
			return errors.New("untrusted site directory owner")
		}
		if !st.IsDir() || st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return errors.New("untrusted site directory")
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	return nil
}
func snapshotSite(ctx context.Context, dir, id, slug, version string) (verifiedSite, error) {
	r := verifiedSite{Slug: slug, Deployment: id, Path: filepath.Join(dir, "current"), Version: version, Files: []string{}}
	location := filepath.Join(dir, "versions", version)
	if e := trustedSiteDir(location); e != nil {
		return r, e
	}
	e := filepath.WalkDir(location, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		n, e := filepath.Rel(location, p)
		if e != nil || !publicAsset(n) || !d.Type().IsRegular() || len(r.Files) >= 512 {
			return errors.New("unexpected file in site release")
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		r.Bytes += info.Size()
		if r.Bytes > siteContentLimit {
			return errors.New("site content exceeds limit")
		}
		r.Files = append(r.Files, n)
		if n == "index.html" {
			raw, e := readBoundedRegularFile(p, siteContentLimit)
			if e != nil {
				return e
			}
			r.SHA = fmt.Sprintf("%x", sha256.Sum256(raw))
		}
		return nil
	})
	if e == nil && r.SHA == "" {
		e = errors.New("site index is missing")
	}
	return r, e
}

type siteRuntime struct {
	tlsIP                    string
	base, conf, previousSlug string
	chooseIP                 func() (string, error)
	prepare                  func(context.Context) error
	check, reload            func(context.Context) error
	probe                    func(context.Context, string, string) error
	repair                   func(context.Context, string) error
}

func nginxCall(ctx context.Context, cmd string, args ...string) error {
	c := exec.CommandContext(ctx, cmd, args...)
	c.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	c.WaitDelay = time.Second
	if e := c.Run(); e != nil {
		return fmt.Errorf("%s %s failed: %w", filepath.Base(cmd), args[0], e)
	}
	return nil
}
func siteLocalProbe(ctx context.Context, domain, hash string) error {
	ip := existingSiteIP(domain)
	if ip == "" {
		return errors.New("локальный адрес сайта не найден в конфигурации Nginx")
	}
	return siteIndexProbe(ctx, domain, hash, "http://"+ip+":8080/index.html", "")
}

func siteIndexProbe(ctx context.Context, domain, hash, url, bind string) error {
	transport := &http.Transport{Proxy: nil}
	if bind != "" {
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(bind, port))
		}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for i := 0; i < 12; i++ {
		req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
		if e != nil {
			return e
		}
		req.Host = domain
		resp, e := client.Do(req)
		if e == nil {
			h := sha256.New()
			n, re := io.Copy(h, io.LimitReader(resp.Body, siteContentLimit+1))
			resp.Body.Close()
			if re == nil && n <= siteContentLimit && resp.StatusCode == 200 && fmt.Sprintf("%x", h.Sum(nil)) == hash {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return errors.New("Nginx did not serve the expected index on the local site listener")
}
func productionSiteRuntime() siteRuntime {
	return siteRuntime{
		base: nodeSiteDir, conf: nodeNginxDir, chooseIP: chooseSiteIP, check: func(ctx context.Context) error { return nginxCall(ctx, "nginx", "-t") }, reload: func(ctx context.Context) error {
			return nginxCall(ctx, "systemctl", "reload-or-restart", "--", "nginx.service")
		}, probe: siteLocalProbe, repair: siterecovery.RepairSite,
	}
}
func (r siteRuntime) verify(ctx context.Context, raw json.RawMessage, bindings sitePolicy) (verifiedSite, error) {
	var args siteVerification
	var res verifiedSite
	if strictTask(raw, &args) != nil || !siteSlug.MatchString(args.Slug) || !siteID.MatchString(args.Deployment) || args.Version != "" && !siteID.MatchString(args.Version) {
		return res, errors.New("invalid site verification request")
	}
	binding, ok := bindings[args.Deployment]
	if len(bindings) > 0 && (!ok || binding.Slug != args.Slug) {
		return res, errors.New("site does not match local deployment binding")
	}
	dir := filepath.Join(r.base, args.Slug)
	if e := trustedSiteDir(dir); e != nil {
		return res, e
	}
	version, e := loadActive(dir, "current")
	if e != nil {
		return res, e
	}
	res, e = snapshotSite(ctx, dir, args.Deployment, args.Slug, version)
	if e != nil {
		return res, e
	}
	res.Drift = args.Version != "" && args.Version != version || args.SHA != "" && !strings.EqualFold(res.SHA, args.SHA)
	if args.Domain != "" || args.SHA != "" || args.Origin != nil || len(args.Endpoints) > 0 || args.Port != 0 || args.Kind != "" {
		if !ok || binding.Domain != args.Domain {
			return res, errors.New("public verification requires the locally registered site domain")
		}
		if args.Origin != nil && args.Origin.Address == primarySiteIP && r.chooseIP != nil {
			if ip := existingSiteIP(args.Domain); ip != "" {
				args.Origin.Address = ip
			}
		}
		if e = verifySiteEndpoints(ctx, args, &res); e != nil {
			return res, e
		}
	}
	if active, e := loadActive(dir, "current"); e != nil || active != version {
		return res, errors.New("active site changed during verification")
	}
	return res, nil
}
func atomicSiteLink(dir, name, v string) error {
	if v == "" {
		e := os.Remove(filepath.Join(dir, name))
		if errors.Is(e, os.ErrNotExist) {
			return nil
		}
		return e
	}
	tmp := filepath.Join(dir, ".link-"+rand.Text())
	if e := os.Symlink(filepath.Join(dir, "versions", v), tmp); e != nil {
		return e
	}
	defer os.Remove(tmp)
	return os.Rename(tmp, filepath.Join(dir, name))
}
func (r siteRuntime) install(ctx context.Context, t productionTask, bindings sitePolicy) (installedSite, error) {
	var a siteInstall
	var res installedSite
	if !nativeTaskID.MatchString(t.ID) || strictTask(t.Payload, &a) != nil || !siteID.MatchString(a.Version) || !siteSlug.MatchString(a.Slug) || !siteID.MatchString(a.Deployment) || a.Web != "nginx" || !siteDomain(a.Domain) || a.Metadata.ID != "" && a.Metadata.ID != a.Deployment || a.Keep < 0 || a.Keep > 32 {
		return res, errors.New("invalid managed site installation")
	}
	if e := bindings.validate(); e != nil {
		return res, e
	}
	if b, ok := bindings[a.Deployment]; !ok || b.Slug != a.Slug || b.Domain != a.Domain {
		return res, errors.New("site deployment is not registered for this domain on the node")
	}
	index, ok := a.Files["index.html"]
	if !ok || index == "" || len(a.Files) > 512 {
		return res, errors.New("invalid static site bundle")
	}
	names := slices.Sorted(maps.Keys(a.Files))
	var total int64
	for _, n := range names {
		total += int64(len(a.Files[n]))
		if total > siteContentLimit || !publicAsset(n) {
			return res, errors.New("invalid or oversized site asset")
		}
	}
	if a.LocalTLS {
		ip, err := localSiteIP(ctx)
		if err != nil {
			return res, err
		}
		r.tlsIP = ip
	}
	if r.prepare != nil {
		if e := r.prepare(ctx); e != nil {
			return res, e
		}
	}
	return r.publish(ctx, t.ID, a, names, total)
}
