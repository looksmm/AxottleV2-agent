package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/nodediag"
)

// A Flow may take a socket only from the unmodified standalone vhost
// generated for this registered site. Never accept directives from Core.
type flowSiteForms struct {
	plain, public, staged, local string
	legacy                       legacyFlowSite
	addresses                    []netip.Addr
}

func flowSiteTemplates(b siteBinding, current string, ips []netip.Addr, v4, v6 bool) (flowSiteForms, string) {
	var forms flowSiteForms
	if !siteDomain(b.Domain) || !siteSlug.MatchString(b.Slug) {
		return forms, ""
	}
	forms.addresses = ips
	root := filepath.Join(nodeSiteDir, b.Slug, "current")
	legacy, old := parseLegacyFlowSite(current, b.Domain, root, ips, v4, v6)
	ip := siteListenIP(current)
	if old {
		ip = legacy.localIP()
	}
	if ip == "" {
		return forms, ""
	}
	forms.plain = fmt.Sprintf("server {\n    listen %s:8080;\n    server_name %s;\n    root %s;\n    index index.html;\n    location / { try_files $uri $uri/ /index.html =404; }\n}\n", ip, b.Domain, root)
	var ok bool
	forms.public, ok = nodediag.SiteHTTPSConfig(forms.plain, b.Domain, root, ips, v4, v6)
	if !ok {
		return forms, ""
	}
	const loop = "    listen 127.0.0.1:8443 ssl http2;\n"
	forms.staged = strings.Replace(forms.public, "    ssl_certificate ", loop+"    ssl_certificate ", 1)
	forms.local = forms.staged
	for _, a := range ips {
		forms.local = strings.Replace(forms.local, "    listen "+net.JoinHostPort(a.String(), "443")+" ssl http2;\n", "", 1)
	}
	switch current {
	case forms.plain:
		return forms, "plain"
	case forms.public:
		return forms, "public"
	case forms.staged:
		return forms, "staged"
	case forms.local:
		return forms, "local"
	}
	if old {
		forms.legacy = legacy
		return forms, legacy.mode()
	}
	return forms, ""
}

func (f flowSiteForms) next(state, action string) (string, string) {
	if f.legacy.managed() {
		// A Flow handoff must never implicitly retire a public 8443.
		if state != f.legacy.mode() {
			return "", ""
		}
		if (state == "public" || state == "staged") && action == "normalize_public" {
			return f.public, "public"
		}
		if state == "local" && action == "normalize_local" {
			return f.local, "local"
		}
		return "", ""
	}
	switch action {
	case "flow_stage":
		switch state {
		case "public", "staged":
			return f.staged, "staged"
		case "plain", "local":
			return f.local, "local"
		}
	case "flow_release":
		if state == "staged" || state == "local" {
			return f.local, "local"
		}
	case "flow_restore":
		if state == "local" || state == "staged" {
			return f.staged, "staged"
		}
	}
	return "", ""
}

func (r *webConfigResult) flowSite(ctx context.Context, b siteBinding, action, version, revision string, deadline int64, perm os.FileMode) error {
	rt := productionSiteRuntime()
	lock, e := rt.lockSites()
	if e != nil {
		return e
	}
	defer lock.Close()
	dir := filepath.Join(rt.base, b.Slug)
	active, e := loadActive(dir, "current")
	if e != nil || active != version || trustedSiteDir(filepath.Join(dir, "versions", active)) != nil {
		return errors.New("site version changed")
	}
	index, e := readBoundedRegularFile(filepath.Join(dir, "versions", active, "index.html"), siteContentLimit)
	if e != nil || len(index) == 0 {
		return errors.New("missing site index")
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(index))
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", b.Domain+".")
	if e != nil || len(ips) == 0 {
		return errors.New("cannot verify site DNS")
	}
	for i, ip := range ips {
		ips[i] = ip.Unmap()
		if !localCascadeAddress(ips[i]) {
			return errors.New("site DNS changed")
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	// Some dual-stack installs published only A records, but also serve a
	// specific IPv6 on 443. Keep it only after independent interface proof.
	ips = existingSiteIPv6(r.Content, ips, localCascadeAddress)
	f, state := flowSiteTemplates(b, r.Content, ips, r.HTTP4, r.HTTP6)
	if state == "" {
		return errors.New("unrecognized site configuration")
	}
	r.Version = active
	ops := flowSiteOps{
		dir:   dir,
		check: rt.check,
		probe: func(c context.Context) error {
			return siteIndexProbe(c, b.Domain, hash, "https://"+b.Domain+":8443/index.html", primarySiteIP)
		},
		reload: func(c context.Context) error {
			return nginxCall(c, "systemctl", "reload", "--", "nginx.service")
		},
		verify:  verifySiteConfig,
		sockets: readSiteSockets,
		confirmed: func(before, after siteSockets, elapsed time.Duration) {
			r.Output += fmt.Sprintf("Nginx reload %s, before %s, after %s\n", elapsed.Round(time.Millisecond), before.summary(), after.summary())
		},
		probePublic: func(c context.Context) error {
			for _, ip := range ips {
				if err := siteIndexProbe(c, b.Domain, hash, "https://"+b.Domain+"/", ip.String()); err != nil {
					return fmt.Errorf("public HTTPS site on %s: %w", ip, err)
				}
			}
			return nil
		},
	}
	if action == "normalize_local" {
		// 443 belongs to the Flow, not to the local Nginx site.
		ops.sockets = readLocalSiteSockets
	}
	return r.transitionSite(ctx, f, state, action, revision, deadline, perm, ops)
}

type flowSiteOps struct {
	dir                  string
	probe, check, reload func(context.Context) error
	verify               func(context.Context, string, string) error
	sockets              func(context.Context) (siteSockets, error)
	confirmed            func(siteSockets, siteSockets, time.Duration)
	probePublic          func(context.Context) error
}

func (ops flowSiteOps) reloadChecked(ctx context.Context) error {
	if err := ops.check(ctx); err != nil {
		return err
	}
	return ops.reload(ctx)
}

func (r *webConfigResult) transitionSite(ctx context.Context, f flowSiteForms, state, action, revision string, deadline int64, perm os.FileMode, ops flowSiteOps) error {
	r.Valid, r.Applied, r.LegacyPublic = false, false, false
	if action == "flow_check" {
		if len(f.legacy.https) != 0 {
			if _, err := f.checkPublic(ctx, ops); err != nil {
				return err
			}
			// A transit still using its public site must not acquire a new
			// dependency on the legacy socket scheduled for retirement.
			r.LegacyPublic = true
		}
		if state == "local" || state == "staged" {
			if err := ops.probe(ctx); err != nil {
				return err
			}
		}
		r.FlowMode, r.Valid = state, true
		return nil
	}
	next, mode := f.next(state, action)
	if next == "" || revision == "" || revision != r.Revision || deadline <= time.Now().Unix() || deadline > time.Now().Unix()+90 {
		return errors.New("expired or invalid site transition")
	}
	if action == "normalize_public" || action == "normalize_local" {
		if err := f.normalizeSite(ctx, ops, r.Path, r.Content, perm, deadline); err != nil {
			return err
		}
		r.recordTransition(next, mode)
		return nil
	}
	if action == "flow_release" {
		if err := ops.probe(ctx); err != nil {
			return err
		}
	}
	old := []byte(r.Content)
	if next != r.Content {
		latest, err := readBoundedRegularFile(r.Path, 256<<10)
		if err != nil || !bytes.Equal(latest, old) || deadline <= time.Now().Unix() || ctx.Err() != nil {
			return errors.New("site changed during handoff")
		}
		e := replaceNodeFile(r.Path, []byte(next), perm)
		if e == nil {
			e = ops.reloadChecked(ctx)
		}
		if e == nil && action != "flow_restore" {
			e = ops.probe(ctx)
		}
		if e != nil {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			cur, err := readBoundedRegularFile(r.Path, 256<<10)
			if err == nil && bytes.Equal(cur, old) {
				return e
			}
			if err != nil || string(cur) != next {
				return errors.Join(e, errors.New("site changed, rollback stopped"))
			}
			if err = replaceNodeFile(r.Path, old, perm); err == nil {
				err = ops.reloadChecked(recovery)
			}
			return errors.Join(e, err)
		}
	} else if action != "flow_restore" {
		if err := ops.probe(ctx); err != nil {
			return err
		}
	}
	r.recordTransition(next, mode)
	return nil
}

func (r *webConfigResult) recordTransition(next, mode string) {
	r.Revision = fmt.Sprintf("%x", sha256.Sum256([]byte(next)))
	r.Content = next
	r.FlowMode = mode
	r.Valid, r.Applied = true, true
}
