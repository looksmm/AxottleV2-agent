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
type flowSiteForms struct{ plain, public, staged, local string }

func flowSiteTemplates(b siteBinding, current string, ips []netip.Addr, v4, v6 bool) (flowSiteForms, string) {
	var forms flowSiteForms
	root := filepath.Join(nodeSiteDir, b.Slug, "current")
	ip := siteListenIP(current)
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
	return forms, ""
}

func (f flowSiteForms) next(state, action string) (string, string) {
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
	f, state := flowSiteTemplates(b, r.Content, ips, r.HTTP4, r.HTTP6)
	if state == "" {
		return errors.New("unrecognized site configuration")
	}
	r.FlowMode = state
	r.Valid = true
	probe := func() error {
		return siteIndexProbe(ctx, b.Domain, hash, "https://"+b.Domain+":8443/index.html", "127.0.0.1")
	}
	if action == "flow_check" {
		if state == "local" || state == "staged" {
			return probe()
		}
		return nil
	}
	next, mode := f.next(state, action)
	if next == "" || revision != r.Revision || deadline <= time.Now().Unix() || deadline > time.Now().Unix()+90 {
		return errors.New("expired or invalid site transition")
	}
	if action == "flow_release" {
		if e = probe(); e != nil {
			return e
		}
	}
	old := []byte(r.Content)
	if next != r.Content {
		latest, err := readBoundedRegularFile(r.Path, 256<<10)
		if err != nil || !bytes.Equal(latest, old) || deadline <= time.Now().Unix() {
			return errors.New("site changed during handoff")
		}
		if e = replaceNodeFile(r.Path, []byte(next), perm); e != nil {
			return e
		}
		reload := func(c context.Context) error {
			if err := nginxCall(c, "nginx", "-t"); err != nil {
				return err
			}
			return nginxCall(c, "systemctl", "reload", "--", "nginx.service")
		}
		e = reload(ctx)
		if e == nil && action != "flow_restore" {
			e = probe()
		}
		if e != nil {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			cur, err := readBoundedRegularFile(r.Path, 256<<10)
			if err != nil || string(cur) != next {
				return errors.Join(e, errors.New("site changed, rollback stopped"))
			}
			if err = replaceNodeFile(r.Path, old, perm); err == nil {
				err = reload(recovery)
			}
			return errors.Join(e, err)
		}
	} else if action != "flow_restore" {
		if e = probe(); e != nil {
			return e
		}
	}
	r.Revision = fmt.Sprintf("%x", sha256.Sum256([]byte(next)))
	r.Content = next
	r.FlowMode = mode
	r.Applied = true
	return nil
}
