package main

import (
	"errors"
	"github.com/looksmm/AxottleV2-sdk/cdnsite"
	"github.com/looksmm/AxottleV2-sdk/selfsteal"
	"maps"
	"os"
	"path/filepath"
)

func checkCDNSite(a siteInstall) error {
	if a.LocalTLS || !siteDomain(a.Domain) || !siteID.MatchString(a.CDNNode) || !a.CDN.Valid(a.CDNNode, a.Domain) || !siteSlug.MatchString(a.Slug) || len(a.Files) == 0 || !maps.Equal(a.Files, selfsteal.Files(a.Slug)) {
		return errors.New("параметры CDN или файлы шаблона не подтверждены")
	}
	return nil
}
func (r siteRuntime) cdnPath(domain string) string {
	return filepath.Join(r.conf, "axottle-cdn-"+domain+".conf")
}
func (r siteRuntime) cdnVHost(a siteInstall) (string, string, bool, error) {
	if err := checkCDNSite(a); err != nil {
		return "", "", false, err
	}
	if err := trustedSiteDir(r.conf); err != nil {
		return "", "", false, err
	}
	name := r.cdnPath(a.Domain)
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return "", "", false, errors.New("не найден управляемый сайт CDN с безопасными правами")
	}
	raw, err := readBoundedRegularFile(name, 256<<10)
	if err != nil {
		return "", "", false, err
	}
	next, err := r.cdnContent(a, string(raw))
	return name, next, next != string(raw), err
}
func (r siteRuntime) cdnContent(a siteInstall, raw string) (string, error) {
	previous := ""
	if r.previousSlug != "" {
		previous = filepath.Join(r.base, r.previousSlug, "current")
	}
	next, ok := cdnsite.Rewrite(raw, *a.CDN, previous, filepath.Join(r.base, a.Slug, "current"))
	if !ok {
		return "", errors.New("конфигурация CDN отличается от установленной мастером, сайт не изменён")
	}
	return next, nil
}
