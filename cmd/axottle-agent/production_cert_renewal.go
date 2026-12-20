package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Certbot remembers its authenticator independently of certonly invocations.
// Keep the original file under Certbot's control. Never run a command from it.
type renewalConfig struct {
	Method string
	custom bool
}

func parseRenewal(b []byte, domain string) (renewalConfig, error) {
	var r renewalConfig
	invalid := errors.New("не удалось подтвердить параметры продления Certbot для домена")
	if !siteDomain(domain) {
		return r, invalid
	}
	seen := map[string]bool{}
	section := ""
	for line := range strings.SplitSeq(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return r, invalid
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if section == "" && (k == "fullchain" || k == "privkey") {
			if seen[k] || v != filepath.Join("/etc/letsencrypt/live", domain, k+".pem") {
				return r, invalid
			}
			seen[k] = true
		}
		if section != "[renewalparams]" {
			continue
		}
		switch k {
		case "authenticator":
			if seen[k] {
				return r, invalid
			}
			r.Method = v
			seen[k] = true
		case "pre_hook", "post_hook", "renew_hook", "deploy_hook", "manual_auth_hook", "manual_cleanup_hook", "http01_port", "http01_address":
			if v != "" {
				r.custom = true
			}
		case "installer":
			if v != "" && v != "None" {
				r.custom = true
			}
		case "server":
			if v != "https://acme-v02.api.letsencrypt.org/directory" {
				r.custom = true
			}
		}
	}
	if !seen["fullchain"] || !seen["privkey"] || r.Method == "" {
		return r, invalid
	}
	return r, nil
}

func readRenewal(domain string) (renewalConfig, error) {
	const base = "/etc/letsencrypt/renewal"
	if !siteDomain(domain) || trustedSiteDir(base) != nil {
		return renewalConfig{}, errors.New("нет защищённого каталога продления Certbot")
	}
	path := filepath.Join(base, domain+".conf")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return renewalConfig{}, errors.New("не найден защищённый файл продления Certbot")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 {
		return renewalConfig{}, errors.New("не подтверждён владелец файла продления Certbot")
	}
	b, err := readBoundedRegularFile(path, 128<<10)
	if err != nil {
		return renewalConfig{}, err
	}
	return parseRenewal(b, domain)
}

type renewalReport struct {
	Domain     string `json:"domain"`
	Method     string `json:"renewal_method,omitempty"`
	Timer      bool   `json:"timer_active"`
	Auto       bool   `json:"auto_renew"`
	NeedsNginx bool   `json:"needs_nginx,omitempty"`
	Changed    bool   `json:"changed,omitempty"`
	Verified   bool   `json:"renewal_verified,omitempty"`
}

func renewalState(ctx context.Context, domain string) (renewalReport, error) {
	r := renewalReport{Domain: domain}
	cfg, e := readRenewal(domain)
	if e != nil {
		return r, e
	}
	r.Method = cfg.Method
	_, r.Timer = nodeStatusCommand(ctx, "systemctl", "is-active", "--quiet", "certbot.timer")
	switch r.Method {
	case "standalone":
		l, e := net.Listen("tcp", ":80")
		if e == nil {
			l.Close()
		} else if _, ok := nodeStatusCommand(ctx, "systemctl", "is-active", "--quiet", "nginx.service"); ok {
			r.NeedsNginx = true
		} else {
			return r, errors.New("TCP/80 занят, продление Certbot в режиме standalone не подтверждено")
		}
	case "nginx":
		if _, ok := nodeStatusCommand(ctx, "systemctl", "is-active", "--quiet", "nginx.service"); !ok {
			return r, errors.New("проверьте службу Nginx для продления сертификата")
		}
	default:
		return r, errors.New("проверьте нестандартный способ продления у администратора сертификата")
	}
	if cfg.custom {
		return r, errors.New("пользовательские настройки Certbot сохранены, проверьте продление вручную")
	}
	r.Auto = r.Timer && !r.NeedsNginx
	return r, nil
}

func renewalArgs(domain string, migrate bool) []string {
	// Non-interactive renew may sleep for up to eight minutes, longer
	// than this interactive check. Leave the unattended timer untouched.
	args := []string{"renew", "--dry-run", "--no-random-sleep-on-renew"}
	if migrate {
		args = []string{"reconfigure", "--authenticator", "nginx", "--preferred-challenges", "http-01"}
	}
	return append(args, "--non-interactive", "--cert-name", domain, "--no-directory-hooks")
}

// Reconfigure uses staging and only persists options after a successful
// challenge. Never stop Nginx, force a new leaf, or rotate a live key.
func checkRenewal(ctx context.Context, p nativePolicy, raw json.RawMessage) (renewalReport, error) {
	var q struct {
		Domain string `json:"domain"`
	}
	var r renewalReport
	if strictTask(raw, &q) != nil || !siteDomain(q.Domain) || !p.nodeServices || p.ReceiptDir == "" || p.agentID == "" {
		return r, errors.New("проверка продления требует домена зарегистрированной ноды")
	}
	if e := certDomainForNode(ctx, q.Domain, nil); e != nil {
		return r, e
	}
	l, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return r, e
	}
	defer l.Close()
	r, e = renewalState(ctx, q.Domain)
	if e != nil {
		return r, e
	}
	if !r.Timer {
		return r, errors.New("таймер certbot.timer не запущен")
	}
	dir := filepath.Join("/etc/letsencrypt/live", q.Domain)
	leaf := func() (*x509.Certificate, error) {
		pair, e := tls.LoadX509KeyPair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
		if e != nil || len(pair.Certificate) == 0 {
			return nil, errors.New("проверьте ключ и сертификат домена")
		}
		c, e := x509.ParseCertificate(pair.Certificate[0])
		if e != nil || c.VerifyHostname(q.Domain) != nil || len(c.DNSNames) != 1 || !strings.EqualFold(c.DNSNames[0], q.Domain) || len(c.IPAddresses) > 0 {
			return nil, errors.New("требуется отдельный сертификат этого домена")
		}
		return c, nil
	}
	before, e := leaf()
	if e != nil {
		return r, e
	}
	migrate := r.NeedsNginx
	if migrate {
		bindings, e := activeSiteBindings(p)
		if e != nil {
			return r, e
		}
		owned := false
		for _, site := range bindings {
			if site.Domain == q.Domain && existingSiteIP(q.Domain) != "" {
				owned = true
			}
		}
		if !owned {
			return r, errors.New("для смены способа продления требуется управляемый сайт этого домена")
		}
		if e = ensureCertNginx(ctx, p); e != nil {
			return r, e
		}
		if e = nginxCall(ctx, "nginx", "-t"); e != nil {
			return r, errors.New("исправьте конфигурацию Nginx перед проверкой продления")
		}
	}
	if e = runCertbot(ctx, renewalArgs(q.Domain, migrate)); e != nil {
		return r, e
	}
	after, e := leaf()
	if e != nil || !before.Equal(after) {
		return r, errors.New("сертификат изменился во время проверки, перепроверьте TLS")
	}
	r, e = renewalState(ctx, q.Domain)
	if e != nil {
		return r, e
	}
	if !r.Auto || migrate && r.Method != "nginx" {
		return r, fmt.Errorf("Certbot не подтвердил продление для %s", q.Domain)
	}
	r.Changed = migrate
	r.Verified = true
	return r, nil
}

// A validated publication may have taken over port 80. The Core schedules
// the slow staging challenge separately, after the webserver lease commits.
func (r *webConfigResult) checkSiteRenewal(ctx context.Context, b *siteBinding) {
	if b == nil || !r.Valid || !r.Applied {
		return
	}
	state, e := renewalState(ctx, b.Domain)
	if e == nil && state.NeedsNginx {
		r.RenewalDomain = b.Domain
	}
}
