package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/looksmm/AxottleV2-sdk/nodediag"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"
)

type webConfigResult struct {
	RenewalDomain string   `json:"renewal_domain,omitempty"`
	Domain        string   `json:"domain,omitempty"`
	Deployment    string   `json:"deployment,omitempty"`
	Version       string   `json:"version,omitempty"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	Serial        string   `json:"serial,omitempty"`
	FlowMode      string   `json:"flow_mode,omitempty"`
	LegacyPublic  bool     `json:"legacy_public,omitempty"`
	Exclusive8443 bool     `json:"exclusive_8443,omitempty"`
	Service       string   `json:"service"`
	Path          string   `json:"path"`
	Content       string   `json:"content"`
	Revision      string   `json:"revision"`
	Files         []string `json:"files,omitempty"`
	Valid         bool     `json:"valid"`
	Applied       bool     `json:"applied"`
	HTTP4         bool     `json:"nginx_http4,omitempty"`
	HTTP6         bool     `json:"nginx_http6,omitempty"`
	Output        string   `json:"output,omitempty"`
}

// CDN origins have their own publisher. Never let a Flow or a web editor
// take ownership of the origin's proxy configuration.
func registeredSitePath(b siteBinding, path, action string) bool {
	return path == siteConfigPath(nodeNginxDir, b.Domain) ||
		action == "read" && path == productionSiteRuntime().cdnPath(b.Domain)
}

func inspectWebConfig(ctx context.Context, policy nativePolicy, raw json.RawMessage) (webConfigResult, error) {
	var q struct {
		Service, Action, Path, Content, Revision, Version string
		Deadline                                          int64
	}
	var r webConfigResult
	if json.Unmarshal(raw, &q) == nil && q.Action == "site_rebind" {
		return rebindSite(ctx, policy, raw)
	}
	if !(policy.nodeServices || policy.manageNodePackages) || strictTask(raw, &q) != nil {
		return r, errors.New("web server inspection requires a registered node and valid parameters")
	}
	edit := q.Action == "validate" || q.Action == "apply"
	flow := q.Action == "flow_check" || q.Action == "flow_stage" || q.Action == "flow_release" || q.Action == "flow_restore" || q.Action == "normalize_local" || q.Action == "normalize_public"
	if q.Action != "read" && q.Action != "inspect" && !edit && !flow {
		return r, errors.New("unknown web server configuration operation")
	}
	var cmd string
	var args []string
	switch q.Service {
	case "nginx.service":
		r.Path = "/etc/nginx/nginx.conf"
		cmd = "/usr/sbin/nginx"
		args = []string{"-t", "-c", r.Path}
	case "caddy.service":
		r.Path = "/etc/caddy/Caddyfile"
		cmd = "/usr/bin/caddy"
		args = []string{"validate", "--config", r.Path, "--adapter", "caddyfile"}
	default:
		return r, errors.New("unknown web service")
	}
	r.Service = q.Service
	if edit || flow {
		if !policy.nodeServices || policy.ReceiptDir == "" {
			return r, errors.New("для редактирования нужна регистрация администратора ноды")
		}
		if flow && (q.Service != "nginx.service" || q.Content != "" || q.Version == "") {
			return r, errors.New("expected a registered site")
		}
		if edit && (len(q.Content) == 0 || len(q.Content) > 256<<10 || !utf8.ValidString(q.Content) || strings.ContainsRune(q.Content, 0)) {
			return r, errors.New("неверный размер или кодировка конфигурации")
		}
		// Pin the binding under the same lock as site publication and removal.
		lock, e := lockServiceChanges(policy.ReceiptDir)
		if e != nil {
			return r, e
		}
		defer lock.Close()
	}
	var binding *siteBinding
	if q.Service == "nginx.service" && q.Path != "" && filepath.Dir(q.Path) == nodeNginxDir && policy.nodeServices && policy.ReceiptDir != "" {
		sites, err := activeSiteBindings(policy)
		if err != nil {
			return r, err
		}
		for _, b := range sites {
			if registeredSitePath(b, q.Path, q.Action) {
				binding = &b
				r.Path = q.Path
				break
			}
		}
	}
	if q.Path != "" && q.Path != r.Path {
		return r, errors.New("select the service's main configuration file")
	}
	if flow && binding == nil {
		return r, errors.New("expected a registered site")
	}
	if err := trustedSiteDir(filepath.Dir(r.Path)); err != nil {
		if !edit && !flow && errors.Is(err, os.ErrNotExist) {
			r.Output = "Конфигурация отсутствует на ноде."
			return r, nil
		}
		return r, err
	}
	f, err := os.OpenFile(r.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if !edit && !flow && errors.Is(err, os.ErrNotExist) {
		r.Output = "Конфигурация отсутствует на ноде."
		return r, nil
	}
	if err != nil {
		return r, errors.New("cannot open the main configuration")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return r, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return r, errors.New("web configuration must be a regular administrator-owned file")
	}
	const maximum = 256 << 10
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || len(data) > maximum || !utf8.Valid(data) {
		return r, errors.New("invalid or oversized web server configuration")
	}
	r.Content = string(data)
	r.Files = []string{r.Path}
	r.Revision = fmt.Sprintf("%x", sha256.Sum256(data))
	if binding != nil {
		if q.Action == "read" {
			r.Version, _ = loadActive(filepath.Join(nodeSiteDir, binding.Slug), "current")
		}
		out, ok := nodeStatusCommand(ctx, "ss", "-Hltnp", "sport", "=", "80")
		if !ok && (q.Action == "normalize_local" || q.Action == "normalize_public") {
			return r, errors.New("cannot verify Nginx HTTP listeners")
		}
		for line := range strings.SplitSeq(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 6 && strings.Contains(fields[5], `("nginx",pid=`) {
				switch fields[3] {
				case "0.0.0.0:80":
					r.HTTP4 = true
				case "[::]:80":
					r.HTTP6 = true
				}
			}
		}
	}
	if flow {
		if owner.Gid != 0 {
			return r, errors.New("unexpected site group")
		}
		err = r.flowSite(ctx, *binding, q.Action, q.Version, q.Revision, q.Deadline, info.Mode().Perm())
		return r, err
	}
	if edit {
		if q.Revision == "" {
			return r, errors.New("перед изменением загрузите текущую версию")
		}
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(q.Content)))
		if q.Revision != r.Revision && !(q.Action == "apply" && digest == r.Revision) {
			return r, errors.New("конфигурация изменилась: обновите редактор")
		}
		if binding != nil {
			if digest == r.Revision && q.Action == "apply" && q.Revision != r.Revision {
				if e := nginxCall(ctx, "nginx", "-t"); e != nil {
					return r, e
				}
				if e := nginxCall(ctx, "systemctl", "reload", "--", "nginx.service"); e != nil {
					return r, e
				}
				r.Valid, r.Applied = true, true
				r.checkSiteRenewal(ctx, binding)
				return r, nil
			}
			ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", binding.Domain+".")
			if e != nil {
				return r, errors.New("не удалось проверить DNS сайта")
			}
			for i, ip := range ips {
				ips[i] = ip.Unmap()
				if !localCascadeAddress(ips[i]) {
					return r, errors.New("адрес сайта отсутствует на ноде")
				}
			}
			slices.SortFunc(ips, netip.Addr.Compare)
			ips = slices.Compact(ips)
			want, ok := nodediag.SiteHTTPSConfig(r.Content, binding.Domain, filepath.Join(nodeSiteDir, binding.Slug, "current"), ips, r.HTTP4, r.HTTP6)
			if !ok || q.Content != want {
				return r, errors.New("конфигурация не соответствует HTTPS зарегистрированного сайта")
			}
		} else if !bytes.Equal(webStructure(q.Service, r.Content), webStructure(q.Service, q.Content)) {
			return r, errors.New("этот редактор поддерживает изменение лимитов, тайм-аутов и рабочих процессов; остальные директивы требуют настройки на ноде")
		}
		stage, e := os.CreateTemp(filepath.Dir(r.Path), ".axottle-config-*")
		if e != nil {
			return r, e
		}
		defer os.Remove(stage.Name())
		candidate := q.Content
		if binding != nil {
			candidate = "include /etc/nginx/modules-enabled/*.conf;\nevents {}\nhttp {\n" + q.Content + "\n}\n"
		}
		_, e = stage.WriteString(candidate)
		e = errors.Join(e, stage.Close())
		if e != nil {
			return r, e
		}
		if q.Service == "nginx.service" {
			args = []string{"-t", "-c", stage.Name()}
		} else {
			args = []string{"validate", "--config", stage.Name(), "--adapter", "caddyfile"}
		}
		_, r.Valid = nodeStatusCommand(ctx, cmd, args...)
		if !r.Valid {
			r.Content = q.Content
			r.Output = "Проверка синтаксиса завершилась ошибкой"
			if q.Action == "apply" {
				return r, errors.New(r.Output)
			}
			return r, nil
		}
		r.Output = "Синтаксис корректен."
		if q.Action == "validate" {
			r.Content = q.Content
			return r, nil
		}
		if r.Revision != digest {
			if owner.Gid != 0 {
				return r, errors.New("конфигурация использует отдельную группу владельца")
			}
			latest, e := readBoundedRegularFile(r.Path, maximum)
			if e != nil || !bytes.Equal(latest, data) {
				return r, errors.New("файл изменён параллельно")
			}
			if e = replaceNodeFile(r.Path, []byte(q.Content), info.Mode().Perm()); e != nil {
				return r, e
			}
			if binding != nil {
				e = nginxCall(ctx, "nginx", "-t")
			}
			if e == nil {
				_, e = runSystemctl(ctx, "reload", "--", q.Service)
			}
			if e != nil {
				restore := replaceNodeFile(r.Path, data, info.Mode().Perm())
				if restore == nil {
					_, restore = runSystemctl(ctx, "reload", "--", q.Service)
				}
				return r, errors.Join(e, restore)
			}
		}
		r.Applied = true
		r.Content = q.Content
		r.Revision = digest
		r.Output = "Сохранено"
		r.checkSiteRenewal(ctx, binding)
		return r, nil
	}
	if q.Action == "inspect" {
		_, r.Valid = nodeStatusCommand(ctx, cmd, args...)
		if r.Valid {
			r.Output = "Синтаксис корректен."
			if binding != nil {
				line, err := nginx8443Line(r.Content)
				if err == nil && line != 0 {
					err = verifySiteConfig(ctx, r.Path, r.Content)
					r.Exclusive8443 = err == nil
				}
				if err != nil {
					r.Output += " " + err.Error()
				}
			}
		} else if _, err := os.Stat(cmd); errors.Is(err, os.ErrNotExist) {
			r.Output = "Веб-сервер отсутствует на ноде."
		} else {
			r.Output = "Проверка синтаксиса завершилась ошибкой. Проверьте " + strings.TrimSuffix(q.Service, ".service") + " и его журнал."
		}
	}
	return r, nil
}

// Erase only values of individually understood directives. All other bytes,
// including block structure, referenced files and executable modules, must match.
var nginxScalar = regexp.MustCompile(`(?m)^([ \t]*(?:worker_processes|worker_connections|keepalive_timeout|keepalive_requests|client_max_body_size|client_body_timeout|client_header_timeout|send_timeout|proxy_read_timeout|proxy_send_timeout|proxy_connect_timeout)[ \t]+)(?:auto|[0-9]{1,9}[smhdkKMG]?)([ \t]*;[ \t]*)$`)
var caddyScalar = regexp.MustCompile(`(?m)^([ \t]*(?:read_timeout|write_timeout|idle_timeout|dial_timeout|response_header_timeout|read_header|read_body|write|idle)[ \t]+)[0-9]{1,8}(?:ms|s|m|h)([ \t]*)$`)

func webStructure(service, content string) []byte {
	re := nginxScalar
	if service == "caddy.service" {
		re = caddyScalar
	}
	return re.ReplaceAll([]byte(content), []byte("${1}<value>${2}"))
}
