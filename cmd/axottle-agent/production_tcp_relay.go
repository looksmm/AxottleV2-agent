package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/tcprelay"
)

const relayUnit = "axottle-tcp-relay"

type relayManager struct {
	dir, unit, owner string
	ctl              func(context.Context, ...string) (string, error)
	probe            func(context.Context, bool) error
}

func manageTCPRelay(ctx context.Context, p nativePolicy, t productionTask) (any, error) {
	var request struct {
		tcprelay.Config
		Previous *tcprelay.Site `json:"previous_site,omitempty"`
	}
	if !p.nodeServices || !nativeTaskID.MatchString(p.agentID) || !nativeTaskID.MatchString(p.ManagedEgressNode) || p.validateRestarts() != nil || p.ReceiptDir == "" ||
		strictTask(t.Payload, &request) != nil || !request.Valid() {
		return nil, errors.New("Недопустимая конфигурация Relay или нет прав на управление службой")
	}
	q := request.Config
	if t.Kind != "relay.site" && (request.Previous != nil || q.Site != nil && t.Kind != "relay.inspect") {
		return nil, errors.New("Для страницы нужна отдельная операция")
	}
	lock, err := lockServiceChanges(p.ReceiptDir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	timeout := 60 * time.Second
	if q.Backend == tcprelay.Nginx && (t.Kind == "relay.apply" || t.Kind == "relay.site") {
		timeout = 210 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	manager := relayManager{"/etc/systemd/system", relayUnit, p.ManagedEgressNode, runSystemctl, q.Probe}
	if t.Kind == "relay.site" {
		old := q
		old.Site = request.Previous
		if q.Backend != tcprelay.Nginx || q.Port != 443 || !old.Valid() {
			return nil, errors.New("Нужен проверенный Nginx Stream на TCP/443")
		}
		if q.Site != nil {
			ips, e := net.DefaultResolver.LookupHost(ctx, q.Site.Domain+".")
			if e != nil || len(ips) != 1 || ips[0] != q.ListenIP {
				return nil, errors.New("Домен должен указывать только на адрес ретранслятора")
			}
		}
		if err = manager.changeSite(ctx, old, q); err != nil {
			return nil, err
		}
		return map[string]any{"backend": "nginx", "verified": true, "site_enabled": q.Site != nil}, nil
	}
	if t.Kind == "relay.inspect" && q.Site != nil {
		// A bad certificate on the public page must not become a bridge outage.
		bridge := manager.run(ctx, q, t.Kind) == nil
		page := manager.siteStatus(ctx, q) == nil
		return map[string]any{"backend": "nginx", "verified": bridge, "site_ok": page}, nil
	}
	if err = manager.run(ctx, q, t.Kind); err != nil {
		return nil, err
	}
	return map[string]any{"backend": string(q.Backend.Effective()), "removed": t.Kind == "relay.remove", "verified": t.Kind != "relay.remove"}, nil
}

func (m relayManager) units(q tcprelay.Config) [2]string {
	marker := "# Managed by Axottle Relay v1 " + m.owner + "\n"
	return [2]string{marker + fmt.Sprintf(`[Unit]
Description=Axottle TCP relay listener
[Socket]
ListenStream=%s
NoDelay=yes
FreeBind=yes
[Install]
WantedBy=sockets.target
`, q.Listener()), marker + fmt.Sprintf(`[Unit]
Description=Axottle TCP relay
Requires=%s.socket
After=%s.socket
[Service]
ExecStart=/usr/lib/systemd/systemd-socket-proxyd --connections-max=%d %s
DynamicUser=yes
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_UNIX
RestrictSUIDSGID=yes
CapabilityBoundingSet=
Restart=on-failure
RestartSec=2
`, m.unit, m.unit, q.Limit, q.Upstream())}
}

func writeNewUnit(path, body string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".axottle-relay-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(body); err == nil {
		err = f.Chmod(0644)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Link(f.Name(), path) // Never replace an unrelated unit.
}

// Each engine owns a separate pair of files. The distro web server never
// reads the stream config, and site configuration is never included here.
type relayFiles struct {
	names    [2]string
	paths    [2]string
	contents [2]string
	start    string
	nginx    bool
}

func (m relayManager) files(q tcprelay.Config, nginx bool) relayFiles {
	var f relayFiles
	f.nginx = nginx
	if !nginx {
		f.names = [2]string{m.unit + ".socket", m.unit + ".service"}
		f.contents = m.units(q)
	} else {
		name := m.unit + "-nginx"
		marker := "# Managed by Axottle Relay v1 " + m.owner + "\n"
		f.names = [2]string{name + ".service", ""}
		f.paths[1] = filepath.Join(m.dir, name+".conf")
		f.contents[0] = marker + fmt.Sprintf(`[Unit]
Description=Axottle Nginx Stream relay
Wants=network-online.target
After=network-online.target
[Service]
Type=exec
RuntimeDirectory=%[1]s
ExecStartPre=/usr/sbin/nginx -t -q -e stderr -p /run/%[1]s/ -c %[2]s
ExecStart=/usr/sbin/nginx -e stderr -p /run/%[1]s/ -c %[2]s
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_UNIX
RestrictSUIDSGID=yes
LimitNOFILE=16384
Restart=on-failure
RestartSec=2
[Install]
WantedBy=multi-user.target
`, name, f.paths[1])
		f.contents[1] = marker + fmt.Sprintf(`load_module /usr/lib/nginx/modules/ngx_stream_module.so;
daemon off;
worker_processes auto;
pid nginx.pid;
error_log stderr error;
events { worker_connections %d; }
stream {
    limit_conn_zone $server_addr zone=listener:1m;
    server {
        listen %s;
        limit_conn listener %d;
        tcp_nodelay on;
        proxy_connect_timeout 6s;
        proxy_timeout 1h;
        proxy_socket_keepalive on;
        proxy_pass %s;
    }
}
`, 2*q.Limit+128, q.Listener(), q.Limit, q.Upstream())
		if q.Site != nil {
			// Only the configured bridge name leaves the machine. All other
			// inputs go to the local TLS handler, including missing SNI.
			f.contents[1] = strings.Replace(f.contents[1], "stream {", fmt.Sprintf(`stream {
    map $ssl_preread_server_name $destination {
        default 127.0.0.1:8443;
        "%s" %s;
    }`, q.ServerName, q.Upstream()), 1)
			f.contents[1] = strings.Replace(f.contents[1], "proxy_pass "+q.Upstream()+";", `ssl_preread on;
        preread_timeout 5s;
        proxy_pass $destination;`, 1)
		}
	}
	// Preserve the exact service files and sandbox of IPv4-only pairs.
	if strings.Contains(q.TargetIP, ":") || strings.Contains(q.ListenIP, ":") {
		i := 1
		if nginx {
			i = 0
		}
		f.contents[i] = strings.Replace(f.contents[i], "AF_INET AF_UNIX", "AF_INET AF_INET6 AF_UNIX", 1)
	}
	for i, name := range f.names {
		if name != "" {
			f.paths[i] = filepath.Join(m.dir, name)
		}
	}
	f.start = f.names[0]
	return f
}

// Only accept a byte-for-byte match to a previously generated file pair.
// Inspect and remove stay read-only with respect to the old configuration.
func (m relayManager) installed(ctx context.Context, want relayFiles) (relayFiles, bool, error) {
	ok, err := m.owned(ctx, want)
	if err == nil || !want.nginx {
		return want, ok, err
	}
	old := want
	old.contents[1] = strings.Replace(old.contents[1], "worker_processes auto;", "worker_processes 1;", 1)
	if exists, e := m.owned(ctx, old); e == nil && exists {
		return old, true, nil
	}
	return want, false, err
}

func (m relayManager) owned(ctx context.Context, f relayFiles) (bool, error) {
	n := 0
	for i, path := range f.paths {
		info, e := os.Lstat(path)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !info.Mode().IsRegular() || info.Size() > 8192 || info.Mode().Perm()&0022 != 0 {
			return false, errors.New("Обнаружен посторонний файл Relay")
		}
		b, e := os.ReadFile(path)
		if e != nil || string(b) != f.contents[i] {
			return false, errors.New("Файл Relay изменён или принадлежит другой установке")
		}
		n++
	}
	if n == 1 {
		return false, errors.New("Неполная пара файлов Relay. Проверьте состояние systemd")
	}
	for i, name := range f.names {
		if name == "" {
			continue
		}
		out, e := m.ctl(ctx, "show", "--property=LoadState,FragmentPath,DropInPaths", name)
		if e != nil || !strings.Contains(out, "DropInPaths=\n") || !(strings.Contains(out, "LoadState=not-found\n") || n == 2 && strings.Contains(out, "FragmentPath="+f.paths[i]+"\n")) {
			return false, errors.New("Не удалось подтвердить принадлежность службы Relay. Проверьте конфликты systemd")
		}
	}
	return n == 2, nil
}

func (m relayManager) inspect(ctx context.Context, f relayFiles) error {
	if _, err := m.ctl(ctx, "is-active", "--quiet", f.start); err != nil {
		return errors.New("Не запущена служба " + f.start)
	}
	return m.probe(ctx, true)
}

func (m relayManager) run(ctx context.Context, q tcprelay.Config, action string) error {
	if !q.Backend.Valid() {
		return errors.New("Неизвестный тип Relay")
	}
	f := m.files(q, q.Backend == tcprelay.Nginx)
	installed, have, err := m.installed(ctx, f)
	if err != nil {
		return err
	}
	if action == "relay.inspect" {
		if !have {
			return errors.New("Файлы TCP-ретранслятора отсутствуют")
		}
		return m.inspect(ctx, f)
	}
	other := m.files(q, !f.nginx)
	other, previous, err := m.installed(ctx, other)
	if err != nil {
		return err
	}
	if action == "relay.remove" {
		if previous {
			return errors.New("Сначала подтвердите выбранную службу Relay")
		}
		if !have {
			return nil
		}
		return m.uninstall(ctx, installed)
	}
	if action != "relay.apply" {
		return errors.New("Неизвестная операция Relay")
	}
	if err = m.probe(ctx, false); err != nil {
		return err
	}
	if !previous && !have {
		l, e := net.Listen("tcp", q.Listener())
		if e != nil {
			return errors.New("Адрес Relay недоступен или порт уже занят")
		}
		l.Close()
	}
	if f.nginx {
		if err = m.prepareStream(ctx, f); err != nil {
			return err
		}
	} else if st, e := os.Stat("/usr/lib/systemd/systemd-socket-proxyd"); e != nil || st.Mode()&0111 == 0 {
		return errors.New("На сервере отсутствует systemd-socket-proxyd")
	}
	if have && installed.contents != f.contents {
		if err = replaceRelayFile(f.paths[1], installed.contents[1], f.contents[1]); err != nil {
			return err
		}
		if err = m.reloadStream(ctx, f.start); err != nil {
			restore := replaceRelayFile(f.paths[1], f.contents[1], installed.contents[1])
			return errors.Join(err, restore)
		}
	}
	if !have {
		for i, path := range f.paths {
			if err = writeNewUnit(path, f.contents[i]); err != nil {
				if i == 1 {
					_ = os.Remove(f.paths[0])
				}
				return err
			}
		}
	}
	// Stage both files and validate the new service before releasing the port.
	// After an interrupted switch, both complete pairs may still be present.
	if _, err = m.ctl(ctx, "daemon-reload"); err == nil && previous {
		err = m.stop(ctx, other)
	}
	if err == nil {
		err = m.start(ctx, f)
	}
	if err == nil {
		if previous {
			return m.forget(ctx, other)
		}
		return nil
	}
	clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 35*time.Second)
	defer cancel()
	if previous || !have {
		err = errors.Join(err, m.uninstall(clean, f))
	}
	if previous {
		if e := m.start(clean, other); e != nil {
			return errors.Join(err, errors.New("Не удалось восстановить прежнюю службу"), e)
		}
		return fmt.Errorf("Прежняя служба восстановлена. Ошибка переключения: %w", err)
	}
	return fmt.Errorf("Проверка локального пути Relay не прошла: %w", err)
}

func (m relayManager) start(ctx context.Context, f relayFiles) error {
	if _, e := m.ctl(ctx, "enable", "--now", f.start); e != nil {
		return fmt.Errorf("Не удалось запустить %s", f.start)
	}
	return m.inspect(ctx, f)
}
func (m relayManager) stop(ctx context.Context, f relayFiles) error {
	names := []string{"stop", f.start}
	if !f.nginx {
		names = append(names, f.names[1])
	}
	if _, err := m.ctl(ctx, names...); err != nil {
		return errors.New("Не удалось остановить Relay")
	}
	if _, err := m.ctl(ctx, "disable", f.start); err != nil {
		return errors.New("Не удалось отключить автозапуск Relay")
	}
	return nil
}
func (m relayManager) forget(ctx context.Context, f relayFiles) error {
	ok, e := m.owned(ctx, f)
	if e != nil || !ok {
		return e
	}
	for _, path := range f.paths {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	_, err := m.ctl(ctx, "daemon-reload")
	return err
}
func (m relayManager) uninstall(ctx context.Context, f relayFiles) error {
	if err := m.stop(ctx, f); err != nil {
		return err
	}
	return m.forget(ctx, f)
}

func (m relayManager) prepareStream(ctx context.Context, f relayFiles) error {
	if err := m.ensureStream(ctx); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "axottle-stream-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "stream.conf")
	if err = os.WriteFile(path, []byte(f.contents[1]), 0600); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/nginx", "-t", "-q", "-e", "stderr", "-p", dir+"/", "-c", path)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if cmd.Run() != nil {
		return errors.New("Nginx отклонил конфигурацию Stream. Проверьте версию и модуль ngx_stream_module")
	}
	return nil
}

// Install only distro packages. Never reuse nginx.service or modify existing
// sites. Mask the default HTTP daemon during a clean package installation.
func (m relayManager) ensureStream(ctx context.Context) (err error) {
	const module = "/usr/lib/nginx/modules/ngx_stream_module.so"
	if err = nodePackageSupport(); err != nil {
		return err
	}
	ready := func() bool {
		st, e := os.Stat(module)
		return e == nil && st.Mode().IsRegular() && systemPackages().executable("/usr/sbin/nginx")
	}
	if ready() {
		return nil
	}
	present, e := installedPackage(ctx, "nginx")
	if e != nil {
		return e
	}
	if !present.Installed {
		out, e := m.ctl(ctx, "show", "--property=LoadState", "nginx.service")
		if e != nil || strings.TrimSpace(out) != "LoadState=not-found" || systemPackages().executable("/usr/sbin/nginx") {
			return errors.New("Обнаружена сторонняя установка Nginx. Подключите libnginx-mod-stream и повторите проверку")
		}
		if _, e = m.ctl(ctx, "mask", "--runtime", "nginx.service"); e != nil {
			return errors.New("Не удалось защитить порт HTTP на время установки Nginx")
		}
		defer func() {
			clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			_, unmask := m.ctl(clean, "unmask", "--runtime", "nginx.service")
			if st, e := installedPackage(clean, "nginx"); e == nil && st.Installed {
				_, e = m.ctl(clean, "disable", "nginx.service")
				err = errors.Join(err, e)
			}
			err = errors.Join(err, unmask)
		}()
	}
	install, done := context.WithTimeout(ctx, 135*time.Second)
	defer done()
	if e = runNodeAPT(install, "update"); e != nil {
		return fmt.Errorf("Не удалось обновить индекс APT: %w", e)
	}
	if e = runNodeAPT(install, "-y", "--no-install-recommends", "--no-upgrade", "--no-remove", "install", "nginx", "libnginx-mod-stream"); e != nil {
		return fmt.Errorf("Установите nginx и libnginx-mod-stream из репозитория системы: %w", e)
	}
	if !ready() {
		return errors.New("Отсутствует модуль Nginx Stream")
	}
	return nil
}
