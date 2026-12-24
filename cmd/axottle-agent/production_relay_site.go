package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/tcprelay"
)

func (m relayManager) siteFile(q tcprelay.Config) string {
	if q.Site == nil {
		return ""
	}
	return fmt.Sprintf(`# Managed by Axottle Relay Site v1 %[1]s
[Unit]
Description=Axottle public relay website
After=network-online.target
Wants=network-online.target
[Service]
Type=exec
DynamicUser=yes
StateDirectory=%[2]s-site
StateDirectoryMode=0700
UMask=0077
BindReadOnlyPaths=/opt/axottle-looksmm/native/current:/run/%[2]s-site-bin
ExecStart=/run/%[2]s-site-bin/axottle-agent serve-relay-site %[3]s %[4]s %[5]s %[6]s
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
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=yes
MemoryMax=128M
TasksMax=64
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
`, m.owner, m.unit, q.ListenIP, q.Site.Domain, q.Site.Template, q.Site.Unknown)
}

func (m relayManager) siteUnit() string { return m.unit + "-site.service" }

// Compare full generated contents, not a prefix or a marker. Accept either
// side of an interrupted transaction. No arbitrary service or file paths.
func (m relayManager) currentSite(ctx context.Context, from, to tcprelay.Config) (string, error) {
	unit := m.siteUnit()
	path := filepath.Join(m.dir, unit)
	st, e := os.Lstat(path)
	missing := os.IsNotExist(e)
	if !missing && (e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > 4096) {
		return "", errors.New("Небезопасный файл службы страницы")
	}
	out, e := m.ctl(ctx, "show", "--property=LoadState,FragmentPath,DropInPaths", unit)
	if e != nil || !strings.Contains(out, "DropInPaths=\n") || !(strings.Contains(out, "LoadState=not-found\n") || !missing && strings.Contains(out, "FragmentPath="+path+"\n")) {
		return "", errors.New("Служба страницы занята другой установкой")
	}
	if missing {
		return "", nil
	}
	b, e := os.ReadFile(path)
	if e != nil || len(b) == 0 || string(b) != m.siteFile(from) && string(b) != m.siteFile(to) {
		return "", errors.New("Обнаружена чужая конфигурация страницы Relay")
	}
	return string(b), nil
}

func replaceRelayFile(path, old, body string) error {
	if old == "" {
		return writeNewUnit(path, body)
	}
	tmp, e := os.MkdirTemp(filepath.Dir(path), ".axottle-site-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	candidate := filepath.Join(tmp, "next")
	if e = writeNewUnit(candidate, body); e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() {
		return errors.New("Файл Relay недоступен")
	}
	raw, e := os.ReadFile(path)
	if e != nil || string(raw) != old {
		return errors.New("Файл Relay изменился, повторите проверку")
	}
	return os.Rename(candidate, path)
}

func (m relayManager) siteStatus(ctx context.Context, c tcprelay.Config) error {
	file, e := m.currentSite(ctx, c, c)
	if e != nil {
		return e
	}
	if file == "" {
		return errors.New("Нет службы страницы")
	}
	if _, e = m.ctl(ctx, "is-active", "--quiet", m.siteUnit()); e != nil {
		return errors.New("Служба страницы остановлена")
	}
	if e = c.ProbeSite(ctx, false); e != nil {
		return e
	}
	if e = c.ProbeSite(ctx, true); e != nil {
		return e
	}
	return c.ProbeRejection(ctx)
}

func (m relayManager) changeSite(ctx context.Context, from, to tcprelay.Config) error {
	if e := m.probe(ctx, false); e != nil {
		return e
	}
	if e := m.reconcileSite(ctx, from, to); e != nil {
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 35*time.Second)
		defer cancel()
		if restore := m.reconcileSite(clean, to, from); restore != nil {
			return errors.Join(e, fmt.Errorf("Проверьте восстановление службы: %w", restore))
		}
		return fmt.Errorf("Предыдущая конфигурация восстановлена. %w", e)
	}
	return nil
}

func (m relayManager) reconcileSite(ctx context.Context, from, to tcprelay.Config) error {
	next, prev := m.files(to, true), m.files(from, true)
	actual, have, e := m.installed(ctx, next)
	if e != nil || !have {
		var ok bool
		actual, ok, e = m.installed(ctx, prev)
		if e != nil || !ok {
			return errors.New("Не подтверждена исходная конфигурация Nginx Stream")
		}
	}
	current, e := m.currentSite(ctx, from, to)
	if e != nil {
		return e
	}
	if e = m.prepareStream(ctx, next); e != nil {
		return e
	}
	unit := m.siteUnit()
	path := filepath.Join(m.dir, unit)
	wanted := m.siteFile(to)
	if wanted != "" {
		if current != wanted {
			if e = replaceRelayFile(path, current, wanted); e != nil {
				return e
			}
		}
		if _, e = m.ctl(ctx, "daemon-reload"); e != nil {
			return e
		}
		if _, e = m.ctl(ctx, "enable", unit); e != nil {
			return e
		}
		if _, e = m.ctl(ctx, "restart", unit); e != nil {
			return errors.New("Не удалось запустить локальную страницу")
		}
		if e = retrySite(ctx, 6*time.Second, func(c context.Context) error { return to.ProbeSite(c, false) }); e != nil {
			return e
		}
	}
	if actual.contents != next.contents {
		if e = replaceRelayFile(next.paths[1], actual.contents[1], next.contents[1]); e != nil {
			return e
		}
	}
	// Preserve established TCP streams while replacing the worker configuration.
	if _, e = m.ctl(ctx, "is-active", "--quiet", next.start); e != nil {
		if _, e = m.ctl(ctx, "enable", "--now", next.start); e != nil {
			return errors.New("Не удалось запустить Nginx Stream")
		}
	} else if e = m.reloadStream(ctx, next.start); e != nil {
		return e
	}
	if wanted != "" {
		if e = retrySite(ctx, 100*time.Second, func(c context.Context) error { return m.siteStatus(c, to) }); e != nil {
			return e
		}
	} else if current != "" {
		if _, e = m.ctl(ctx, "disable", "--now", unit); e != nil {
			return e
		}
		if got, err := m.currentSite(ctx, from, to); err != nil || got != current {
			return errors.New("Файлы страницы изменились")
		}
		if e = os.Remove(path); e != nil {
			return e
		}
		if _, e = m.ctl(ctx, "daemon-reload"); e != nil {
			return e
		}
	}
	return retrySite(ctx, 10*time.Second, func(c context.Context) error { return m.probe(c, true) })
}

func retrySite(ctx context.Context, d time.Duration, check func(context.Context) error) error {
	op, done := context.WithTimeout(ctx, d)
	defer done()
	for {
		err := check(op)
		if err == nil {
			return nil
		}
		select {
		case <-op.Done():
			return err
		case <-time.After(time.Second):
		}
	}
}

// A successful HUP only acknowledges the signal. Nginx starts a new worker
// before retiring the old one. Wait until none of the old workers accepts new
// connections. Long-lived sessions may keep a draining worker alive for hours.
func (m relayManager) reloadStream(ctx context.Context, unit string) error {
	out, e := m.ctl(ctx, "show", "--property=MainPID", "--value", unit)
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if e != nil || err != nil || pid <= 1 {
		return errors.New("Не удалось определить процесс Nginx Stream")
	}
	children := fmt.Sprintf("/proc/%d/task/%d/children", pid, pid)
	workers := func() (map[string]bool, error) {
		data, err := os.ReadFile(children)
		if err != nil {
			return nil, err
		}
		live := map[string]bool{}
		for _, id := range strings.Fields(string(data)) {
			cmd, err := os.ReadFile("/proc/" + id + "/cmdline")
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if strings.Contains(string(cmd), "nginx: worker process") && !strings.Contains(string(cmd), "shutting down") {
				live[id] = true
			}
		}
		return live, nil
	}
	before, err := workers()
	if err != nil || len(before) == 0 {
		return errors.New("Не удалось проверить рабочие процессы Nginx Stream")
	}
	if _, err = m.ctl(ctx, "kill", "--kill-who=main", "--signal=HUP", unit); err != nil {
		return errors.New("Не удалось перечитать Nginx Stream")
	}
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("Nginx Stream не подтвердил смену обработчиков")
		case <-ticker.C:
			active, err := workers()
			if err != nil {
				return err
			}
			for id := range before {
				if active[id] {
					active = nil
					break
				}
			}
			if len(active) > 0 {
				return nil
			}
		}
	}
}
