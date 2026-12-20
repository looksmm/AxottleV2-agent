package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Multi-architecture manifest of the public psiphon-docker distribution.
// The Agent never resolves a mutable tag or accepts an image from a queued job.
const psiphonImage = "swarupsengupta2007/psiphon@sha256:40ea22d78c0631c3a0f7550db8dd33bc8365b4693617b70a1ea87ad795a978a6"
const psiphonUnit = "axottle-psiphon.service"
const psiphonData = "/var/lib/axottle-agent/psiphon"

func psiphonService(host string, port uint16) (string, error) {
	ip, e := netip.ParseAddr(host)
	if e != nil || !ip.IsLoopback() || ip.Zone() != "" || port == 0 {
		return "", errors.New("для Psiphon требуется свободный порт на loopback")
	}
	bind := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	return fmt.Sprintf(`# Axottle managed Psiphon v1
[Unit]
Description=Axottle Psiphon egress
Requires=docker.service
After=docker.service network-online.target
[Service]
ExecStart=/usr/bin/docker run --rm --name axottle-psiphon --label io.axottle.managed=psiphon -p %s:1080 -e PUID=1000 -e PGID=1000 -e SOCKS_PORT=1080 -e HTTP_PORT=8080 -e DEVICE_REGION=DE -e EGRESS_REGION=DE -v %s:/config %s
ExecStop=/usr/bin/docker stop -t 10 axottle-psiphon
Restart=on-failure
RestartSec=5
TimeoutStartSec=120
[Install]
WantedBy=multi-user.target
`, bind, psiphonData, psiphonImage), nil
}
func psiphonUp(ctx context.Context, a warpInstallRequest) bool {
	_, ok := nodeStatusCommand(ctx, "systemctl", "is-active", "--quiet", psiphonUnit)
	if !ok {
		return false
	}
	_, ok = warpTrace(ctx, warpEnvironment{run: nodeStatusCommand}, localSOCKS(a.PsiphonHost, a.PsiphonPort))
	return ok
}
func ensurePsiphon(ctx context.Context, a warpInstallRequest, install bool) error {
	body, e := psiphonService(a.PsiphonHost, a.PsiphonPort)
	if e != nil {
		return e
	}
	if psiphonUp(ctx, a) {
		return nil
	}
	if !install {
		return errors.New("локальный Psiphon не подтвердил HTTPS")
	}
	unit := filepath.Join("/etc/systemd/system", psiphonUnit)
	existing, e := readBoundedRegularFile(unit, 32<<10)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	fresh := errors.Is(e, os.ErrNotExist)
	if !fresh && string(existing) != body {
		metadata, e := readBoundedRegularFile("/etc/default/axottle-psiphon", 2048)
		lines := "\n" + string(metadata) + "\n"
		if e != nil || !strings.HasPrefix(string(existing), "# Axottle managed Psiphon v1\n") || !strings.Contains(lines, "\nBIND="+a.PsiphonHost+"\n") || !strings.Contains(lines, fmt.Sprintf("\nSOCKS_PORT=%d\n", a.PsiphonPort)) {
			return errors.New("установленная служба Psiphon использует другую привязку")
		}
	}
	if fresh {
		if _, e := exec.LookPath("docker"); e != nil {
			if _, e = ensureNodeCompose(ctx); e != nil {
				return e
			}
		}
		if _, e = nodeDocker(ctx, "info", "--format", "{{.ServerVersion}}"); e != nil {
			return e
		}
		name, e := nodeDocker(ctx, "ps", "-a", "--filter", "name=^/axottle-psiphon$", "--format", "{{.Names}}")
		if e != nil || name != "" {
			return errors.New("имя контейнера Psiphon занято или Docker недоступен")
		}
		endpoint := net.JoinHostPort(a.PsiphonHost, strconv.Itoa(int(a.PsiphonPort)))
		l, e := net.Listen("tcp", endpoint)
		if e != nil {
			return fmt.Errorf("порт Psiphon занят: %s", endpoint)
		}
		l.Close()
		if _, e = nodeDocker(ctx, "pull", psiphonImage); e != nil {
			return e
		}
		if e = trustedSiteDir(filepath.Dir(psiphonData)); e != nil {
			return e
		}
		if e = os.Mkdir(psiphonData, 0700); e == nil {
			if e = os.Chown(psiphonData, 1000, 1000); e != nil {
				return e
			}
		} else if !errors.Is(e, os.ErrExist) {
			return e
		} else {
			st, e := os.Lstat(psiphonData)
			if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != 1000 {
				return errors.New("небезопасный каталог данных Psiphon")
			}
		}
		if e = trustedSiteDir(filepath.Dir(unit)); e != nil {
			return e
		}
		if e = replaceNodeFile(unit, []byte(body), 0644); e != nil {
			return e
		}
	}
	if _, e = runSystemctl(ctx, "daemon-reload"); e != nil {
		return e
	}
	if _, e = runSystemctl(ctx, "enable", "--now", "--", psiphonUnit); e != nil {
		return e
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		if psiphonUp(ctx, a) {
			return nil
		}
		if time.Now().After(deadline) || !warpSleep(ctx, 2*time.Second) {
			return errors.New("Psiphon запущен, но HTTPS через его SOCKS-порт не подтверждён")
		}
	}
}
