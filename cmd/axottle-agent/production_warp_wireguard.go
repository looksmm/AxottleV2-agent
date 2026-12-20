package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const wgcfVersion = "2.3.1"

var wgcfAssets = map[string]string{"amd64": "4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8", "arm64": "710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301"}

func verifiedWGCF(ctx context.Context, dir string) (string, error) {
	path := filepath.Join(dir, "wgcf-"+wgcfVersion)
	digest := wgcfAssets[runtime.GOARCH]
	if digest == "" {
		return "", errors.New("wgcf доступен для amd64 и arm64")
	}
	if data, e := readBoundedRegularFile(path, 24<<20); e == nil {
		if fmt.Sprintf("%x", sha256.Sum256(data)) == digest {
			return path, nil
		}
		return "", errors.New("локальный wgcf не прошёл проверку SHA-256")
	} else if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	client := http.Client{Timeout: 70 * time.Second, CheckRedirect: func(r *http.Request, prev []*http.Request) error {
		if len(prev) > 4 || r.URL.Scheme != "https" || r.URL.Hostname() != "release-assets.githubusercontent.com" && r.URL.Hostname() != "objects.githubusercontent.com" {
			return errors.New("неизвестный источник файла wgcf")
		}
		return nil
	}}
	url := fmt.Sprintf("https://github.com/ViRb3/wgcf/releases/download/v%s/wgcf_%s_linux_%s", wgcfVersion, wgcfVersion, runtime.GOARCH)
	req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return "", e
	}
	resp, e := client.Do(req)
	if e != nil {
		return "", errors.New("пакет wgcf недоступен на GitHub")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("загрузка wgcf: HTTP %d", resp.StatusCode)
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, (24<<20)+1))
	if e != nil || len(data) > 24<<20 || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		return "", errors.New("загруженный wgcf не прошёл проверку SHA-256")
	}
	return path, replaceNodeFile(path, data, 0700)
}
func nativeWGProfile(data []byte) ([]byte, error) {
	values := map[string]string{}
	section := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "[Interface]" || line == "[Peer]" {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = section + strings.TrimSpace(k)
		if _, exists := values[k]; exists {
			return nil, errors.New("повтор параметра WireGuard")
		}
		values[k] = strings.TrimSpace(v)
	}
	priv, pub := values["[Interface]PrivateKey"], values["[Peer]PublicKey"]
	for _, k := range []string{priv, pub} {
		b, e := base64.StdEncoding.DecodeString(k)
		if e != nil || len(b) != 32 {
			return nil, errors.New("регистрация не вернула пару ключей WireGuard")
		}
	}
	addr, _, _ := strings.Cut(values["[Interface]Address"], ",")
	prefix, e := netip.ParsePrefix(strings.TrimSpace(addr))
	if e != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() || prefix.Bits() != 32 {
		return nil, errors.New("регистрация вернула недопустимый IPv4-адрес")
	}
	// Rebuild from typed fields. Never import DNS, hooks or default routes into the host.
	return []byte(fmt.Sprintf("# axottle-managed-warp-native-v1\n[Interface]\nPrivateKey = %s\nAddress = %s\nMTU = 1280\nTable = off\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 162.159.192.1:2408\nPersistentKeepalive = 25\n", priv, prefix, pub)), nil
}
func provisionNativeWG(ctx context.Context, c *warpControl) error {
	if c == nil || !c.AllowInstall || c.Backend != "native_wireguard" {
		return errors.New("первичная установка WireGuard отключена для этой ноды")
	}
	if e := c.validate(); e != nil {
		return e
	}
	target := filepath.Join("/etc/wireguard", c.Interface+".conf")
	if _, e := os.Lstat(target); e == nil {
		return errors.New("конфигурация WireGuard уже существует и не помечена как управляемая")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if _, e := net.InterfaceByName(c.Interface); e == nil {
		return errors.New("имя сетевого интерфейса уже используется")
	}
	state := "/var/lib/axottle-agent/warp-native"
	if e := ensureSiteDir(state, 0700); e != nil {
		return e
	}
	if st, e := os.Stat(state); e != nil || st.Mode().Perm()&0077 != 0 {
		return errors.New("файлы регистрации WARP требуют закрытого каталога")
	}
	account := filepath.Join(state, "wgcf-account.toml")
	_, e := privateNativeFile(account)
	missing := errors.Is(e, os.ErrNotExist)
	if e != nil && !missing {
		return e
	}
	if missing && !c.AcceptTerms {
		return errors.New("новой регистрации WARP нужно согласие владельца ноды с условиями Cloudflare")
	}
	if _, _, e = systemPackages().ensure(ctx, "wireguard-tools"); e != nil {
		return e
	}
	bin, e := verifiedWGCF(ctx, state)
	if e != nil {
		return e
	}
	invoke := func(args ...string) error {
		run, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		argv := append([]string{"-c", `umask 077; exec "$@"`, "axottle-wgcf", bin}, args...)
		cmd := exec.CommandContext(run, "/bin/sh", argv...)
		cmd.WaitDelay = time.Second
		cmd.Dir = state
		cmd.Env = []string{"LC_ALL=C", "HOME=" + state, "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
		return cmd.Run()
	}
	if missing {
		if e = invoke("register", "--accept-tos"); e != nil {
			return fmt.Errorf("Cloudflare не подтвердила регистрацию wgcf: %w", e)
		}
	}
	if _, e = privateNativeFile(account); e != nil {
		return errors.New("регистрация WARP не была сохранена в закрытом файле")
	}
	if e = invoke("generate"); e != nil {
		return errors.New("wgcf не смог получить профиль WireGuard")
	}
	data, e := privateNativeFile(filepath.Join(state, "wgcf-profile.conf"))
	if e != nil {
		return e
	}
	result, e := nativeWGProfile(data)
	if e != nil {
		return e
	}
	if e = ensureSiteDir(filepath.Dir(target), 0700); e != nil {
		return e
	}
	// Publish only if the destination is still free. A parallel administrator's
	// configuration must survive registration and vendor download delays.
	tmp, e := os.CreateTemp(filepath.Dir(target), ".looksmm-wg-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(result)
	if e == nil {
		e = tmp.Sync()
	}
	e = errors.Join(e, tmp.Close())
	if e != nil {
		return e
	}
	if e = os.Link(tmp.Name(), target); e != nil {
		return e
	}
	return syncSiteDir(filepath.Dir(target))
}
