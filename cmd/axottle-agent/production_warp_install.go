package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/networkstatus"
	"golang.org/x/sys/unix"
)

type warpInstallRequest struct {
	InspectOnly bool   `json:"inspect_only,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Backend     string `json:"backend"`
	Interface   string `json:"interface"`
	Port        uint16 `json:"port"`
	WithPsiphon bool   `json:"with_psiphon"`
	PsiphonHost string `json:"psiphon_host"`
	PsiphonPort uint16 `json:"psiphon_port"`
	CheckOnly   bool   `json:"check_only"`
}
type warpInstallResult struct {
	Backend     string `json:"backend"`
	Interface   string `json:"interface"`
	Port        uint16 `json:"port"`
	WithPsiphon bool   `json:"with_psiphon"`
	Command     string `json:"command"`
	Stdout      string `json:"stdout"`
}

func decodeWarpInstall(raw []byte, c *warpControl) (warpInstallRequest, error) {
	var a warpInstallRequest
	if c == nil {
		return a, errors.New("WARP is not enrolled for this agent")
	}
	if err := c.validate(); err != nil {
		return a, err
	}
	a = warpInstallRequest{Backend: c.Backend, Interface: "warp", Port: 40000, PsiphonHost: "127.0.0.1", PsiphonPort: 1080}
	if c.Interface != "" {
		a.Interface = c.Interface
	}
	if c.ProxyPort != 0 {
		a.Port = c.ProxyPort
	}
	if c.PsiphonPort != 0 {
		a.PsiphonPort = c.PsiphonPort
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || dec.Decode(&a) != nil {
		return a, errors.New("invalid WARP installation parameters")
	}
	if a.InspectOnly {
		a.CheckOnly = true
	}
	if a.Backend == "" || a.Backend == "auto" {
		a.Backend = c.Backend
	}
	if a.Backend != c.Backend {
		return a, fmt.Errorf("В карточке выбран %s, в локальной политике ноды закреплён %s. Выберите закреплённый режим или разрешите автоматический выбор в политике агента", a.Backend, c.Backend)
	}
	req, _ := json.Marshal(warpOptions{Backend: a.Backend, Interface: a.Interface, ProxyPort: a.Port, PsiphonHost: a.PsiphonHost, PsiphonPort: a.PsiphonPort})
	if _, err := decodeWarpOptions(req); err != nil {
		return a, err
	}
	port := c.ProxyPort
	if port == 0 {
		port = 40000
	}
	if (a.Backend == "cloudflare_proxy" && a.Port != port) || (a.Backend == "native_wireguard" && a.Interface != c.Interface) {
		return a, errors.New("selected WARP interface or proxy port differs from the node policy")
	}
	psiphonPort := c.PsiphonPort
	if psiphonPort == 0 {
		psiphonPort = 1080
	}
	if a.WithPsiphon && (a.PsiphonPort != psiphonPort || a.Backend == "cloudflare_proxy" && a.Port == psiphonPort) {
		return a, errors.New("requested Psiphon port differs from the separate enrolled Psiphon exit")
	}

	return a, nil
}

func warpCLIPath() string {
	for _, path := range []string{"/usr/bin/warp-cli", "/usr/local/bin/warp-cli", "/bin/warp-cli"} {
		if i, e := os.Stat(path); e == nil && i.Mode().IsRegular() {
			return path
		}
	}
	return ""
}
func (c warpControl) cli(ctx context.Context, path string, args ...string) (string, bool) {
	if c.AcceptTerms {
		args = append([]string{"--accept-tos"}, args...)
	}
	return nodeStatusCommand(ctx, path, args...)
}

type proxyState struct {
	Status   string
	Mode     string
	Port     uint16
	AlwaysOn bool
	Missing  bool
}

func (c warpControl) proxyState(ctx context.Context, path string) (proxyState, error) {
	var state proxyState
	raw, ok := c.cli(ctx, path, "--json", "settings")
	var spec struct {
		Settings struct {
			Mode     string `json:"operation_mode"`
			Port     uint16 `json:"proxy_port"`
			AlwaysOn *bool  `json:"always_on"`
		}
	}
	if !ok || json.Unmarshal([]byte(raw), &spec) != nil || spec.Settings.Mode == "" || spec.Settings.AlwaysOn == nil {
		return state, errors.New("could not read effective WARP mode and proxy settings")
	}
	state.Mode, state.Port, state.AlwaysOn = spec.Settings.Mode, spec.Settings.Port, *spec.Settings.AlwaysOn
	raw, ok = c.cli(ctx, path, "--json", "status")
	var status struct {
		Status string
		Reason json.RawMessage
	}
	if !ok || json.Unmarshal([]byte(raw), &status) != nil || status.Status == "" {
		return state, errors.New("could not read WARP registration state")
	}
	state.Status = status.Status
	var reason map[string]json.RawMessage
	if status.Status == "Unable" && json.Unmarshal(status.Reason, &reason) == nil {
		_, state.Missing = reason["RegistrationMissing"]
	}
	return state, nil
}

// The local receipt identifies a consumer registration without retaining its ID.
func (c warpControl) registrationKey(ctx context.Context, path string, port uint16) string {
	raw, ok := c.cli(ctx, path, "--json", "registration", "show")
	var account struct {
		ID      string
		Managed *bool
	}
	if !ok || json.Unmarshal([]byte(raw), &account) != nil || account.ID == "" || account.Managed == nil || *account.Managed {
		return ""
	}
	return fmt.Sprintf("%d:%x", port, sha256.Sum256([]byte(account.ID)))
}
func warpOwnsProxy(ctx context.Context, port uint16) bool {
	return warpProxyPID(ctx, port) > 0
}

func warpProxyPID(ctx context.Context, port uint16) int {
	raw, ok := nodeStatusCommand(ctx, "systemctl", "show", "--property=MainPID", "--value", "--", "warp-svc.service")
	pid, err := strconv.Atoi(strings.TrimSpace(raw))
	if ok && err == nil && pid > 0 && networkstatus.OwnsLoopbackTCP(ctx, port, pid) {
		return pid
	}
	return 0
}

func (a warpInstallRequest) verified(ctx context.Context, c *warpControl) bool {
	var route []string
	if a.Backend == "cloudflare_proxy" {
		path := warpCLIPath()
		if path == "" {
			return false
		}
		state, err := c.proxyState(ctx, path)
		if err != nil {
			// A CLI failure is not proof of an outage. Accept a data-plane check
			// only through the enrolled loopback port owned by warp-svc itself.
			if state.Mode != "" && (state.Mode != "proxy" || state.Port != a.Port) || !warpOwnsProxy(ctx, a.Port) {
				return false
			}
		} else if state.Status != "Connected" || state.Mode != "proxy" || state.Port != a.Port {
			return false
		}
		route = localSOCKS("127.0.0.1", a.Port)
	} else {
		if !managedWireGuard(a.Interface) {
			return false
		}
		route = []string{"--noproxy", "*", "--interface", "if!" + a.Interface}
	}
	trace, ok := warpTrace(ctx, warpEnvironment{run: nodeStatusCommand}, route)
	return ok && (trace == "on" || trace == "plus")
}

const warpInstallDir = "/var/lib/axottle-warp-install"

func lockWarpInstall() (*os.File, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("WARP installation requires root")
	}
	if err := os.Mkdir(warpInstallDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	st, err := os.Lstat(warpInstallDir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("invalid WARP installation state directory")
	}
	var meta unix.Stat_t
	if unix.Lstat(warpInstallDir, &meta) != nil || meta.Uid != 0 {
		return nil, errors.New("WARP installation state must belong to root")
	}
	f, err := os.OpenFile(filepath.Join(warpInstallDir, "lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("WARP installation is already in progress on this node")
	}
	return f, nil
}

// Persist ownership only after Cloudflare confirms the newly created device.
// A receipt for an earlier enrollment cannot authorize changing another one.
const pendingProxyPath = warpInstallDir + "/pending-proxy"

func markPendingProxy(key string) error {
	f, err := os.CreateTemp(warpInstallDir, ".registration-")
	if err != nil {
		return err
	}
	defer f.Close()
	defer os.Remove(f.Name())
	if _, err = f.WriteString(key); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), pendingProxyPath); err != nil {
		return err
	}
	dir, err := os.Open(warpInstallDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func clearPendingProxy() error {
	err := os.Remove(pendingProxyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
func installNativeWarp(ctx context.Context, c *warpControl, raw []byte) (warpInstallResult, error) {
	c, err := c.resolve(raw)
	if err != nil {
		return warpInstallResult{}, err
	}
	a, err := decodeWarpInstall(raw, c)
	if err != nil {
		return warpInstallResult{}, err
	}
	result := warpInstallResult{Backend: a.Backend, Interface: a.Interface, Port: a.Port, WithPsiphon: a.WithPsiphon, Command: "axottle-agent warp.install"}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	permitted := c.AllowInstall && !a.CheckOnly
	if permitted {
		f, e := lockWarpInstall()
		if e != nil {
			return result, e
		}
		defer f.Close()
	}
	if a.WithPsiphon {
		if e := ensurePsiphon(ctx, a, permitted); e != nil {
			return result, e
		}
	}
	if !a.verified(ctx, c) {
		if a.CheckOnly {
			return result, errors.New("WARP did not pass HTTPS verification on the requested exit")
		}
		if !permitted {
			return result, errors.New("WARP installation is disabled for this node registration")
		}
		if a.Backend == "native_wireguard" {
			if !managedWireGuard(a.Interface) {
				if e := provisionNativeWG(ctx, c); e != nil {
					return result, e
				}
			}
			if _, err = runSystemctl(ctx, "enable", "--", "wg-quick@"+a.Interface+".service"); err != nil {
				return result, err
			}
			payload, _ := json.Marshal(map[string]string{"backend": a.Backend, "interface": a.Interface})
			_, err = controlNativeWarp(ctx, c, productionTask{Kind: "warp.connect", Payload: payload})
		} else {
			err = ensureCloudflareProxy(ctx, c, a)
		}
		if err != nil {
			return result, err
		}

	}
	if permitted && a.Backend == "cloudflare_proxy" {
		if err = clearPendingProxy(); err != nil {
			return result, err
		}
	}
	result.Stdout = "WARP HTTPS verified"
	if a.WithPsiphon {
		result.Stdout += "; Psiphon HTTPS verified"
	}
	return result, nil
}
func checkFreeWarpPort(port uint16) error {
	bind, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		return fmt.Errorf("local WARP proxy port %d is unavailable", port)
	}
	return bind.Close()
}
func ensureCloudflareProxy(ctx context.Context, c *warpControl, a warpInstallRequest) error {
	path := warpCLIPath()
	if path == "" {
		if !c.AcceptTerms {
			return errors.New("initial WARP registration requires local CLI consent on this node")
		}
		if err := checkFreeWarpPort(a.Port); err != nil {
			return err
		}
		if err := installWarpPackage(ctx); err != nil {
			return err
		}
		path = warpCLIPath()
		if path == "" {
			return errors.New("installed package did not provide warp-cli")
		}
	}
	state, err := c.proxyState(ctx, path)
	if err != nil {
		// An existing enrollment can automatically reconnect in full-device mode
		// if the daemon starts. Only start a daemon without saved registrations,
		// OR when saved local settings explicitly confirm safe local proxy mode.
		safeProxyEnrollment := existingWarpSavedAsProxy()
		for _, name := range []string{"reg.json", "mdm.xml"} {
			if _, e := os.Lstat(filepath.Join("/var/lib/cloudflare-warp", name)); !errors.Is(e, os.ErrNotExist) {
				if name == "reg.json" && safeProxyEnrollment {
					break
				}
				active, ok := nodeStatusCommand(ctx, "systemctl", "show", "--property=ActiveState", "--value", "--", "warp-svc.service")
				if ok && strings.TrimSpace(active) == "active" {
					return fmt.Errorf("warp-svc работает, но локальный выход 127.0.0.1:%d не подтверждён: %w", a.Port, err)
				}
				return fmt.Errorf("не удалось подтвердить работу warp-svc и локального выхода 127.0.0.1:%d; перед запуском проверьте режим сохранённой регистрации: %w", a.Port, err)
			}
		}
		if _, ok := nodeStatusCommand(ctx, "systemctl", "enable", "--now", "warp-svc.service"); !ok {
			return errors.New("could not start warp-svc.service")
		}
		for i := 0; i < 20; i++ {
			state, err = c.proxyState(ctx, path)
			if err == nil {
				break
			}
			if !warpSleep(ctx, time.Second) {
				return ctx.Err()
			}
		}
		if err != nil {
			return err
		}
	}

	if state.Missing {
		if !c.AcceptTerms {
			return errors.New("initial WARP registration requires local CLI consent on this node")
		}
		if state.AlwaysOn {
			return errors.New("automatic full-device connection must be disabled before initial WARP registration")
		}
		for _, n := range []string{"reg.json", "mdm.xml"} {
			if _, e := os.Lstat(filepath.Join("/var/lib/cloudflare-warp", n)); !errors.Is(e, os.ErrNotExist) {
				return errors.New("existing WARP enrollment conflicts with the missing-registration response")
			}
		}
		if err = checkFreeWarpPort(a.Port); err != nil {
			return err
		}
		// Retry registration up to 3 times; fresh warp-svc startups sometimes fail the
		// first RPC before the daemon's network/D-Bus state settles.
		var key, lastOut string
		for attempt := 1; attempt <= 3; attempt++ {
			out, _ := c.cli(ctx, path, "registration", "new")
			if s := strings.TrimSpace(out); s != "" {
				lastOut = s
			}
			key = c.registrationKey(ctx, path, a.Port)
			if key != "" {
				break
			}
			if attempt == 2 {
				_, _ = nodeStatusCommand(ctx, "systemctl", "restart", "warp-svc.service")
			}
			if attempt < 3 && !warpSleep(ctx, 3*time.Second) {
				return ctx.Err()
			}
		}
		if key == "" {
			if strings.Contains(strings.ToLower(lastOut), "failed to communicate with the warp api") {
				return errors.New("warp-cli registration new failed: Error: Failed to communicate with the WARP API (api.cloudflareclient.com недоступен с этой ноды)")
			}
			if lastOut != "" {
				if len(lastOut) > 220 {
					lastOut = lastOut[:220]
				}
				return fmt.Errorf("Cloudflare did not confirm the new device registration: %s", lastOut)
			}
			return errors.New("Cloudflare did not confirm the new device registration")
		}
		if err = markPendingProxy(key); err != nil {
			return err
		}
		state, err = c.proxyState(ctx, path)
		if err != nil {
			return err
		}
	}
	if state.Mode != "proxy" || state.Port != a.Port {
		key := c.registrationKey(ctx, path, a.Port)
		receipt, readErr := privateNativeFile(pendingProxyPath)
		if readErr != nil || key == "" || string(receipt) != key || state.Status != "Disconnected" || state.AlwaysOn {
			return errors.New("existing WARP mode or proxy port differs from the enrolled local proxy")
		}
		if _, ok := c.cli(ctx, path, "mode", "proxy"); !ok {
			return errors.New("could not set local WARP proxy mode")
		}
		if _, ok := c.cli(ctx, path, "proxy", "port", strconv.Itoa(int(a.Port))); !ok {
			return errors.New("could not set local WARP proxy port")
		}
	}
	state, err = c.proxyState(ctx, path)
	if err != nil || state.Mode != "proxy" || state.Port != a.Port {
		return errors.New("effective local WARP proxy mode and port are unconfirmed")
	}
	if err = clearPendingProxy(); err != nil {
		return err
	}
	if state.Status != "Connected" && state.Status != "Connecting" {
		if _, ok := c.cli(ctx, path, "connect"); !ok {
			return errors.New("warp-cli could not connect the local proxy")
		}
	}
	for i := 0; i < 25; i++ {
		if a.verified(ctx, c) {
			return nil
		}
		if !warpSleep(ctx, time.Second) {
			return ctx.Err()
		}
	}
	return errors.New("WARP proxy did not pass an HTTPS trace after connecting")
}
func existingWarpSavedAsProxy() bool {
	if _, err := os.Lstat("/var/lib/cloudflare-warp/mdm.xml"); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	for _, p := range []string{"/var/lib/cloudflare-warp/settings.json", "/var/lib/cloudflare-warp/consumer-settings.json"} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var doc map[string]any
		if json.Unmarshal(data, &doc) != nil {
			continue
		}
		if mode, ok := doc["operation_mode"].(string); ok && strings.EqualFold(mode, "proxy") {
			return true
		}
		if nested, ok := doc["mode"].(map[string]any); ok {
			if _, isProxy := nested["warp_proxy"]; isProxy {
				return true
			}
		}
	}
	return false
}

func warpSleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
