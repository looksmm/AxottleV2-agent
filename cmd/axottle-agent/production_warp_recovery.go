package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A healthy wg-quick unit can keep sending UDP after the peer stops replying.
// Only touch the ephemeral socket on a managed interface.
const (
	warpStale    = 3 * time.Minute
	warpCooldown = 10 * time.Minute
)

type warpRecoveryStatus struct {
	Enabled     bool       `json:"enabled"`
	Monitoring  *bool      `json:"monitoring,omitempty"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
}

type warpRecoveryState struct {
	Agent     string `json:"agent"`
	Interface string `json:"interface"`
	warpRecoveryStatus
}

type warpRecovery struct {
	mu          sync.Mutex
	state       warpRecoveryState
	path        string
	run         func(context.Context, string, ...string) (string, bool)
	managed     func(string) bool
	proxy       func(context.Context) (uint16, bool, int)
	verifiedPID int
	failed      string
}

func newWarpRecovery(p nativePolicy, dir string) *warpRecovery {
	c := p.WarpControl
	if !p.nodeServices || p.agentID == "" || c == nil {
		return nil
	}
	name := c.Interface
	if c.Backend == "auto" {
		name = "warp"
	}
	if c.validate() != nil {
		return nil
	}
	w := &warpRecovery{
		state: warpRecoveryState{Agent: p.agentID, Interface: name},
		path:  filepath.Join(dir, "warp-recovery.json"), run: nodeStatusCommand, managed: dynamicWarp,
	}
	if c.Backend == "cloudflare_proxy" {
		w.managed = func(string) bool { return false }
	}
	if c.Backend != "native_wireguard" {
		w.proxy = c.recoveryProxy
	}
	var saved warpRecoveryState
	if raw, err := privateNativeFile(w.path); errors.Is(err, os.ErrNotExist) {
		// Only absence means default. Invalid or foreign state fails closed.
		w.state.Enabled = true
	} else if err == nil && json.Unmarshal(raw, &saved) == nil && saved.Agent == p.agentID && saved.Interface == name {
		w.state = saved
	}
	return w
}

// Only the enrolled, consumer loopback proxy is eligible. A stopped service,
// another port, full-device mode and centrally managed clients are off limits.
func (c warpControl) recoveryProxy(ctx context.Context) (uint16, bool, int) {
	path := warpCLIPath()
	if path == "" {
		return 0, false, 0
	}
	if c.Backend == "auto" {
		if _, err := os.Lstat("/etc/wireguard/warp.conf"); !errors.Is(err, os.ErrNotExist) {
			return 0, false, 0
		}
	}
	if _, err := os.Lstat("/var/lib/cloudflare-warp/mdm.xml"); !errors.Is(err, os.ErrNotExist) {
		return 0, false, 0
	}
	state, err := c.proxyState(ctx, path)
	if err == nil {
		port, active := proxyRecoveryPort(c.ProxyPort, state)
		return port, active, 0
	}
	// Older CLI versions cannot always serialize effective settings. Use
	// the same strictly owned loopback listener as the install verifier.
	return ownedRecoveryProxy(c.ProxyPort, state, func(port uint16) int { return warpProxyPID(ctx, port) }, func() string {
		if value := cliState(ctx, path, c.AcceptTerms); value != "" {
			return value
		}
		// Some versions provide machine-readable status without settings.
		var details struct{ Status string }
		if raw, ok := c.cli(ctx, path, "--json", "status"); ok && json.Unmarshal([]byte(raw), &details) == nil {
			return details.Status
		}
		return ""
	})
}

func ownedRecoveryProxy(port uint16, state proxyState, owner func(uint16) int, status func() string) (uint16, bool, int) {
	if port == 0 {
		port = 40000
	}
	if state.Missing || (state.Mode != "" && state.Mode != "proxy") || (state.Port != 0 && state.Port != port) {
		return 0, false, 0
	}
	pid := owner(port)
	if pid <= 0 {
		return 0, false, 0
	}
	switch status() {
	case "Connected":
		return port, true, 0
	case "Disconnected", "Connecting", "Disconnecting":
		return port, false, 0
	default:
		return port, false, pid
	}
}

func proxyRecoveryPort(port uint16, state proxyState) (uint16, bool) {
	if port == 0 {
		port = 40000
	}
	if state.Missing || state.Mode != "proxy" || state.Port != port {
		return 0, false
	}
	return port, state.Status == "Connected"
}

// A CLI with no status needs a successful bound trace from this exact service
// process. Never persist proof across restarts or carry it across a stop.
func (w *warpRecovery) proxyStatus(ctx context.Context) (uint16, bool) {
	if w.proxy == nil {
		return 0, false
	}
	port, connected, unknownPID := w.proxy(ctx)
	if unknownPID <= 0 || port == 0 || !w.state.Enabled {
		w.verifiedPID = 0
		return port, connected
	}
	if unknownPID != w.verifiedPID {
		w.verifiedPID = 0
		w.failed = ""
		v, ok := warpTrace(ctx, warpEnvironment{run: w.run}, localSOCKS("127.0.0.1", port))
		if ok && (v == "on" || v == "plus") {
			// Check both sides of the request. A replaced service has to
			// complete a fresh trace before its first repair.
			if current, _, pid := w.proxy(ctx); current == port && pid == unknownPID {
				w.verifiedPID = unknownPID
			}
		}
	}
	return port, w.verifiedPID == unknownPID
}

// A configured local port may be necessary for a firewall rule or another peer.
func dynamicWarp(name string) bool {
	raw, ok := managedWireGuardConfig(name)
	if !ok {
		return false
	}
	for line := range strings.SplitSeq(raw, "\n") {
		key, _, found := strings.Cut(line, "=")
		if found && strings.EqualFold(strings.TrimSpace(key), "ListenPort") {
			return false
		}
	}
	return true
}

func (w *warpRecovery) save(s warpRecoveryState) error {
	if err := persistServiceReceipt(filepath.Dir(w.path), w.path, s); err != nil {
		return errors.New("не удалось сохранить настройку восстановления WARP")
	}
	w.state = s
	return nil
}

func (w *warpRecovery) configure(ctx context.Context, raw []byte) (warpRecoveryStatus, error) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if w == nil || strictTask(raw, &req) != nil || req.Enabled == nil {
		return warpRecoveryStatus{}, errors.New("управление восстановлением WARP недоступно")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.state
	if *req.Enabled && !w.managed(s.Interface) {
		if port, _ := w.proxyStatus(ctx); port == 0 {
			return warpRecoveryStatus{}, errors.New("нужен управляемый WireGuard с автоматическим портом или локальный Cloudflare Proxy")
		}
	}
	s.Enabled = *req.Enabled
	if err := w.save(s); err != nil {
		return warpRecoveryStatus{}, err
	}
	w.failed = ""
	w.verifiedPID = 0
	return s.warpRecoveryStatus, nil
}

func (w *warpRecovery) report(ctx context.Context, r *warpReport) {
	if w == nil || !r.Installed {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	status := w.state.warpRecoveryStatus
	switch r.Backend {
	case "native_wireguard":
		if r.Interface != w.state.Interface || !w.managed(r.Interface) {
			return
		}
	case "cloudflare_proxy":
		p, connected := w.proxyStatus(ctx)
		if p == 0 || p != r.proxyPort {
			return
		}
		active := connected && status.Enabled
		status.Monitoring = &active
	default:
		return
	}
	r.Recovery = &status
}

func (w *warpRecovery) start(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			w.check(ctx, now.UTC())
		}
	}
}

// Accept exactly one peer, never forward its key. Unknown state is not a
// failure signal. A never-established peer has a handshake timestamp of 0.
func staleWarp(ctx context.Context, env warpEnvironment, name string, now time.Time) bool {
	active, ok := env.run(ctx, "systemctl", "is-active", "--", "wg-quick@"+name+".service")
	if !ok || strings.TrimSpace(active) != "active" {
		return false
	}
	data, ok := env.run(ctx, "wg", "show", name, "latest-handshakes")
	fields := strings.Fields(data)
	if !ok || len(fields) != 2 {
		return false
	}
	ts, err := strconv.ParseInt(fields[1], 10, 64)
	return err == nil && ts >= 0 && now.Sub(time.Unix(ts, 0)) >= warpStale
}

func verifiedWarp(ctx context.Context, env warpEnvironment, name string) bool {
	v, ok := warpTrace(ctx, env, []string{"--noproxy", "*", "--interface", "if!" + name})
	return ok && (v == "on" || v == "plus")
}

func (w *warpRecovery) check(ctx context.Context, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.state
	prior := w.failed
	w.failed = ""
	if !s.Enabled || (s.LastAttempt != nil && now.Sub(*s.LastAttempt) < warpCooldown) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	env := warpEnvironment{run: w.run}
	verify := func() bool { return verifiedWarp(ctx, env, s.Interface) }
	repair := func() bool { _, ok := w.run(ctx, "wg", "set", s.Interface, "listen-port", "0"); return ok }
	if w.managed(s.Interface) {
		if !staleWarp(ctx, env, s.Interface, now) || verify() || ctx.Err() != nil {
			return
		}
		if prior != "wg" {
			w.failed = "wg"
			return
		}
		// A handshake can arrive during the HTTPS check.
		if !w.managed(s.Interface) || !staleWarp(ctx, env, s.Interface, now) {
			return
		}
	} else {
		port, connected := w.proxyStatus(ctx)
		if port == 0 || !connected {
			return
		}
		verify = func() bool {
			v, ok := warpTrace(ctx, env, localSOCKS("127.0.0.1", port))
			return ok && (v == "on" || v == "plus")
		}
		if verify() || ctx.Err() != nil {
			return
		}
		key := "proxy:" + strconv.Itoa(int(port)) + ":" + strconv.Itoa(w.verifiedPID)
		if prior != key {
			w.failed = key
			return
		}
		// A general outage or failed diagnostic endpoint is not a proxy fault.
		if v, ok := warpTrace(ctx, env, []string{"--noproxy", "*"}); !ok || v != "off" {
			return
		}
		pid := w.verifiedPID
		if p, stillConnected := w.proxyStatus(ctx); !stillConnected || p != port || w.verifiedPID != pid || verify() {
			return
		}
		repair = func() bool {
			w.verifiedPID = 0
			_, ok := w.run(ctx, "systemctl", "try-restart", "--", "warp-svc.service")
			return ok
		}
	}
	if ctx.Err() != nil {
		return
	}
	s.LastAttempt = &now
	if err := w.save(s); err != nil {
		log.Print("WARP recovery: cannot persist cooldown")
		return
	}
	if !repair() {
		log.Print("WARP recovery: local repair failed")
		return
	}
	for i := 0; i < 3 && ctx.Err() == nil; i++ {
		if verify() {
			s.LastSuccess = &now
			if err := w.save(s); err != nil {
				log.Print("WARP recovery: cannot persist confirmation")
			}
			log.Print("WARP recovery: tunnel verified")
			return
		}
		if i < 2 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
	log.Print("WARP recovery: tunnel still unverified after local repair")
}
