package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type warpOptions struct {
	Backend     string `json:"backend"`
	Interface   string `json:"interface"`
	InspectOnly bool   `json:"inspect_only"`
	ProxyPort   uint16 `json:"proxy_port"`
	PsiphonHost string `json:"psiphon_host"`
	PsiphonPort uint16 `json:"psiphon_port"`
}

type psiphonStatus struct {
	Installed bool   `json:"installed"`
	Connected bool   `json:"connected"`
	Service   string `json:"service,omitempty"`
	Host      string `json:"host,omitempty"`
	Port      uint16 `json:"port,omitempty"`
}

type warpReport struct {
	proxyPort uint16
	Recovery  *warpRecoveryStatus `json:"recovery,omitempty"`
	Installed bool                `json:"installed"`
	Backend   string              `json:"backend"`
	Interface string              `json:"interface,omitempty"`
	Status    string              `json:"status,omitempty"`
	Human     string              `json:"human,omitempty"`
	Output    string              `json:"output,omitempty"`
	Psiphon   psiphonStatus       `json:"psiphon"`
}

// Programs are fixed by the caller. The only variable network target is an
// explicitly loopback SOCKS endpoint. Never forward a raw CLI status to the API.
type warpEnvironment struct {
	regular func(string) bool
	run     func(context.Context, string, ...string) (string, bool)
	link    func(string) bool
}

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func decodeWarpOptions(raw json.RawMessage) (warpOptions, error) {
	o := warpOptions{Interface: "warp", ProxyPort: 40000, PsiphonPort: 1080, PsiphonHost: "127.0.0.1"}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || dec.Decode(&o) != nil || !interfaceName.MatchString(o.Interface) || strings.HasPrefix(o.Interface, "-") || slices.Contains([]string{".", "..", "all", "default", "lo"}, o.Interface) ||
		!slices.Contains([]string{"", "auto", "cloudflare_proxy", "native_wireguard"}, o.Backend) || o.ProxyPort == 0 || o.PsiphonPort == 0 {
		return o, errors.New("invalid WARP status parameters")
	}
	host, err := netip.ParseAddr(o.PsiphonHost)
	if err != nil || !host.IsLoopback() || host.Zone() != "" {
		return o, errors.New("Psiphon status requires a local SOCKS endpoint")
	}
	return o, nil
}

func nodeStatusCommand(ctx context.Context, program string, args ...string) (string, bool) {
	return boundedNodeOutput(ctx, 32<<10, program, args...)
}

func boundedNodeOutput(ctx context.Context, limit int, program string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = time.Second
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return "", false
	}
	out, readErr := io.ReadAll(io.LimitReader(pipe, int64(limit)+1))
	if len(out) > limit || readErr != nil {
		_ = cmd.Process.Kill()
	}
	err = cmd.Wait()
	if err != nil || readErr != nil || len(out) > limit {
		return "", false
	}
	return string(out), true
}

func productionWarp(ctx context.Context, raw json.RawMessage) (warpReport, error) {
	o, e := decodeWarpOptions(raw)
	if e != nil {
		return warpReport{}, e
	}
	env := warpEnvironment{
		regular: func(p string) bool { i, e := os.Stat(p); return e == nil && i.Mode().IsRegular() },
		run:     nodeStatusCommand,
		link:    func(name string) bool { i, e := net.InterfaceByName(name); return e == nil && i.Flags&net.FlagUp != 0 },
	}
	return inspectWarp(ctx, o, env)
}

func warpTrace(ctx context.Context, env warpEnvironment, route []string) (string, bool) {
	args := []string{"-q", "--silent", "--fail", "--proto", "=https", "--connect-timeout", "2", "--max-time", "4", "--max-filesize", "8192"}
	args = append(args, route...)
	args = append(args, "https://www.cloudflare.com/cdn-cgi/trace")
	out, ok := env.run(ctx, "curl", args...)
	if !ok {
		return "", false
	}
	for line := range strings.SplitSeq(out, "\n") {
		v, found := strings.CutPrefix(strings.TrimSpace(line), "warp=")
		if found && slices.Contains([]string{"on", "plus", "off"}, v) {
			return v, true
		}
	}
	return "", false
}

func localSOCKS(host string, port uint16) []string {
	return []string{"--noproxy", "", "--socks5-hostname", net.JoinHostPort(host, strconv.Itoa(int(port)))}
}

func inspectWarp(ctx context.Context, o warpOptions, env warpEnvironment) (warpReport, error) {
	wg := env.regular(filepath.Join("/etc/wireguard", o.Interface+".conf"))
	cli := ""
	for _, p := range []string{"/usr/bin/warp-cli", "/usr/local/bin/warp-cli", "/bin/warp-cli"} {
		if env.regular(p) {
			cli = p
			break
		}
	}
	backend := o.Backend
	if backend == "" || backend == "auto" {
		backend = "cloudflare_proxy"
		if wg {
			backend = "native_wireguard"
		}
	}
	r := warpReport{Backend: backend, Interface: o.Interface, Installed: cli != "", proxyPort: o.ProxyPort}
	if backend == "native_wireguard" {
		r.Installed = wg
	}
	load, ok := env.run(ctx, "systemctl", "show", "--property=LoadState", "--value", "--", "axottle-psiphon.service")
	if ok && strings.TrimSpace(load) == "loaded" {
		r.Psiphon = psiphonStatus{Installed: true, Service: "axottle-psiphon.service", Host: o.PsiphonHost, Port: o.PsiphonPort}
		if !o.InspectOnly {
			_, r.Psiphon.Connected = warpTrace(ctx, env, localSOCKS(o.PsiphonHost, o.PsiphonPort))
		}
	}
	if o.InspectOnly {
		return r, nil
	}
	if !r.Installed {
		r.Status, r.Human = "not_installed", "Не установлен"
		return r, nil
	}
	if backend == "native_wireguard" && !env.link(o.Interface) {
		r.Status, r.Human = "disconnected", "Disconnected"
		return r, nil
	}
	route := localSOCKS("127.0.0.1", o.ProxyPort)
	if backend == "native_wireguard" {
		route = []string{"--noproxy", "*", "--interface", "if!" + o.Interface}
	}
	if trace, ok := warpTrace(ctx, env, route); ok && (trace == "on" || trace == "plus") {
		r.Status, r.Human, r.Output = "connected", "Connected", "warp="+trace
		return r, nil
	}
	r.Status, r.Human = "unverified", "Выход через WARP не подтверждён"
	if backend == "cloudflare_proxy" {
		status, ok := env.run(ctx, cli, "status")
		if ok {
			for l := range strings.SplitSeq(status, "\n") {
				v, found := strings.CutPrefix(strings.TrimSpace(l), "Status update: ")
				if !found {
					continue
				}
				switch v {
				case "Disconnected", "Connecting", "Disconnecting":
					r.Status, r.Human = strings.ToLower(v), v
				}
			}
		}
	}
	return r, nil
}
