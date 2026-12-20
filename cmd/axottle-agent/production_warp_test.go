package main

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestNativeWarpStatus(t *testing.T) {
	o, e := decodeWarpOptions([]byte(`{"inspect_only":true}`))
	if e != nil {
		t.Fatal(e)
	}
	var routes [][]string
	env := warpEnvironment{regular: func(p string) bool { return p == "/etc/wireguard/warp.conf" || p == "/usr/bin/warp-cli" }, link: func(string) bool { return true },
		run: func(_ context.Context, program string, args ...string) (string, bool) {
			switch program {
			case "systemctl":
				return "loaded\n", true
			case "curl":
				routes = append(routes, slices.Clone(args))
				if slices.Contains(args, "if!warp") {
					return "warp=plus\n", true
				}
				return "warp=off\n", true
			}
			t.Fatal("unexpected command", program)
			return "", false
		}}
	r, e := inspectWarp(t.Context(), o, env)
	if e != nil || r.Backend != "native_wireguard" || !r.Installed || !r.Psiphon.Installed || r.Psiphon.Connected || len(routes) != 0 {
		t.Fatal(r, e, routes)
	}
	o.InspectOnly = false
	r, e = inspectWarp(t.Context(), o, env)
	if e != nil || r.Status != "connected" || !r.Psiphon.Connected || len(routes) != 2 || !slices.Contains(routes[0], "127.0.0.1:1080") || !slices.Contains(routes[1], "if!warp") {
		t.Fatal(r, e, routes)
	}
	env.link = func(string) bool { return false }
	r, e = inspectWarp(t.Context(), o, env)
	if e != nil || r.Status != "disconnected" {
		t.Fatal(r, e)
	}
}
func TestNativeWarpProxyWithoutTrace(t *testing.T) {
	o, _ := decodeWarpOptions([]byte(`{}`))
	env := warpEnvironment{regular: func(s string) bool { return strings.HasSuffix(s, "/warp-cli") }, run: func(_ context.Context, cmd string, args ...string) (string, bool) {
		if strings.HasSuffix(cmd, "/warp-cli") {
			if !slices.Equal(args, []string{"status"}) {
				t.Fatal(args)
			}
			return "Status update: Connected\nsecret info\n", true
		}
		if cmd == "curl" && !slices.Contains(args, "127.0.0.1:40000") {
			t.Fatal(args)
		}
		return "", false
	}}
	r, e := inspectWarp(t.Context(), o, env)
	if e != nil || r.Status != "unverified" || r.Output != "" || r.Psiphon.Installed {
		t.Fatal(r, e)
	}
	for _, bad := range []string{`{"interface":"../x"}`, `{"psiphon_host":"8.8.8.8"}`, `{"backend":"unknown"}`, `{"proxy_port":0}`, `{"url":"https://other.invalid"}`} {
		if _, e := decodeWarpOptions([]byte(bad)); e == nil {
			t.Fatal(bad)
		}
	}
}
