package main

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRecoverStaleWarp(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for _, tc := range []string{"stalled", "inactive", "unmanaged", "healthy", "temporary", "revived", "unknown", "two-peers", "blocked", "stopped", "no-state"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			p := nativePolicy{agentID: "test", nodeServices: true, WarpControl: &warpControl{Backend: "auto"}}
			w := newWarpRecovery(p, dir)
			p.warpRecovery = w
			w.managed = func(s string) bool { return s == "warp" }
			var sets, shows, curls int
			w.run = func(ctx context.Context, cmd string, args ...string) (string, bool) {
				switch cmd {
				case "systemctl":
					if !slices.Equal(args, []string{"is-active", "--", "wg-quick@warp.service"}) {
						t.Fatal(args)
					}
					if tc == "inactive" || tc == "stopped" && shows == 2 {
						return "inactive", false
					}
					return "active", true
				case "wg":
					if slices.Equal(args, []string{"set", "warp", "listen-port", "0"}) {
						sets++
						return "", tc != "blocked"
					}
					if !slices.Equal(args, []string{"show", "warp", "latest-handshakes"}) {
						t.Fatal(args)
					}
					shows++
					if tc == "unknown" {
						return "", false
					}
					if tc == "two-peers" {
						return "one 0\ntwo 0", true
					}
					if tc == "healthy" || tc == "revived" && shows == 3 {
						return "peer " + strconv.FormatInt(now.Unix(), 10), true
					}
					return "peer 0", true
				case "curl":
					curls++
					if !slices.Contains(args, "if!warp") {
						t.Fatal("unbound traffic")
					}
					if sets > 0 || tc == "temporary" && curls == 2 {
						return "warp=on\n", true
					}
					return "", false
				}
				t.Fatal(cmd)
				return "", false
			}
			tctx := t.Context()
			if !w.state.Enabled {
				t.Fatal("missing recovery default")
			}
			w.proxy = nil
			if tc == "unmanaged" {
				w.managed = func(string) bool { return false }
			}
			if tc == "no-state" {
				w.path = dir + "/missing/file"
			}
			w.check(tctx, now)
			if sets != 0 {
				t.Fatal("one miss triggered recovery")
			}
			w.check(tctx, now.Add(time.Minute))
			if tc != "stalled" && tc != "blocked" {
				if sets != 0 {
					t.Fatalf("unexpected refresh for %s", tc)
				}
				return
			}
			if sets != 1 || w.state.LastAttempt == nil || (w.state.LastSuccess != nil) != (tc == "stalled") {
				t.Fatalf("wrong result %d %+v", sets, w.state)
			}
			reload := newWarpRecovery(p, dir)
			reload.managed = w.managed
			reload.run = w.run
			reload.check(tctx, now.Add(2*time.Minute))
			reload.check(tctx, now.Add(3*time.Minute))
			if !reload.state.Enabled || reload.state.LastAttempt == nil || sets != 1 {
				t.Fatal("restart lost cooldown")
			}
			var r = warpReport{Interface: "warp", Installed: true, Backend: "native_wireguard"}
			reload.report(tctx, &r)
			b, _ := json.Marshal(r)
			if r.Recovery == nil || !r.Recovery.Enabled || strings.Contains(string(b), "test") {
				t.Fatal("public recovery report")
			}
			p.agentID = "other"
			if newWarpRecovery(p, dir).state.Enabled {
				t.Fatal("carried permission across reenrollment")
			}
			if _, err := reload.configure(tctx, []byte(`{"enabled":false}`)); err != nil {
				t.Fatal(err)
			}
			if newWarpRecovery(p, dir).state.Enabled {
				t.Fatal("lost manual disable after restart")
			}
			reload.check(tctx, now.Add(time.Hour))
			reload.check(tctx, now.Add(2*time.Hour))
			if sets != 1 {
				t.Fatal("disabled recovery changed socket")
			}
		})
	}
}

func TestWarpRecoveryBoundToPolicy(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []nativePolicy{{}, {WarpControl: &warpControl{Backend: "auto"}}, {agentID: "node", nodeServices: true, WarpControl: &warpControl{Backend: "cloudflare_proxy", Interface: "wrong"}}, {agentID: "node", nodeServices: true, WarpControl: &warpControl{Backend: "native_wireguard", Interface: "../x"}}} {
		if newWarpRecovery(p, dir) != nil {
			t.Fatal("ambiguous registration")
		}
		if r := executeProductionTask(t.Context(), productionTask{Kind: "warp.recovery.set", Payload: json.RawMessage(`{"enabled":true}`)}, p); r.Status != "failed" {
			t.Fatal("unprivileged task")
		}
	}
	w := newWarpRecovery(nativePolicy{nodeServices: true, agentID: "node", WarpControl: &warpControl{Backend: "auto"}}, dir)
	w.managed = func(string) bool { return false }
	w.proxy = nil
	for _, input := range []string{`{"enabled":true}`, `{}`, `{"enabled":null}`, `{"enabled":false,"interface":"other"}`} {
		if _, e := w.configure(t.Context(), []byte(input)); e == nil {
			t.Fatal(input)
		}
	}
	if _, err := os.Stat(w.path); !os.IsNotExist(err) {
		t.Fatal("unexpected state")
	}
}

func TestCloudflareProxyRecovery(t *testing.T) {
	for _, tc := range []string{"stalled", "wrong-mode", "wrong-port", "missing-registration", "manual-stop", "stopped-during-check", "healthy", "temporary", "upstream", "recovered", "wrong-route"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			ctx := t.Context()
			now := time.Now().UTC()
			p := nativePolicy{agentID: "ag_demo", nodeServices: true, WarpControl: &warpControl{Backend: "cloudflare_proxy"}}
			w := newWarpRecovery(p, dir)
			p.warpRecovery = w
			var checks, via, repair int
			w.proxy = func(ctx context.Context) (uint16, bool, int) {
				checks++
				s := proxyState{Mode: "proxy", Status: "Connected", Port: 40000}
				switch tc {
				case "wrong-mode":
					s.Mode = "warp"
				case "missing-registration":
					s.Missing = true
				case "wrong-port":
					s.Port++
				case "manual-stop":
					s.Status = "Disconnected"
				case "stopped-during-check":
					if checks >= 3 {
						s.Status = "Disconnected"
					}
				}
				port, connected := proxyRecoveryPort(0, s)
				return port, connected, 0
			}
			w.run = func(ctx context.Context, cmd string, args ...string) (string, bool) {
				switch cmd {
				case "curl":
					if slices.Contains(args, "--socks5-hostname") {
						via++
						if !slices.Contains(args, "127.0.0.1:40000") {
							t.Fatal("wrong proxy")
						}
						if repair != 0 || tc == "healthy" || tc == "temporary" && via == 2 || tc == "recovered" && via == 3 {
							return "warp=plus\n", true
						}
						return "", false
					}
					if !slices.Contains(args, "*") {
						t.Fatal("missing direct check")
					}
					if tc == "wrong-route" {
						return "warp=on", true
					}
					return "warp=off", tc != "upstream"
				case "systemctl":
					if !slices.Equal(args, []string{"try-restart", "--", "warp-svc.service"}) {
						t.Fatal(args)
					}
					repair++
					return "", true
				}
				t.Fatal(cmd)
				return "", false
			}
			w.check(ctx, now)
			if repair != 0 {
				t.Fatal("one miss triggered restart")
			}
			w.check(ctx, now.Add(time.Minute))
			if tc != "stalled" {
				if repair != 0 {
					t.Fatal("unsuitable proxy restarted")
				}
				return
			}
			if repair != 1 || w.state.LastSuccess == nil || w.state.LastAttempt == nil {
				t.Fatal("restart or confirmation missing")
			}
			w.check(ctx, now.Add(4*time.Minute))
			if repair != 1 || via != 4 {
				t.Fatal("cooldown")
			}
			r := warpReport{Backend: "cloudflare_proxy", Installed: true, proxyPort: 40001}
			w.report(ctx, &r)
			if r.Recovery != nil {
				t.Fatal("another port received control")
			}
			r.proxyPort = 40000
			w.report(ctx, &r)
			if r.Recovery == nil || !r.Recovery.Enabled || r.Recovery.Monitoring == nil || !*r.Recovery.Monitoring {
				t.Fatal("missing proxy report")
			}
			for _, enabled := range []bool{false, true} {
				args, _ := json.Marshal(map[string]bool{"enabled": enabled})
				if result := executeProductionTask(ctx, productionTask{Kind: "warp.recovery.set", Payload: args}, p); result.Status != "succeeded" || newWarpRecovery(p, dir).state.Enabled != enabled {
					t.Fatal("lost preference")
				}
			}
		})
	}
}

func TestOwnedProxyWithLegacySettings(t *testing.T) {
	for _, tc := range []struct {
		state  proxyState
		owned  bool
		cli    string
		port   uint16
		active bool
	}{
		{proxyState{}, true, "Connected", 40000, true},
		{proxyState{}, false, "Connected", 0, false},
		{proxyState{}, true, "Disconnected", 40000, false},
		{proxyState{}, true, "", 40000, false},
		{proxyState{Mode: "warp"}, true, "Connected", 0, false},
		{proxyState{Mode: "proxy", Port: 40001}, true, "Connected", 0, false},
	} {
		port, active, pid := ownedRecoveryProxy(0, tc.state, func(p uint16) int {
			if p == 40000 && tc.owned {
				return 21
			}
			return 0
		}, func() string { return tc.cli })
		if (pid > 0) != (tc.cli == "" && tc.owned) {
			t.Fatal("incorrect unconfirmed process")
		}
		if port != tc.port || active != tc.active {
			t.Fatalf("unexpected recovery authorization %#v", tc)
		}
	}
}

func TestWarpDefaultFailsClosedForCorruptReceipt(t *testing.T) {
	dir := t.TempDir()
	p := nativePolicy{agentID: "ag_x", nodeServices: true, WarpControl: &warpControl{Backend: "auto"}}
	w := newWarpRecovery(p, dir)
	if err := os.WriteFile(w.path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if newWarpRecovery(p, dir).state.Enabled {
		t.Fatal("corrupt preference enabled recovery")
	}
}

func TestLegacyProxyRecoveryRequiresConfirmedProcess(t *testing.T) {
	ctx := t.Context()
	w := newWarpRecovery(nativePolicy{nodeServices: true, agentID: "demo", WarpControl: &warpControl{Backend: "cloudflare_proxy"}}, t.TempDir())
	pid := 345
	replaceDuringTrace := false
	w.proxy = func(ctx context.Context) (uint16, bool, int) { return 40000, false, pid }
	online := false
	repairs := 0
	w.run = func(ctx context.Context, cmd string, args ...string) (string, bool) {
		switch cmd {
		case "curl":
			if slices.Contains(args, "*") {
				return "warp=off", true
			}
			if !slices.Contains(args, "127.0.0.1:40000") {
				t.Fatal("unbound trace")
			}
			if replaceDuringTrace {
				pid++
			}
			return "warp=on", online
		case "systemctl":
			if !slices.Equal(args, []string{"try-restart", "--", "warp-svc.service"}) {
				t.Fatal(args)
			}
			repairs++
			online = true
			return "", true
		default:
			t.Fatal(cmd)
		}
		return "", false
	}
	now := time.Now().UTC()
	tick := func() { now = now.Add(time.Minute); w.check(ctx, now) }
	active := func() bool {
		r := warpReport{Installed: true, Backend: "cloudflare_proxy", proxyPort: 40000}
		w.report(ctx, &r)
		return r.Recovery != nil && r.Recovery.Monitoring != nil && *r.Recovery.Monitoring
	}
	tick()
	tick()
	if repairs != 0 || active() {
		t.Fatal("CLI failure alone authorized repair")
	}
	online = true
	replaceDuringTrace = true
	if active() {
		t.Fatal("process changed during trace")
	}
	replaceDuringTrace = false
	if !active() {
		t.Fatal("owned healthy proxy not monitored")
	}
	online = false
	tick()
	pid++
	tick()
	tick()
	if active() || repairs != 0 {
		t.Fatal("new process inherited authorization")
	}
	online = true
	tick()
	if !active() {
		t.Fatal("expected healthy observation")
	}
	online = false
	tick()
	pid = 0
	tick()
	if repairs != 0 || active() {
		t.Fatal("manual stop")
	}
	pid = 777
	online = true
	tick()
	online = false
	tick()
	if repairs != 0 {
		t.Fatal("premature restart")
	}
	tick()
	if repairs != 1 || w.state.LastSuccess == nil {
		t.Fatal("stale verified proxy did not recover")
	}
}
