package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/looksmm/AxottleV2-sdk/version"
)

// The installed unit invokes "axottle-agent run". The existing node credential
// stays in its protected file. Local policy binds this binary to exactly one
// enrollment and specifies which local services it may change.
type nativeEnrollment struct {
	SourcePanel      string `json:"source_panel,omitempty"`
	Role             string `json:"role"`
	ConnectionID     string `json:"remnawave_connection_id"`
	AgentID          string `json:"agent_id"`
	NodeID           string `json:"node_id"`
	Token            string `json:"auth_token"`
	HeartbeatSeconds int    `json:"heartbeat_period_seconds"`
	MetricsSeconds   int    `json:"metrics_period_seconds"`
}
type nativeRunPolicy struct {
	ConnectionID     string `json:"remnawave_connection_id,omitempty"`
	NodeID           string `json:"node_id"`
	AgentID          string `json:"agent_id"`
	ReportNodeHealth bool   `json:"report_node_health"`
	nativePolicy
}

func privateNativeFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("expected an absolute path")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return nil, e
	}
	owner, ok := i.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() || !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 || i.Size() > 16384 {
		return nil, errors.New("expected a private, owner-only registration file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil || len(raw) > 16384 {
		return nil, errors.New("could not read local registration")
	}
	return raw, nil
}
func parseNativeRegistration(statePath, policyPath string) (nativeEnrollment, nativeRunPolicy, error) {
	var s nativeEnrollment
	var p nativeRunPolicy
	raw, e := privateNativeFile(statePath)
	if e != nil {
		return s, p, fmt.Errorf("read native enrollment: %w", e)
	}
	if json.Unmarshal(raw, &s) != nil || !nativeTaskID.MatchString(s.AgentID) || !validNativeToken(s.Token) {
		return s, p, errors.New("invalid native enrollment")
	}
	switch s.Role {
	case "", "node":
		if !nativeTaskID.MatchString(s.NodeID) || s.ConnectionID != "" {
			return s, p, errors.New("invalid native node registration")
		}
	case "remnawave":
		if s.NodeID != "" || !nativeTaskID.MatchString(s.ConnectionID) {
			return s, p, errors.New("invalid Remnawave connection registration")
		}
	default:
		return s, p, errors.New("unsupported native enrollment role")
	}
	raw, e = privateNativeFile(policyPath)
	if e != nil {
		return s, p, fmt.Errorf("read source Agent node policy: %w", e)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !json.Valid(raw) || d.Decode(&p) != nil || p.NodeID != s.NodeID || p.AgentID != s.AgentID ||
		p.ConnectionID != s.ConnectionID || (p.ManagedEgressNode != "" && p.ManagedEgressNode != s.NodeID) {
		return s, p, errors.New("local policy does not match this native enrollment")
	}
	p.agentID = s.AgentID
	p.sourcePanel = s.SourcePanel
	// An enrolled stable node can install the fixed distribution packages. Keep
	// canary, imported restricted and Remnawave-only registrations read-only here.
	p.manageNodePackages = s.Role == "node" && p.ManagedEgressNode == s.NodeID && s.SourcePanel != ""
	p.nodeServices = p.manageNodePackages
	if p.AllowNodePackages != nil {
		p.manageNodePackages = s.Role == "node" && *p.AllowNodePackages
	}
	if p.nodeServices && p.SystemdActions == nil && p.ReceiptDir != "" {
		for _, unit := range []string{"fail2ban.service", "crowdsec.service", "caddy.service"} {
			if !slices.Contains(p.RestartServices, unit) {
				p.RestartServices = append(p.RestartServices, unit)
			}
		}
		p.SystemdActions = map[string][]string{
			"nginx.service": {"start", "stop", "reload", "restart"}, "caddy.service": {"start", "stop", "reload", "restart"},
			"fail2ban.service": {"start", "stop", "restart"}, "crowdsec.service": {"start", "stop", "restart"},
			"warp-svc.service": {"start", "stop", "restart"},
		}
	}
	if s.Role == "remnawave" && (p.Remnawave == nil || p.ReportNodeHealth || p.WarpControl != nil || len(p.RestartServices) > 0 || len(p.SystemdActions) > 0 || p.Geo != nil || len(p.Sites) > 0 || p.CascadeFirewall != nil) {
		return s, p, errors.New("Remnawave registration requires a database policy scoped to this connection")
	}
	if e = p.WarpControl.validate(); e != nil {
		return s, p, e
	}
	if e = p.Remnawave.Validate(); e != nil {
		return s, p, e
	}
	if e = p.Sites.validate(); e != nil {
		return s, p, e
	}
	if e = p.Geo.validate(); e != nil {
		return s, p, e
	}
	return s, p, p.validateRestarts()
}
func validNativeToken(value string) bool {
	return strings.HasPrefix(value, "axa_") && len(value) >= 32 && len(value) <= 256 && !strings.ContainsAny(value, "\r\n\t ")
}
func durationWithin(seconds, defaultSeconds int) time.Duration {
	if seconds <= 0 {
		seconds = defaultSeconds
	}
	return time.Duration(max(5, min(3600, seconds))) * time.Second
}
func awaitNativeHeartbeat(ctx context.Context, heartbeat func(context.Context) error, backoff time.Duration) error {
	for {
		err := heartbeat(ctx)
		if err == nil {
			return nil
		}
		var rejected nativeHeartbeatHTTPError
		if errors.As(err, &rejected) && (int(rejected) == http.StatusUnauthorized || int(rejected) == http.StatusForbidden) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Print("native agent: waiting for Engine heartbeat acknowledgement")
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff = min(2*backoff, 30*time.Second)
	}
}
func runEnrolledNative(ctx context.Context, args []string) error {
	fl := flag.NewFlagSet("run", flag.ContinueOnError)
	statePath := fl.String("state", "/var/lib/axottle-agent/state.json", "path to this node's native enrollment")
	policyPath := fl.String("policy", "/etc/axottle-agent/source-policy.json", "path to this node's verified local policy")
	if e := fl.Parse(args); e != nil {
		return e
	}
	if fl.NArg() != 0 {
		return errors.New("unexpected native Agent arguments")
	}
	origin, e := panelOrigin(os.Getenv("AXE_URL"))
	if e != nil {
		return e
	}
	if e = autoEnrollFromEnv(ctx, origin, *statePath, *policyPath); e != nil {
		return e
	}
	s, p, e := parseNativeRegistration(*statePath, *policyPath)
	if e != nil {
		return e
	}
	if s.SourcePanel != "" && s.SourcePanel != origin {
		return errors.New("service panel differs from enrolled origin")
	}
	c, e := nativePanelClient(32 * time.Second)
	if e != nil {
		return e
	}
	defer c.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	if p.ReportNodeHealth {
		p.publishMetrics = func(ctx context.Context) error { return sampleNativeMetrics(ctx, c, origin, s.Token) }
	}
	if p.nodeServices {
		p.warpRecovery = newWarpRecovery(p.nativePolicy, filepath.Dir(*statePath))
		if p.warpRecovery != nil {
			workers.Go(func() { p.warpRecovery.start(ctx) })
		}
		workers.Go(func() { watchHA(ctx) })
		workers.Go(func() { recoverNodeQoS(ctx, p.nativePolicy) })
	}
	if e = awaitNativeHeartbeat(ctx, func(ctx context.Context) error { return nativeHeartbeat(ctx, c, origin, s.Token, p.nativePolicy) }, time.Second); e != nil {
		return e
	}
	if p.nodeServices {
		workers.Go(func() { runFranchises(ctx, c, origin, s.Token) })
	}
	if ready := os.Getenv("AXOTTLE_NATIVE_READY"); ready != "" {
		if !filepath.IsAbs(ready) {
			return errors.New("invalid agent readiness file")
		}
		ack := struct {
			PID     int    `json:"pid"`
			Version string `json:"version"`
			Node    string `json:"node"`
		}{os.Getpid(), version.Current(), s.NodeID}
		if err := persistServiceReceipt(filepath.Dir(ready), ready, ack); err != nil {
			return err
		}
	}
	if p.ReportNodeHealth {
		workers.Go(func() { streamNativeHealth(ctx, c, origin, s.Token, durationWithin(s.MetricsSeconds, 20)) })
	}
	workers.Go(func() {
		ticker := time.NewTicker(durationWithin(s.HeartbeatSeconds, 30))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if e := nativeHeartbeat(ctx, c, origin, s.Token, p.nativePolicy); e != nil && ctx.Err() == nil {
					log.Print("native agent: heartbeat unavailable")
				}
			}
		}
	})
	queue, err := nativeQueueClient(32 * time.Second)
	if err != nil {
		return err
	}
	defer queue.CloseIdleConnections()
	return runNativeTasks(ctx, queue, origin, s.Token, p.nativePolicy, false)
}
