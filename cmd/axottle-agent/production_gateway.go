package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed gatewaykit/worker.py gatewaykit/partner_edge.py gatewaykit/release-v1.pub gatewaykit/partner-edge/*
var gatewayFiles embed.FS

const gatewayUnit = "axottle-partner-bootstrap.service"

var gatewayHex = regexp.MustCompile("^[0-9a-f]{64}$")

// Fallback for older panels. The Core packager sets this from VERSION.
var gatewayDefaultRelease string
var gatewayVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,7})(\.(0|[1-9][0-9]{0,7})){2}$`)

type gatewayConfig struct {
	deliveryIdentity
	CoreURL, KeySHA256, Release string
	PreviousSHA256              string `json:"PreviousSHA256,omitempty"`
	key                         string // never serialized to the job description or the task result
}

type gatewayState struct {
	deliveryIdentity
	Gateway string
	Problem string `json:",omitempty"`
}

func supportsSubscriptionGateway(p nativePolicy) bool {
	return supportsSubscriptionDelivery(p) && validGatewayCore(p.sourcePanel) &&
		nodeFileExists("/usr/bin/systemd-run") && nodeFileExists("/usr/bin/openssl")
}

func validGatewayCore(origin string) bool {
	host, ok := strings.CutPrefix(origin, "https://")
	return ok && siteDomain(host) && !numericTLD.MatchString(host)
}

func decodeGateway(raw []byte, install bool, p nativePolicy) (gatewayConfig, bool) {
	var c gatewayConfig
	var agent string
	fields := map[string]*string{"Domain": &c.Domain, "Origin": &c.Origin,
		"Target": &c.Target, "Prefix": &c.Prefix, "CoreURL": &c.CoreURL,
		"axottle_expected_agent_id": &agent}
	var q struct{ Release, PreviousSHA256, KeySHA256 json.RawMessage }
	if json.Unmarshal(raw, &q) != nil {
		return gatewayConfig{}, false
	}
	if q.Release != nil {
		fields["Release"] = &c.Release
	} else {
		c.Release = gatewayDefaultRelease
	}
	if install {
		if q.PreviousSHA256 != nil {
			fields["PreviousSHA256"] = &c.PreviousSHA256
		}
		fields["Key"] = &c.key
	} else {
		// A preflight for an unconfigured server has no expected key yet.
		if q.KeySHA256 != nil {
			fields["KeySHA256"] = &c.KeySHA256
		}
	}
	_, hashRequired := fields["KeySHA256"]
	if !deliveryStrings(raw, fields) || !gatewayVersion.MatchString(c.Release) ||
		q.PreviousSHA256 != nil && !gatewayHex.MatchString(c.PreviousSHA256) || p.agentID == "" || agent != p.agentID ||
		c.CoreURL != p.sourcePanel || !validGatewayCore(c.CoreURL) || c.CoreURL == "https://"+c.Domain ||
		!validDeliveryIdentity(c.deliveryIdentity) || hashRequired && !gatewayHex.MatchString(c.KeySHA256) {
		return gatewayConfig{}, false
	}
	if install {
		if !gatewayHex.MatchString(c.key) {
			return gatewayConfig{}, false
		}
		sum := sha256.Sum256([]byte(c.key))
		c.KeySHA256 = hex.EncodeToString(sum[:])
	}
	return c, true
}

func subscriptionGateway(ctx context.Context, p nativePolicy, kind string, raw []byte) (gatewayState, error) {
	if !supportsSubscriptionGateway(p) {
		return gatewayState{}, errors.New("subscription gateway is disabled on this registration")
	}
	c, ok := decodeGateway(raw, kind == "subscription.gateway.install", p)
	if !ok {
		return gatewayState{}, errors.New("invalid subscription gateway task")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	h := deliveryHost{root: "/", local: localCascadeAddress, run: deliveryCommand}
	return h.gateway(ctx, c), nil
}

func (h deliveryHost) gateway(ctx context.Context, c gatewayConfig) gatewayState {
	state := gatewayState{deliveryIdentity: c.deliveryIdentity, Gateway: "failed"}
	fail := func(reason string) gatewayState {
		return gatewayState{deliveryIdentity: c.deliveryIdentity, Gateway: "failed", Problem: reason}
	}
	if !h.local(netip.MustParseAddr(c.Target)) {
		return fail("target_mismatch")
	}
	if !h.trustedDirectories() || !h.trusted("/run", os.ModeDir) || !h.prerequisites(ctx) {
		return fail("prerequisites")
	}
	running, err := h.run(ctx, "", "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", gatewayUnit)
	if err != nil {
		return fail("prerequisites")
	}
	switch running {
	case "activating", "active", "deactivating":
		state.Gateway = "running"
		return state
	case "inactive", "failed":
	default:
		return fail("conflict")
	}
	dir, err := os.MkdirTemp(h.path("/run"), "axottle-gateway-")
	if err != nil {
		return fail("prerequisites")
	}
	handedOff := false
	defer func() {
		if !handedOff {
			_ = os.RemoveAll(dir)
		}
	}()
	if err = stageGateway(dir, c); err != nil {
		return fail("prerequisites")
	}
	worker := filepath.Join(dir, "worker.py")
	raw, err := h.run(ctx, "", "/usr/bin/python3", "-I", "-B", worker, "check")
	if err != nil {
		return fail("prerequisites")
	}
	switch raw {
	case "missing", "ready", "outdated":
		state.Gateway = raw
	case "busy", "activation", "conflict", "prerequisites":
		return fail(raw)
	default:
		return fail("conflict")
	}
	if raw == "ready" || c.key == "" {
		return state
	}
	// Pass the node's registry credential only via a private file on /run.
	// The transient unit owns that directory after systemd accepts the job.
	auth, _ := json.Marshal(map[string]string{"IP": c.Target, "Key": c.key})
	if os.WriteFile(filepath.Join(dir, "edge.json"), auth, 0600) != nil {
		return fail("prerequisites")
	}
	_, err = h.run(ctx, "", "/usr/bin/systemd-run", "--unit="+gatewayUnit, "--no-block", "--quiet", "--collect",
		"--property=Type=oneshot", "--property=UMask=0077", "--property=TimeoutStartSec=900",
		"--property=StandardOutput=null", "--property=StandardError=null",
		"/usr/bin/python3", "-I", "-B", worker, "install")
	if err != nil {
		return fail("activation")
	}
	handedOff = true
	state.Gateway = "running"
	return state
}

func stageGateway(dir string, c gatewayConfig) error {
	if err := os.Mkdir(filepath.Join(dir, "partner-edge"), 0700); err != nil {
		return err
	}
	for _, name := range []string{"worker.py", "partner_edge.py", "release-v1.pub", "partner-edge/partners.caddy", "partner-edge/compose.override.yaml", "partner-edge/health.cjs", "compose.yml", "Caddyfile", "control.py"} {
		files, src := gatewayFiles, "gatewaykit/"
		if name == "compose.yml" || name == "Caddyfile" || name == "control.py" {
			files, src = deliveryFiles, "deliverykit/"
		}
		data, err := files.ReadFile(src + name)
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return err
		}
	}
	data, _ := json.Marshal(c)
	return os.WriteFile(filepath.Join(dir, "job.json"), data, 0600)
}
