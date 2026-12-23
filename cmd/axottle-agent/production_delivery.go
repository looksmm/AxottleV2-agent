package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type deliveryIdentity struct {
	Domain, Origin, Target, Prefix string
}

type deliveryConfig struct {
	deliveryIdentity
	PanelURL, Token, HorizonSHA256 string
}

// Keep credentials, paths, command output and diagnostic messages out of results.
type deliveryState struct {
	deliveryIdentity
	Installation             string `json:",omitempty"`
	Problem                  string `json:",omitempty"`
	Installed, HTTPS, Synced bool
	Pages, Days              int
}

var (
	deliveryPrefix = regexp.MustCompile(`^[a-zA-Z0-9_-]{0,100}$`)
	deliveryToken  = regexp.MustCompile(`^[a-zA-Z0-9._~+/=-]+$`)
	numericTLD     = regexp.MustCompile(`\.[0-9]+$`)
)

func supportsSubscriptionDelivery(p nativePolicy) bool {
	// Only parseNativeRegistration can set both unexported policy bits.
	return p.nodeServices && p.manageNodePackages && p.agentID != "" &&
		runtime.GOOS == "linux" && os.Geteuid() == 0 && nodeFileExists("/run/systemd/system")
}

func deliveryIPv4(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	// IsGlobalUnicast alone also accepts shared, benchmark, documentation and reserved space.
	for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(block).Contains(ip) {
			return false
		}
	}
	return true
}

// Unlike struct decoding, token decoding rejects duplicate keys, aliases with
// different casing and null in place of the required (possibly empty) Prefix.
func decodeDelivery(raw []byte, install bool, expected string) (deliveryConfig, bool) {
	var c deliveryConfig
	fields := map[string]*string{"Domain": &c.Domain, "Origin": &c.Origin, "Target": &c.Target, "Prefix": &c.Prefix}
	if install {
		fields["PanelURL"], fields["Token"] = &c.PanelURL, &c.Token
	}
	var agent string
	if expected != "" {
		fields["axottle_expected_agent_id"] = &agent
	} else {
		// The local configuration has a pinned digest instead of a routing header.
		fields["HorizonSHA256"] = &c.HorizonSHA256
	}
	if !deliveryStrings(raw, fields) || agent != expected || !validDeliveryIdentity(c.deliveryIdentity) {
		return c, false
	}
	if install {
		panel, ok := strings.CutPrefix(c.PanelURL, "https://")
		if !ok || panel == c.Domain || !siteDomain(panel) || numericTLD.MatchString(panel) ||
			len(c.Token) > 8192 || !deliveryToken.MatchString(c.Token) {
			return c, false
		}
	}
	return c, true
}

func subscriptionDelivery(ctx context.Context, p nativePolicy, kind string, raw []byte) (deliveryState, error) {
	if !supportsSubscriptionDelivery(p) {
		return deliveryState{}, errors.New("subscription delivery is disabled on this registration")
	}
	c, ok := decodeDelivery(raw, kind == "subscription.install", p.agentID)
	if !ok {
		return deliveryState{}, errors.New("invalid subscription delivery task")
	}
	h := deliveryHost{root: "/", local: localCascadeAddress, run: deliveryCommand}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return h.apply(ctx, c)
}

type deliveryHost struct {
	root  string
	local func(netip.Addr) bool
	run   func(context.Context, string, string, ...string) (string, error)
}

type deliveryOutput struct {
	buf   bytes.Buffer
	limit int
}

func (b *deliveryOutput) Write(p []byte) (int, error) {
	if len(p)+b.buf.Len() > b.limit {
		return 0, errors.New("delivery output too large")
	}
	return b.buf.Write(p)
}

func deliveryCommand(ctx context.Context, action, name string, args ...string) (string, error) {
	out := deliveryOutput{limit: 16384} // Compose help can exceed 4 KiB.
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	if action != "" {
		// The packaged controller consumes this fixed operation locally.
		cmd.Env = append(cmd.Env, "SSH_ORIGINAL_COMMAND="+action)
		out.limit = 4096
	}
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	return strings.TrimSpace(out.buf.String()), err
}

func (h deliveryHost) prerequisites(ctx context.Context) bool {
	python, err := h.run(ctx, "", "/usr/bin/python3", "--version")
	var major, minor int
	if n, _ := fmt.Sscanf(python, "Python %d.%d", &major, &minor); err != nil || n != 2 || major != 3 || minor < 11 {
		return false
	}
	const socket = "unix:///var/run/docker.sock"
	endpoint, err := h.run(ctx, "", "/usr/bin/docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil || endpoint != socket {
		return false
	}
	if _, err = h.run(ctx, "", "/usr/bin/systemctl", "is-active", "--quiet", "docker.service"); err != nil {
		return false
	}
	if _, err = h.run(ctx, "", "/usr/bin/docker", "--host", socket, "info", "--format", "{{.ServerVersion}}"); err != nil {
		return false
	}
	// Match the exact options used by bootstrap.py across Compose versions.
	up, err := h.run(ctx, "", "/usr/bin/docker", "compose", "up", "--help")
	if err != nil || !strings.Contains(up, "--wait-timeout") || !strings.Contains(up, "--pull") {
		return false
	}
	pull, err := h.run(ctx, "", "/usr/bin/docker", "compose", "pull", "--help")
	return err == nil && strings.Contains(pull, "--policy")
}

func (h deliveryHost) apply(ctx context.Context, c deliveryConfig) (deliveryState, error) {
	state := deliveryState{deliveryIdentity: c.deliveryIdentity}
	if !h.local(netip.MustParseAddr(c.Target)) {
		state.Problem = "target_mismatch"
		return state, nil
	}
	if !h.trustedDirectories() || !h.prerequisites(ctx) {
		state.Problem = "prerequisites"
		return state, nil
	}
	install := c.Token != ""
	staged, problem := h.prepare(ctx, c)
	if problem != "" || !staged {
		if problem == "kit_update" {
			state.Installation = "update"
			state.Installed = !h.missing(deliveryInventory)
			return state, nil
		}
		state.Problem = problem
		if problem == "" {
			state.Installation = "staged"
		}
		return state, nil
	}
	action := "check"
	if install {
		action = "install"
	}
	raw, err := h.run(ctx, action, "/usr/bin/python3", "-I", "-B", deliveryKit+"/role.py")
	var out deliveryState
	if err != nil || strictTask([]byte(raw), &out) != nil || out.deliveryIdentity != c.deliveryIdentity ||
		out.Problem != "" && out.Problem != "busy" &&
			!((out.Problem == "page_stopped" || out.Problem == "page_unhealthy") && out.Installed && !out.HTTPS && !out.Synced && out.Installation == "") ||
		out.Installation != "" && out.Installation != "failed" && out.Installation != "running" && out.Installation != "staged" ||
		out.Pages < 0 || out.Days < 0 {
		return deliveryState{}, errors.New("subscription role did not confirm the requested operation")
	}
	return out, nil
}

func deliveryStrings(raw []byte, fields map[string]*string) bool {
	if len(raw) > 16384 || !json.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, _ := d.Token(); start != json.Delim('{') {
		return false
	}
	for d.More() {
		key, _ := d.Token()
		name, _ := key.(string)
		dst := fields[name]
		tok, _ := d.Token()
		value, ok := tok.(string)
		if dst == nil || !ok {
			return false
		}
		*dst = value
		delete(fields, name)
	}
	return len(fields) == 0
}

func validDeliveryIdentity(c deliveryIdentity) bool {
	return siteDomain(c.Domain) && !numericTLD.MatchString(c.Domain) &&
		deliveryIPv4(c.Origin) && deliveryIPv4(c.Target) && c.Origin != c.Target &&
		deliveryPrefix.MatchString(c.Prefix) && c.Prefix != "_axottle_probe_204"
}
