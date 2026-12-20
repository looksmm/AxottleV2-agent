package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/networkstatus"
)

// Cascade grants are limited to individual upstream addresses and transit ports enrolled on this node.
type cascadeFirewall struct {
	Peers []netip.Addr `json:"peers"`
	Ports []uint16     `json:"ports"`
}

// Prefer the verified exact-tuple worker for enrolled cascade grants. A full
// node registration can still use the ordinary firewall editor for other rules.
func (p *cascadeFirewall) matches(raw json.RawMessage) bool {
	if p == nil {
		return false
	}
	var a cascadeRuleRequest
	return strictTask(raw, &a) == nil && a.Action == "allow_port" && a.Protocol == "tcp" && a.Direction == "in" &&
		slices.Contains(p.Peers, a.Source) && slices.Contains(p.Ports, a.Port) && a.Destination.IsValid()
}
func cascadeAddress(a netip.Addr) bool { return a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == "" }
func (p *cascadeFirewall) validate() error {
	if p == nil {
		return nil
	}
	if len(p.Peers) == 0 || len(p.Peers) > 128 || len(p.Ports) == 0 || len(p.Ports) > 64 {
		return errors.New("register individual upstream addresses and transit ports for UFW")
	}
	for i, v := range p.Peers {
		if !cascadeAddress(v) || slices.Contains(p.Peers[:i], v) {
			return errors.New("invalid or duplicate UFW upstream address")
		}
	}
	for i, v := range p.Ports {
		if v == 0 || v == 22 || slices.Contains(p.Ports[:i], v) {
			return errors.New("invalid, protected or duplicate UFW transit port")
		}
	}
	return nil
}

type cascadeRuleRequest struct {
	Action      string     `json:"action"`
	Port        uint16     `json:"port"`
	Protocol    string     `json:"protocol"`
	Source      netip.Addr `json:"source"`
	Destination netip.Addr `json:"destination"`
	Direction   string     `json:"direction"`
	Protected   []uint16   `json:"protected_ports"`
	Confirmed   bool       `json:"confirmed"`
	Enhanced    bool       `json:"enhanced_confirmed"`
	Reason      string     `json:"reason,omitempty"`
}
type cascadeFirewallPlan struct {
	RuntimeOnly  bool     `json:"runtime_only,omitempty"`
	Action       string   `json:"action"`
	Affected     []string `json:"affected"`
	Commands     []string `json:"commands"`
	DryRun       string   `json:"dry_run"`
	Confirmation bool     `json:"requires_confirmation"`
	Enhanced     bool     `json:"requires_enhanced_confirmation"`
	Risk         string   `json:"risk"`
	Rollback     []string `json:"rollback"`
	Service      string   `json:"service"`
	Summary      string   `json:"summary"`
	Title        string   `json:"title"`
}
type cascadeFirewallResult struct {
	Applied   bool                `json:"applied"`
	CheckedAt time.Time           `json:"checked_at"`
	Output    string              `json:"output"`
	Plan      cascadeFirewallPlan `json:"plan"`
}

func localCascadeAddress(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		p, e := netip.ParsePrefix(a.String())
		if e == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}
func runUFW(ctx context.Context, args ...string) error {
	ctx, stop := context.WithTimeout(ctx, 18*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, "ufw", args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = time.Second
	// UFW dry-run can print the entire firewall. The panel only needs the reviewed command.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("UFW %s failed: %w", args[0], err)
	}
	return nil
}
func ufwHost(s string) netip.Addr {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip
	}
	p, err := netip.ParsePrefix(s)
	if err == nil && p.Bits() == p.Addr().BitLen() {
		return p.Addr()
	}
	return netip.Addr{}
}
func (a cascadeRuleRequest) present(ctx context.Context) (bool, error) {
	fw, err := networkstatus.ReadActiveFirewall(ctx)
	if err != nil {
		return false, err
	}
	for _, r := range fw.Rules {
		to := strings.Fields(strings.TrimSuffix(r.To, " (v6)"))
		if r.Action == "ALLOW IN" && len(to) == 2 && to[1] == strconv.Itoa(int(a.Port))+"/tcp" && ufwHost(to[0]) == a.Destination && ufwHost(r.From) == a.Source {
			return true, nil
		}
	}
	return false, nil
}
func nativeCascadeRule(ctx context.Context, t productionTask, p nativePolicy) (any, error) {
	var a cascadeRuleRequest
	if strictTask(t.Payload, &a) != nil || a.Action != "allow_port" || a.Direction != "in" || a.Protocol != "tcp" || a.Port == 0 || a.Port == 22 || slices.Contains(a.Protected, a.Port) || !cascadeAddress(a.Source) || !cascadeAddress(a.Destination) || a.Source == a.Destination || a.Source.BitLen() != a.Destination.BitLen() {
		return nil, errors.New("cascade rule requires two distinct host addresses of the same family and an unprotected inbound TCP port")
	}
	if !localCascadeAddress(a.Destination) {
		return nil, errors.New("cascade destination address is not assigned to this node")
	}
	isApply := t.Kind == "ufw.apply_rule"
	if isApply {
		if !nativeTaskID.MatchString(t.ID) || !a.Confirmed || p.CascadeFirewall == nil || !slices.Contains(p.CascadeFirewall.Peers, a.Source) || !slices.Contains(p.CascadeFirewall.Ports, a.Port) {
			return nil, errors.New("UFW change requires confirmation and a locally registered upstream and port")
		}
		if err := p.validateRestarts(); err != nil {
			return nil, err
		}
	}
	port := strconv.Itoa(int(a.Port))
	args := []string{"allow", "in", "from", a.Source.String(), "to", a.Destination.String(), "port", port, "proto", "tcp"}
	command := "ufw " + strings.Join(args, " ")
	plan := cascadeFirewallPlan{Action: a.Action, Affected: []string{"in port:" + port + "/tcp", "source:" + a.Source.String(), "destination:" + a.Destination.String()}, Commands: []string{command}, DryRun: "UFW validated the requested rule.", Confirmation: true, Risk: "medium", Rollback: []string{"Re-check UFW status and restore the previous rule/policy if needed."}, Service: "ufw", Summary: "Apply one typed UFW port rule.", Title: "Change UFW port rule"}
	if !isApply {
		if _, err := a.present(ctx); err != nil {
			return nil, err
		}
		return plan, runUFW(ctx, append([]string{"--dry-run"}, args...)...)
	}
	lock, err := lockServiceChanges(p.ReceiptDir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	receipt := filepath.Join(p.ReceiptDir, "ufw-"+t.ID+".json")
	var result cascadeFirewallResult
	raw, err := readBoundedRegularFile(receipt, 16<<10)
	if err == nil {
		if json.Unmarshal(raw, &result) != nil || !slices.Equal(result.Plan.Commands, plan.Commands) {
			return nil, errors.New("UFW task ID belongs to another rule")
		}
		if result.Applied {
			return result, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	present, err := a.present(ctx)
	if err != nil {
		return nil, err
	}
	if err = runUFW(ctx, append([]string{"--dry-run"}, args...)...); err != nil {
		return nil, err
	}
	result = cascadeFirewallResult{Plan: plan}
	if err = persistServiceReceipt(p.ReceiptDir, receipt, result); err != nil {
		return nil, err
	}
	if !present {
		// Allow is idempotent for a full UFW tuple. Inspect live state even if the command lost its response.
		changeErr := runUFW(ctx, args...)
		present, err = a.present(ctx)
		if err != nil || !present {
			return nil, errors.Join(errors.New("UFW did not confirm the requested host and port"), changeErr, err)
		}
	}
	result.Applied = true
	result.CheckedAt = time.Now().UTC()
	result.Output = "Exact inbound TCP rule confirmed in active UFW."
	if err = persistServiceReceipt(p.ReceiptDir, receipt, result); err != nil {
		return nil, err
	}
	return result, nil
}
