package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func nodeFileExists(name string) bool { _, e := os.Stat(name); return e == nil }
func nativeCapabilities(p nativePolicy) map[string]bool {
	release := p.Remnawave != nil && p.Remnawave.ReleaseCompose != ""
	return map[string]bool{
		"subscription_delivery":        supportsSubscriptionDelivery(p),
		"subscription_gateway":         supportsSubscriptionGateway(p),
		"subscription_gateway_update":  supportsSubscriptionGateway(p),
		"can_check_selfsteal":          p.nodeServices && p.ReceiptDir != "",
		"can_check_cdn_transit":        p.nodeServices,
		"can_recover_security_service": p.allowsSecurityStart("fail2ban.service") || p.allowsSecurityStart("crowdsec.service"),
		"can_bootstrap_ufw":            p.nodeServices && p.ReceiptDir != "",
		"can_guard_ssh":                p.nodeServices && p.ReceiptDir != "" && os.Geteuid() == 0 && nodeFileExists("/run/systemd/system") && nodeFileExists("/usr/sbin/ufw"),
		"can_pause_new_ssh":            p.nodeServices && p.ReceiptDir != "" && canPauseSSH(),
		"can_site_cdn":                 p.nodeServices && p.ReceiptDir != "",
		"can_site_install":             p.nodeServices && p.ReceiptDir != "", "can_site_local_tls": p.nodeServices && nodeFileExists(siteTLSFile),
		"can_manage_ufw": p.nodeServices, "can_manage_fail2ban": p.nodeServices, "can_manage_crowdsec": p.nodeServices,
		"can_restore_performance_runtime": p.nodeServices, "can_security_check": true, "can_check_availability": p.nodeServices, "can_franchise_bot": p.nodeServices, "can_apply_qos": p.nodeServices,
		"can_read_conntrack_table": hasConntrack(), "can_manage_systemd": len(p.SystemdActions) > 0,
		"can_sync_geo_assets": p.Geo != nil && len(p.Geo.Sources) > 0,
		"can_manage_haproxy":  p.nodeServices, "can_inspect_haproxy_runtime": false,
		"can_manage_psiphon": p.WarpControl != nil && p.WarpControl.AllowInstall, "can_manage_scanner_guard": false,
		"can_apply_firewall": p.nodeServices || p.ManagedEgressNode != "", "can_collect_metrics": p.publishMetrics != nil,
		"can_collect_logs": true, "can_restart_services": len(p.RestartServices) > 0, "can_restore_remnawave_atomically": p.Remnawave != nil,
		"can_update_remnawave": release, "can_revert_remnawave": release, "can_rollback_self_update": nodeFileExists("/etc/systemd/system/axottle-looksmm-update@.service"),
		"can_install_xray": false, "can_install_suricata": false,
		"can_verify_reality_targets": false, "can_scan_reality_targets": false,
		"can_report_abuse_signals": false, "can_watch_kernel_egress": false,
		"decoy_shared_statuspage_route": false, "decoy_shared_subscription_route": false, "decoy_verify_multi_endpoint": len(p.Sites) > 0,
		"has_docker": nodeFileExists("/var/run/docker.sock"), "has_systemd": nodeFileExists("/run/systemd/system"),
	}
}
func capabilityReport(p nativePolicy) map[string]any {
	caps := nativeCapabilities(p)
	probes := map[string]string{"docker": strconv.FormatBool(caps["has_docker"]), "systemd": strconv.FormatBool(caps["has_systemd"]), "self_update:rollback_supervisor": strconv.FormatBool(caps["can_rollback_self_update"])}
	for name, cmd := range map[string]string{"firewall:nft": "nft", "secsvc:cscli": "cscli", "secsvc:fail2ban-client": "fail2ban-client", "secsvc:ufw": "ufw", "qos:tc": "tc"} {
		_, e := exec.LookPath(cmd)
		probes[name] = strconv.FormatBool(e == nil)
	}
	return map[string]any{"capabilities": caps, "probes": probes}
}
func detectSecurityServices(ctx context.Context, p nativePolicy) (map[string]any, error) {
	r := map[string]any{"checked_at": time.Now().UTC()}
	caps := map[string]bool{}
	for _, name := range []string{"ufw", "fail2ban", "crowdsec"} {
		pkg, e := installedPackage(ctx, name)
		if e != nil {
			return nil, e
		}
		raw, ok := nodeStatusCommand(ctx, "systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", "--", name+".service")
		if !ok {
			return nil, fmt.Errorf("systemd не вернул состояние %s", name)
		}
		props := map[string]string{}
		for l := range strings.SplitSeq(raw, "\n") {
			k, v, ok := strings.Cut(l, "=")
			if ok {
				props[k] = v
			}
		}
		if props["LoadState"] == "" {
			return nil, fmt.Errorf("неполный ответ systemd для %s", name)
		}
		state := props["ActiveState"]
		installed := pkg.Installed || props["LoadState"] == "loaded" || props["LoadState"] == "masked"
		if !installed {
			state = "absent"
		}
		running := state == "active"
		if name == "ufw" && installed {
			out, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "status")
			if !ok || !(strings.HasPrefix(out, "Status: inactive") || strings.HasPrefix(out, "Status: active")) {
				return nil, errors.New("UFW не подтвердил режим фильтрации")
			}
			running = strings.HasPrefix(out, "Status: active")
			state = "inactive"
			if running {
				state = "active"
			}
		}
		status := map[string]any{"installed": installed, "running": running, "state": state, "enabled_on_boot": props["UnitFileState"] == "enabled", "managed": false}
		if pkg.Version != "" {
			status["version"] = pkg.Version
		}
		if f := props["UnitFileState"]; f != "" {
			status["unit_file_state"] = f
		}
		caps["can_manage_"+name] = p.nodeServices
		r[name] = status
	}
	r["capabilities"] = caps
	return r, nil
}

type linkInventory struct {
	Index              int    `json:"ifindex"`
	Name               string `json:"ifname"`
	MTU                int
	Operstate, Address string
	Addrs              []struct {
		Family, Local, Scope, Label string
		Prefix                      int `json:"prefixlen"`
	} `json:"addr_info"`
}

func nodeIPInventory(ctx context.Context) (map[string]any, error) {
	type row = map[string]any
	interfaces, addresses, routes, rules := []row{}, []row{}, []row{}, []row{}
	report := row{"checked_at": time.Now().UTC(), "status": "ok", "interfaces": interfaces, "addresses": addresses, "routes": routes, "rules": rules}
	if _, e := exec.LookPath("ip"); e != nil {
		report["status"] = "unsupported"
		report["reason"] = "На ноде отсутствует iproute2"
		return report, nil
	}
	ctx, done := context.WithTimeout(ctx, 10*time.Second)
	defer done()
	var links []linkInventory
	if e := readNetworkJSON(ctx, &links, "ip", "-j", "addr", "show"); e != nil {
		return nil, e
	}
	for _, l := range links {
		line := row{"index": l.Index, "name": l.Name, "mtu": l.MTU, "state": l.Operstate}
		if l.Name == "lo" {
			line["virtual"] = true
		} else if l.Address != "" {
			line["mac"] = l.Address
		}
		interfaces = append(interfaces, line)
		for _, a := range l.Addrs {
			ip, e := netip.ParseAddr(a.Local)
			if e != nil || !ip.IsGlobalUnicast() || a.Scope != "global" {
				continue
			}
			family := "v6"
			if ip.Is4() {
				family = "v4"
			}
			line := row{"family": family, "iface": l.Name, "ip": ip.String(), "prefix_len": a.Prefix, "scope": a.Scope}
			if a.Label != "" {
				line["label"] = a.Label
			}
			addresses = append(addresses, line)
		}
	}
	for _, family := range []string{"4", "6"} {
		for _, kind := range []string{"route", "rule"} {
			args := []string{"-j", "-" + family, kind, "show"}
			if kind == "route" {
				args = append(args, "table", "all")
			}
			var rows []map[string]json.RawMessage
			if e := readNetworkJSON(ctx, &rows, "ip", args...); e != nil {
				return nil, e
			}
			for _, r := range rows {
				line := row{"family": "v" + family}
				for _, k := range []string{"src", "dst", "priority", "table", "dev", "gateway", "prefsrc", "metric", "type", "fwmark", "iif", "oif"} {
					if v := r[k]; len(v) > 0 && (v[0] == '"' || v[0] >= '0' && v[0] <= '9') {
						if k == "prefsrc" {
							k = "pref_src"
						}
						line[k] = v
					}
				}
				if kind == "route" {
					routes = append(routes, line)
				} else {
					rules = append(rules, line)
				}
			}
		}
	}
	report["interfaces"], report["addresses"], report["routes"], report["rules"] = interfaces, addresses, routes, rules
	return report, nil
}
