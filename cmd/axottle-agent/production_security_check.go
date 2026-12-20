package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"github.com/looksmm/AxottleV2-sdk/networkstatus"
)

type securityPort struct {
	Protocol string `json:"proto"`
	Port     uint16 `json:"port"`
	Address  string `json:"address"`
	Process  string `json:"process,omitempty"`
}

func nativeSecurityCheck(ctx context.Context, raw json.RawMessage) (any, error) {
	var q struct{ Reason string }
	if e := strictTask(raw, &q); e != nil {
		return nil, e
	}
	ssh := map[string]string{"password_auth": "", "permit_root_login": "", "port": ""}
	if text, ok := nodeStatusCommand(ctx, "/usr/sbin/sshd", "-T"); ok {
		for line := range strings.SplitSeq(text, "\n") {
			k, v, ok := strings.Cut(line, " ")
			if !ok {
				continue
			}
			switch k {
			case "passwordauthentication":
				ssh["password_auth"] = v
			case "permitrootlogin":
				ssh["permit_root_login"] = v
			case "port":
				if ssh["port"] == "" {
					ssh["port"] = v
				}
			}
		}
	}
	ss := map[string]string{}
	for _, k := range []string{"net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.all.accept_redirects", "net.ipv4.tcp_syncookies"} {
		ss[k] = sysctlText(k)
	}
	net := networkstatus.Collect(ctx)
	var ports []securityPort
	smtp := false
	amp := map[string]bool{"chargen_udp": false, "echo_udp": false, "dns_listening": false}
	for _, f := range []networkstatus.Family{net.IPv4, net.IPv6} {
		for _, s := range f.Sockets {
			row := securityPort{Protocol: s.Protocol, Port: s.Port, Address: s.Address}
			if len(s.Owners) > 0 {
				row.Process = s.Owners[0].Name
			}
			ports = append(ports, row)
			ip, _ := netip.ParseAddr(s.Address)
			if ip.IsLoopback() {
				continue
			}
			if s.Protocol == "udp" {
				switch s.Port {
				case 19:
					amp["chargen_udp"] = true
				case 7:
					amp["echo_udp"] = true
				case 53:
					amp["dns_listening"] = true
				}
			}
			if s.Protocol == "tcp" && s.Port == 25 {
				smtp = true
			}
		}
	}
	found := func(binary string) bool { _, e := exec.LookPath(binary); return e == nil }
	active := func(unit string) bool {
		_, ok := nodeStatusCommand(ctx, "systemctl", "is-active", "--quiet", unit)
		return ok
	}
	fw := ""
	if net.UFW.Enabled != nil {
		fw = "inactive"
		if *net.UFW.Enabled {
			fw = "active"
		}
	}
	const conf = "/etc/sysctl.d/99-axottle.conf"
	r := map[string]any{"ssh": ssh, "sysctl": ss, "open_ports": ports, "smtp_lockdown": map[string]bool{"port_25_listen": smtp}, "amplification": amp, "axottle_sysctl": map[string]any{"path": conf, "managed": strings.HasPrefix(kernelText(conf), "# Managed by Axottle Agent")}, "firewall": map[string]any{"ufw_present": found("ufw"), "ufw_status": fw, "nftables_present": found("nft")}, "ids": map[string]bool{"fail2ban_present": found("fail2ban-client"), "crowdsec_present": found("cscli"), "fail2ban_active": active("fail2ban.service"), "crowdsec_active": active("crowdsec.service")}}
	if net.IPv4.Status != networkstatus.OK || net.IPv6.Status != networkstatus.OK {
		r["open_ports_error"] = "Неполный список сокетов: IPv4 " + string(net.IPv4.Status) + ", IPv6 " + string(net.IPv6.Status)
	}
	if _, e := os.Stat("/proc/net"); e != nil {
		return nil, e
	}
	return r, ctx.Err()
}
