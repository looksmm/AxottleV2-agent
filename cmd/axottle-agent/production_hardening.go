package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"

	"slices"
	"strconv"
	"strings"
)

type hardeningRequest struct {
	Profile         string   `json:"profile"`
	Modules         []string `json:"modules"`
	ConfirmFirewall bool     `json:"confirm_firewall"`
	SSHPort         string   `json:"ssh_port"`
}
type hardeningStep struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type hardeningReport struct {
	Profile string          `json:"profile"`
	Applied []string        `json:"applied"`
	Skipped []string        `json:"skipped"`
	Steps   []hardeningStep `json:"steps"`
	Partial bool            `json:"partial"`
	Sysctl  bool            `json:"sysctl_ok"`
}

const securityConf = "/etc/sysctl.d/99-axottle.conf"
const baselineHeader = "# Managed by Axottle Agent — security baseline."

// Only change anti-spoofing settings that do not alter forwarding or policy routing.
// Strict reverse path filtering breaks asymmetric paths and WireGuard.
func applyBaseline(ctx context.Context) error {
	r := kernelTuning()
	r.file = securityConf
	b, e := readBoundedRegularFile(r.file, 64<<10)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if len(b) > 0 && !strings.HasPrefix(string(b), baselineHeader+"\n") {
		return errors.New("sysctl-файл управляется вне агента")
	}
	before, after := map[string]string{}, map[string]string{}
	var body strings.Builder
	body.WriteString(baselineHeader + "\n")
	for _, key := range []string{"net.ipv4.tcp_syncookies", "net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.default.accept_redirects", "net.ipv4.conf.all.send_redirects", "net.ipv4.conf.default.send_redirects", "net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.default.accept_source_route", "net.ipv4.icmp_echo_ignore_broadcasts", "net.ipv4.icmp_ignore_bogus_error_responses", "net.ipv6.conf.all.accept_redirects", "net.ipv6.conf.default.accept_redirects"} {
		v := r.read(key)
		if v == "" && strings.HasPrefix(key, "net.ipv6.") {
			continue
		}
		if v == "" {
			return fmt.Errorf("ядро не предоставляет %s", key)
		}
		target := "0"
		if strings.HasSuffix(key, "tcp_syncookies") || strings.Contains(key, "icmp_") {
			target = "1"
		}
		before[key], after[key] = v, target
		fmt.Fprintf(&body, "%s = %s\n", key, target)
	}
	// Preserve other existing administrator-reviewed settings of an adopted baseline.
	for line := range strings.SplitSeq(string(b), "\n") {
		key, _, ok := strings.Cut(line, "=")
		if ok {
			if _, managed := after[strings.TrimSpace(key)]; !managed {
				body.WriteString(line + "\n")
			}
		}
	}
	if string(b) != body.String() && len(b) > 0 {
		if e = replaceNodeFile(r.file+".bak", b, 0600); e != nil {
			return e
		}
	}
	var changed []string
	for _, k := range slices.Sorted(maps.Keys(after)) {
		if after[k] == before[k] {
			continue
		}
		if e = ctx.Err(); e != nil {
			break
		}
		if e = r.write(k, after[k]); e != nil {
			break
		}
		changed = append(changed, k)
		if r.read(k) != after[k] {
			e = fmt.Errorf("ядро не подтвердило %s", k)
			break
		}
	}
	if e == nil && string(b) != body.String() {
		e = replaceNodeFile(r.file, []byte(body.String()), 0644)
	}
	if e != nil {
		for _, k := range changed {
			e = errors.Join(e, r.write(k, before[k]))
		}
	}
	return e
}
func hardenFirewall(ctx context.Context, q hardeningRequest) error {
	if !q.ConfirmFirewall {
		return errors.New("включение UFW требует подтверждения после просмотра правил")
	}
	state, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "status")
	if !ok {
		return errors.New("получить состояние UFW не удалось")
	}
	if strings.HasPrefix(state, "Status: active") {
		return nil
	}
	port := q.SSHPort
	ssh, ok := nodeStatusCommand(ctx, "/usr/sbin/sshd", "-T")
	if !ok {
		return errors.New("не удалось подтвердить порт SSH")
	}
	var ports []string
	for line := range strings.SplitSeq(ssh, "\n") {
		if val, ok := strings.CutPrefix(line, "port "); ok {
			ports = append(ports, strings.TrimSpace(val))
		}
	}
	if port != "" && !slices.Contains(ports, port) {
		return errors.New("порт SSH из панели отличается от портов sshd")
	}
	rules, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "show", "added")
	if !ok || len(ports) == 0 {
		return errors.New("не удалось проверить сохранённые правила для SSH")
	}
	for _, p := range ports {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 {
			return errors.New("недопустимый порт SSH")
		}
		allowed := false
		for line := range strings.SplitSeq(rules, "\n") {
			words := strings.Fields(line)
			if len(words) < 3 || words[0] != "ufw" || words[1] != "allow" || slices.Contains(words, "out") {
				continue
			}
			for i, w := range words {
				if w == p+"/tcp" || w == "port" && i+1 < len(words) && words[i+1] == p {
					allowed = true
				}
			}
		}
		if !allowed {
			return fmt.Errorf("перед включением UFW добавьте правило доступа администратора к TCP/%s", p)
		}
	}
	return runUFW(ctx, "--force", "enable")
}
func nativeSecurityProfile(ctx context.Context, p nativePolicy, t productionTask) (hardeningReport, error) {
	var q hardeningRequest
	var r hardeningReport
	if e := strictTask(t.Payload, &q); e != nil {
		return r, e
	}
	if !p.nodeServices || p.ReceiptDir == "" || p.agentID == "" || !nativeTaskID.MatchString(t.ID) {
		return r, errors.New("профиль защиты требует регистрации ноды")
	}
	if len(q.Modules) > 32 || len(q.Profile) > 64 {
		return r, errors.New("неверный профиль защиты")
	}
	r.Profile = q.Profile
	if r.Profile == "" {
		r.Profile = "baseline"
	}
	if len(q.Modules) == 0 {
		q.Modules = []string{"sysctl_baseline"}
	}
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return r, e
	}
	defer lock.Close()
	seen := map[string]bool{}
	for _, module := range q.Modules {
		if module == "allow_required_ports" {
			module = "ufw_firewall"
		}
		if seen[module] {
			continue
		}
		seen[module] = true
		step := hardeningStep{ID: module, Label: module, Status: "applied"}
		var err error
		switch module {
		case "sysctl_baseline":
			err = applyBaseline(ctx)
			r.Sysctl = err == nil
		case "fail2ban", "crowdsec":
			if module == "crowdsec" {
				err = prepareCrowdSec(ctx, p)
			}
			if err == nil && p.manageNodePackages {
				_, _, err = systemPackages().ensure(ctx, module)
			}
			if err == nil {
				_, err = runSystemctl(ctx, "enable", "--now", "--", module+".service")
			}
			if err == nil {
				_, ok := nodeStatusCommand(ctx, "systemctl", "is-active", "--quiet", module+".service")
				if !ok {
					err = errors.New("служба не подтвердила запуск")
				}
			}
			if err == nil && module == "crowdsec" {
				err = crowdSecReady(ctx, nodeStatusCommand)
			}
		case "smtp_lockdown", "ufw_firewall":
			if module == "ufw_firewall" && !q.ConfirmFirewall {
				err = errors.New("требуется подтверждение включения UFW")
				break
			}
			if p.manageNodePackages {
				_, _, err = systemPackages().ensure(ctx, "ufw")
			}
			if err != nil {
				break
			}
			if module == "ufw_firewall" {
				err = hardenFirewall(ctx, q)
			} else {
				for _, port := range []string{"25", "465", "587"} {
					if err = runUFW(ctx, "deny", "out", port+"/tcp"); err != nil {
						break
					}
				}
			}
		default:
			err = fmt.Errorf("параметр %s требует отдельной настройки", module)
		}
		if err != nil {
			r.Skipped = append(r.Skipped, module)
			step.Status = "skipped"
			step.Detail = err.Error()
			r.Partial = true
		} else {
			r.Applied = append(r.Applied, module)
			step.Detail = "Применено"
		}
		r.Steps = append(r.Steps, step)
	}
	return r, ctx.Err()
}
