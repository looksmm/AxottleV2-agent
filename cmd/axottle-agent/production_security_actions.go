package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/networkstatus"
)

// Security-service tasks share the preview/result schema of the stable Engine.
// The executable and argument grammar are selected locally for each action.
type securityRequest struct {
	Action      string   `json:"action"`
	Port        uint16   `json:"port"`
	Protocol    string   `json:"protocol"`
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	Policy      string   `json:"policy"`
	Direction   string   `json:"direction"`
	Logging     string   `json:"logging"`
	Rule        int      `json:"rule_number"`
	Protected   []uint16 `json:"protected_ports"`
	Confirmed   bool     `json:"confirmed"`
	Enhanced    bool     `json:"enhanced_confirmed"`
	Jail        string   `json:"jail"`
	Param       string   `json:"param"`
	Value       string   `json:"value"`
	IP          string   `json:"ip"`
	Reason      string   `json:"reason,omitempty"`
}

type securityCommand struct {
	program string
	args    []string
	kind    string
	plan    cascadeFirewallPlan
}

func (c *securityCommand) command(kind, executable string, args ...string) {
	c.program, c.args, c.kind = executable, args, kind
	c.plan.Commands = []string{filepath.Base(executable) + " " + strings.Join(args, " ")}
	c.plan.Summary = c.plan.Commands[0]
}

func firewallEndpoint(raw string) (string, error) {
	if raw == "" || raw == "any" {
		return "any", nil
	}
	if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
		return addr.String(), nil
	}
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		return prefix.Masked().String(), nil
	}
	return "", errors.New("укажите IP, подсеть CIDR или any")
}

func firewallCommand(c *securityCommand, q securityRequest) error {
	const ufw = "/usr/sbin/ufw"
	switch q.Action {
	case "allow_port", "deny_port", "limit_port":
		if q.Direction == "" {
			q.Direction = "in"
		}
		if q.Protocol == "" {
			q.Protocol = "tcp"
		}
		if q.Port == 0 || !slices.Contains([]string{"tcp", "udp"}, q.Protocol) || !slices.Contains([]string{"in", "out"}, q.Direction) {
			return errors.New("правилу нужны порт, протокол TCP/UDP и направление in/out")
		}
		src, err := firewallEndpoint(q.Source)
		if err != nil {
			return err
		}
		dst, err := firewallEndpoint(q.Destination)
		if err != nil {
			return err
		}
		if src != "any" && dst != "any" && strings.Contains(src, ":") != strings.Contains(dst, ":") {
			return errors.New("разные семейства IP в одном правиле")
		}
		verb := strings.TrimSuffix(q.Action, "_port")
		c.plan.Enhanced = verb != "allow" && (q.Port == 22 || slices.Contains(q.Protected, q.Port))
		c.command("ufw.apply_rule", ufw, verb, q.Direction, "from", src, "to", dst, "port", strconv.Itoa(int(q.Port)), "proto", q.Protocol)
	case "delete_rule":
		if q.Rule < 1 || q.Rule > 99999 {
			return errors.New("требуется номер существующего правила")
		}
		c.command("ufw.delete_rule", ufw, "--force", "delete", strconv.Itoa(q.Rule))
	case "set_policy":
		if !slices.Contains([]string{"incoming", "outgoing", "routed"}, q.Direction) || !slices.Contains([]string{"allow", "deny", "reject"}, q.Policy) {
			return errors.New("недопустимая политика UFW или направление")
		}
		c.plan.Enhanced = q.Policy != "allow" || q.Direction == "incoming"
		c.command("ufw.set_policy", ufw, "default", q.Policy, q.Direction)
	case "enable", "disable", "reload":
		c.plan.Enhanced = q.Action == "enable"
		if q.Action == "enable" {
			c.command("ufw.service_action", ufw, "--force", "enable")
		} else {
			c.command("ufw.service_action", ufw, q.Action)
		}
	case "set_logging":
		if !slices.Contains([]string{"off", "on", "low", "medium", "high", "full"}, q.Logging) {
			return errors.New("недопустимый уровень журнала UFW")
		}
		c.command("ufw.service_action", ufw, "logging", q.Logging)
	default:
		return errors.New("неизвестное действие UFW")
	}
	return nil
}

var jailDuration = regexp.MustCompile(`^[1-9][0-9]{0,7}(?:[smhdw])$`)
var jailID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func securityPlan(kind string, q securityRequest) (securityCommand, error) {
	service, _, _ := strings.Cut(kind, ".")
	c := securityCommand{plan: cascadeFirewallPlan{Service: service, Action: q.Action, Title: service + " · " + q.Action, Risk: "medium", Confirmation: true, Affected: []string{service}}}
	switch {
	case service == "ufw":
		if err := firewallCommand(&c, q); err != nil {
			return c, err
		}
	case (service == "fail2ban" || service == "crowdsec") && (q.Action == "restart" || q.Action == "reload" || service == "crowdsec" && (q.Action == "enable" || q.Action == "disable")):
		verb := q.Action
		if verb == "reload" {
			verb = "reload-or-restart"
		}
		c.command(service+".service_action", "/usr/bin/systemctl", verb, service+".service")
	case service == "fail2ban" && (q.Action == "ban_ip" || q.Action == "unban_ip" || q.Action == "set_jail_param"):
		if !jailID.MatchString(q.Jail) {
			return c, errors.New("недопустимое имя jail Fail2Ban")
		}
		c.plan.RuntimeOnly = true
		c.plan.Affected = []string{"jail:" + q.Jail}
		if q.Action == "set_jail_param" {
			n, err := strconv.ParseInt(q.Value, 10, 32)
			integer := err == nil && (n >= 1 || q.Param == "bantime" && n == -1)
			duration := q.Param != "maxretry" && jailDuration.MatchString(q.Value)
			if !slices.Contains([]string{"maxretry", "bantime", "findtime"}, q.Param) || !(integer || duration) {
				return c, errors.New("проверьте имя и числовое значение параметра jail")
			}
			c.command("fail2ban.set_jail_param", "/usr/bin/fail2ban-client", "set", q.Jail, q.Param, q.Value)
		} else {
			a, err := netip.ParseAddr(q.IP)
			if err != nil || a.Zone() != "" || !a.IsGlobalUnicast() {
				return c, errors.New("требуется один действительный адрес узла")
			}
			c.command("fail2ban."+q.Action, "/usr/bin/fail2ban-client", "set", q.Jail, strings.ReplaceAll(q.Action, "_", ""), a.String())
		}
	default:
		return c, fmt.Errorf("неизвестное действие %s для %s", q.Action, service)
	}
	if c.plan.Enhanced {
		c.plan.Risk = "high"
	}
	if kind != service+".preview" && kind != c.kind {
		return c, errors.New("тип задания не соответствует действию")
	}
	return c, nil
}

type securityReceipt struct {
	Digest string                 `json:"digest"`
	Result *cascadeFirewallResult `json:"result,omitempty"`
}

func nodeSecurityAction(ctx context.Context, p nativePolicy, t productionTask) (any, error) {
	var q securityRequest
	if err := strictTask(t.Payload, &q); err != nil {
		return nil, err
	}
	c, err := securityPlan(t.Kind, q)
	if err != nil {
		return nil, err
	}
	if !p.nodeServices || p.agentID == "" {
		return nil, errors.New("действие доступно зарегистрированному агенту ноды")
	}
	if _, err = os.Stat(c.program); err != nil {
		return nil, fmt.Errorf("исполняемый файл недоступен: %s", c.program)
	}
	if c.program == "/usr/bin/systemctl" {
		if _, ok := nodeStatusCommand(ctx, "/usr/bin/systemctl", "cat", c.plan.Service+".service"); !ok {
			return nil, fmt.Errorf("служба %s не установлена", c.plan.Service)
		}
	}
	preview := strings.HasSuffix(t.Kind, ".preview")
	if !preview && (!q.Confirmed || !nativeTaskID.MatchString(t.ID) || p.ReceiptDir == "") {
		return nil, errors.New("требуется подтверждение операции")
	}
	if !preview && p.SystemdActions != nil && c.program == "/usr/bin/systemctl" && !slices.Contains(p.SystemdActions[c.plan.Service+".service"], "restart") {
		return nil, errors.New("управление службой выключено в политике ноды")
	}
	var receipt securityReceipt
	var path string
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(t.Kind+"\x00"+c.plan.Commands[0])))
	if !preview {
		lock, e := lockServiceChanges(p.ReceiptDir)
		if e != nil {
			return nil, e
		}
		defer lock.Close()
		path = filepath.Join(p.ReceiptDir, "security-"+t.ID+".json")
		b, e := readBoundedRegularFile(path, 32<<10)
		if e == nil {
			if json.Unmarshal(b, &receipt) != nil || digest != receipt.Digest {
				return nil, errors.New("идентификатор задания уже использован для другой команды")
			}
			if receipt.Result != nil {
				return *receipt.Result, nil
			}
			return nil, errors.New("выполнение было прервано: обновите состояние перед повторным изменением")
		}
		if !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
	}
	if c.kind == "ufw.service_action" && q.Action == "enable" {
		if e := guardUFWEnable(ctx); e != nil {
			return nil, e
		}
	}
	if q.Action == "delete_rule" {
		state, e := networkstatus.InspectNativeUFW(ctx)
		if e != nil {
			return nil, e
		}
		if q.Rule > len(state.Rules) {
			return nil, errors.New("правило отсутствует: обновите список UFW")
		}
		target := state.Rules[q.Rule-1]
		c.plan.Affected = []string{target.Raw}
		// A numbered rule can specify a port range, service profile or a wildcard.
		// Removing it can close management access.
		c.plan.Enhanced = managementRule(target.Action, target.To, q.Protected)
		if c.plan.Enhanced {
			c.plan.Risk = "high"
		}
	}
	if preview {
		return c.plan, nil
	}
	if c.plan.Enhanced && !q.Enhanced {
		return nil, errors.New("для этого изменения UFW требуется дополнительное подтверждение")
	}
	receipt.Digest = digest
	if err = persistServiceReceipt(p.ReceiptDir, path, receipt); err != nil {
		return nil, err
	}
	run, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	checkAPI := c.kind == "crowdsec.service_action" && (q.Action == "restart" || q.Action == "reload")
	if checkAPI {
		if err = prepareCrowdSec(run, p); err != nil {
			return nil, err
		}
	}
	cmd := exec.CommandContext(run, c.program, c.args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = time.Second
	if err = cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w", c.plan.Summary, err)
	}
	if checkAPI {
		if err = crowdSecReady(run, nodeStatusCommand); err != nil {
			return nil, err
		}
	}
	result := cascadeFirewallResult{Applied: true, CheckedAt: time.Now().UTC(), Plan: c.plan, Output: c.plan.Summary}
	receipt.Result = &result
	if err = persistServiceReceipt(p.ReceiptDir, path, receipt); err != nil {
		return nil, err
	}
	return result, nil
}

// Unknown inbound allow profiles or ranges may include an administration port.
func managementRule(action, to string, protected []uint16) bool {
	if strings.HasSuffix(action, " OUT") || !strings.HasPrefix(action, "ALLOW") && !strings.HasPrefix(action, "LIMIT") {
		return false
	}
	for _, f := range strings.Fields(to) {
		raw, proto, _ := strings.Cut(f, "/")
		if proto != "" && proto != "tcp" && proto != "udp" {
			continue
		}
		n, e := strconv.ParseUint(raw, 10, 16)
		if e != nil || n == 0 {
			continue
		}
		return proto != "udp" && (n == 22 || slices.Contains(protected, uint16(n)))
	}
	return true
}
