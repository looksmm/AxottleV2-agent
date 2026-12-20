package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Bootstrap is limited to a fresh firewall. An operator's rules, even if
// inactive, may constrain SSH by source or depend on rule ordering.
type bootstrapFirewall struct {
	SSHFrom   []netip.Addr `json:"ssh_sources"`
	NodeFrom  []netip.Addr `json:"api_sources"`
	SSH       uint16       `json:"ssh_port"`
	Node      uint16       `json:"node_port"`
	HTTP      bool         `json:"http"`
	HTTPS     bool         `json:"https"`
	Confirmed bool         `json:"confirmed"`
	Inbounds  []struct {
		Port     uint16 `json:"port"`
		Protocol string `json:"protocol"`
	} `json:"inbounds"`
}

func (b bootstrapFirewall) rules() ([]string, error) {
	if !b.Confirmed || b.SSH == 0 || b.Node == 0 || b.Node == b.SSH || len(b.Inbounds) > 512 {
		return nil, errors.New("не подтверждены параметры UFW или порты SSH и Remnanode")
	}
	var rules []string
	seen := map[string]bool{}
	add := func(port uint16, protocol string) {
		s := strconv.Itoa(int(port)) + "/" + protocol
		if !seen[s] {
			rules = append(rules, s)
			seen[s] = true
		}
	}
	for _, item := range []struct {
		port uint16
		ips  []netip.Addr
	}{{b.SSH, b.SSHFrom}, {b.Node, b.NodeFrom}} {
		if len(item.ips) == 0 {
			add(item.port, "tcp")
			continue
		}
		if len(item.ips) > 16 {
			return nil, errors.New("слишком много адресов")
		}
		for _, ip := range item.ips {
			if !cascadeAddress(ip) {
				return nil, errors.New("неверный адрес источника")
			}
			r := sourceRule(ip, item.port)
			if !seen[r] {
				seen[r] = true
				rules = append(rules, r)
			}
		}
	}
	if b.HTTP {
		add(80, "tcp")
	}
	if b.HTTPS {
		add(443, "tcp")
	}
	for _, in := range b.Inbounds {
		if in.Port == b.Node || in.Port == b.SSH || in.Port == 0 || (in.Protocol != "tcp" && in.Protocol != "udp") {
			return nil, errors.New("неверный порт или протокол входа")
		}
		add(in.Port, in.Protocol)
	}
	return rules, nil
}

func bootstrapUFW(ctx context.Context, p nativePolicy, t productionTask) (any, error) {
	var q bootstrapFirewall
	if !p.nodeServices || p.agentID == "" || p.ReceiptDir == "" || !nativeTaskID.MatchString(t.ID) || strictTask(t.Payload, &q) != nil {
		return nil, errors.New("для настройки UFW нужен зарегистрированный агент ноды")
	}
	rules, err := q.rules()
	if err != nil {
		return nil, err
	}
	lock, err := lockServiceChanges(p.ReceiptDir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if !nodeFileExists("/usr/sbin/ufw") {
		if !p.manageNodePackages {
			return nil, errors.New("установка UFW запрещена политикой ноды")
		}
		if _, _, err := systemPackages().ensure(ctx, "ufw"); err != nil {
			return nil, err
		}
	}
	port := strconv.Itoa(int(q.SSH))
	// Check actual socket ownership too (including systemd socket activation).
	sockets, ok := nodeStatusCommand(ctx, "ss", "-Hltnp", "sport", "=", port)
	if !ok || !sshListener(sockets, port) {
		return nil, errors.New("не подтверждён слушатель SSH на TCP/" + port)
	}
	if len(q.SSHFrom) > 0 {
		raw, ok := nodeStatusCommand(ctx, "ss", "-Htnp", "state", "established", "sport", "=", port)
		if !ok || checkSources(q.SSHFrom, managementPeers(raw, port, true), true) != nil {
			return nil, errors.New("добавьте в список SSH адрес панели и всех активных SSH-подключений")
		}
	}
	return configureFreshFirewall(ctx, rules, func(c context.Context, args ...string) (string, bool) {
		return nodeStatusCommand(c, "/usr/sbin/ufw", args...)
	}, guardUFWEnable)
}
func sshListener(raw, port string) bool {
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[0] != "LISTEN" || !strings.HasSuffix(f[3], ":"+port) || !strings.Contains(line, `("sshd",`) && !strings.Contains(line, `("systemd",`) {
			continue
		}
		addr := strings.Trim(strings.TrimSuffix(f[3], ":"+port), "[]")
		ip, err := netip.ParseAddr(addr)
		if addr == "*" || err == nil && !ip.IsLoopback() {
			return true
		}
	}
	return false
}

func configureFreshFirewall(ctx context.Context, rules []string, run func(context.Context, ...string) (string, bool), guard func(context.Context) error) (any, error) {
	status, ok := run(ctx, "status")
	if !ok {
		return nil, errors.New("не удалось проверить UFW")
	}
	if strings.HasPrefix(status, "Status: active") {
		return map[string]any{"active": true, "changed": false, "existing": true}, nil
	}
	if !strings.HasPrefix(status, "Status: inactive") {
		return nil, errors.New("неизвестное состояние UFW")
	}
	added, ok := run(ctx, "show", "added")
	if !ok {
		return nil, errors.New("не удалось прочитать постоянные правила UFW")
	}
	for line := range strings.SplitSeq(added, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && line != "(None)" && !strings.HasPrefix(line, "Added user rules") {
			return nil, errors.New("есть сохранённые правила UFW. Проверьте их в карточке ноды перед включением")
		}
	}
	// Roll back only our own rules on a fresh machine, never reset UFW.
	var written []string
	attempted, committed := false, false
	defer func() {
		if committed {
			return
		}
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if attempted {
			if _, ok := run(clean, "--force", "disable"); !ok {
				return
			}
		}
		for i := len(written) - 1; i >= 0; i-- {
			run(clean, append([]string{"--force", "delete", "allow"}, strings.Fields(written[i])...)...)
		}
	}()
	for _, rule := range rules {
		if _, ok = run(ctx, append([]string{"allow"}, strings.Fields(rule)...)...); !ok {
			return nil, fmt.Errorf("не удалось разрешить %s в UFW", rule)
		}
		written = append(written, rule)
	}
	if err := guard(ctx); err != nil {
		return nil, err
	}
	attempted = true
	if _, ok = run(ctx, "--force", "enable"); !ok {
		return nil, errors.New("не удалось включить UFW")
	}
	out, ok := run(ctx, "status", "verbose")
	if !ok || !strings.HasPrefix(out, "Status: active") || !strings.Contains(out, "Default: deny (incoming), allow (outgoing)") {
		return nil, errors.New("не подтверждена фильтрация UFW с запретом входящих и разрешением исходящих соединений")
	}
	live := managementLive(out)
	for _, rule := range rules {
		if !live[rule] {
			return nil, fmt.Errorf("UFW не подтвердил правило %s", rule)
		}
	}
	committed = true
	return map[string]any{"active": true, "changed": true, "allowed": rules}, nil
}
