package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Only remove exact, unconditional rules. Neither ranges, comments nor
// operator-managed source rules are candidates for deletion.
type managementRequest struct {
	Guard   *sshChange   `json:"ssh_guard,omitempty"`
	Port    uint16       `json:"node_port"`
	SSH     uint16       `json:"ssh_port"`
	API     []netip.Addr `json:"api_sources"`
	Admin   []netip.Addr `json:"ssh_sources"`
	Cleanup bool         `json:"cleanup_starter"`
	Until   int64        `json:"deadline"`
}
type managementState struct {
	Guarded bool         `json:"ssh_guarded,omitempty"`
	Active  bool         `json:"active"`
	Free    bool         `json:"free_1234"`
	Peers   []netip.Addr `json:"api_peers"`
	Broad   []string     `json:"open_rules"`
	Removed []string     `json:"removed"`
	API     []string     `json:"allowed_api"`
}
type managementRunner func(context.Context, string, ...string) (string, bool)

func managementPeers(raw, port string, ssh bool) []netip.Addr {
	var peers []netip.Addr
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		if ssh && !strings.Contains(line, `("sshd`) || !ssh && !strings.Contains(line, `("rw-node",`) && !strings.Contains(line, `("remnanode",`) {
			continue
		}
		for i, s := range f {
			if i < 2 || i+1 >= len(f) || !strings.HasSuffix(s, ":"+port) {
				continue
			}
			ap, err := netip.ParseAddrPort(f[i+1])
			if err != nil {
				continue
			}
			ip := ap.Addr().Unmap()
			if cascadeAddress(ip) && !slices.Contains(peers, ip) {
				peers = append(peers, ip)
			}
			break
		}
	}
	return peers
}
func exactPublic(added, rule string) bool {
	for l := range strings.SplitSeq(added, "\n") {
		if strings.TrimSpace(l) == "ufw allow "+rule {
			return true
		}
	}
	return false
}
func sourceRule(ip netip.Addr, port uint16) string {
	return fmt.Sprintf("from %s to any port %d proto tcp", ip, port)
}
func managementLive(raw string) map[string]bool {
	m := map[string]bool{}
	for l := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(strings.ReplaceAll(l, " (v6)", ""))
		if len(f) < 4 || f[1] != "ALLOW" || f[2] != "IN" {
			continue
		}
		if f[3] == "Anywhere" {
			m[f[0]] = true
			continue
		}
		ip, e := netip.ParseAddr(f[3])
		p, err := strconv.ParseUint(strings.TrimSuffix(f[0], "/tcp"), 10, 16)
		if e == nil && err == nil && strings.HasSuffix(f[0], "/tcp") {
			m[sourceRule(ip, uint16(p))] = true
		}
	}
	return m
}
func checkSources(ips, peers []netip.Addr, ssh bool) error {
	if len(ips) == 0 {
		return nil
	}
	if len(ips) > 16 || len(peers) == 0 {
		return errors.New("нет подтверждённого подключения к службе")
	}
	for i, v := range ips {
		if !cascadeAddress(v) || slices.Contains(ips[:i], v) || !ssh && !slices.Contains(peers, v) {
			return errors.New("адрес не подтверждён активным соединением Remnanode")
		}
	}
	for _, v := range peers {
		if !slices.Contains(ips, v) {
			return errors.New("список не включает активный источник. Проверьте подключения")
		}
	}
	return nil
}
func managePorts(ctx context.Context, p nativePolicy, t productionTask, scoped bool) (any, error) {
	var q managementRequest
	if !p.nodeServices || p.agentID == "" || p.ReceiptDir == "" || !nativeTaskID.MatchString(t.ID) || strictTask(t.Payload, &q) != nil {
		return nil, errors.New("для проверки нужен зарегистрированный агент ноды")
	}
	if q.Guard != nil && strings.HasPrefix(q.Guard.Step, "lock_") && (!scoped || !canPauseSSH()) {
		return nil, errors.New("временное ограничение SSH недоступно для этого агента")
	}
	lock, err := lockServiceChanges(p.ReceiptDir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if q.Guard != nil {
		return (sshHost{p.ReceiptDir, "/etc/systemd/system", "/run", nodeStatusCommand, time.Now}).execute(ctx, q, t.Kind)
	}
	if len(q.Admin) > 0 {
		return nil, errors.New("для SSH нужны локальное подтверждение и таймер отката")
	}
	st, err := changeManagement(ctx, q, t.Kind == "ufw.management.apply", nodeStatusCommand)
	st.Guarded = true
	return st, err
}
func changeManagement(ctx context.Context, q managementRequest, apply bool, run managementRunner) (managementState, error) {
	var st managementState
	if apply && (q.Until < time.Now().Unix() || q.Until > time.Now().Add(3*time.Minute).Unix()) {
		return st, errors.New("срок подтверждения истёк")
	}
	if q.Port == q.SSH && (q.Port != 0 || !q.Cleanup) || q.Port == 0 && len(q.API) > 0 || q.SSH == 0 && len(q.Admin) > 0 || q.Cleanup && (q.Port == 1234 || q.SSH == 1234) {
		return st, errors.New("несовместимые порты")
	}
	sockets := func(port uint16, ssh bool) []netip.Addr {
		if port == 0 {
			return nil
		}
		s := strconv.Itoa(int(port))
		raw, ok := run(ctx, "ss", "-Htnp", "state", "established", "sport", "=", s)
		if !ok {
			return nil
		}
		return managementPeers(raw, s, ssh)
	}
	free := func() bool {
		raw, ok := run(ctx, "ss", "-Hantu", "sport", "=", "1234")
		return ok && strings.TrimSpace(raw) == ""
	}
	st.Peers = sockets(q.Port, false)
	st.Free = free()
	const ufw = "/usr/sbin/ufw"
	status, ok := run(ctx, ufw, "status", "verbose")
	st.Active = ok && strings.HasPrefix(status, "Status: active")
	if !st.Active {
		if raw, ok := run(ctx, "nft", "-s", "list", "chain", "inet", "axottle_management", "input"); ok {
			for _, ip := range st.Peers {
				if !ip.Is4() {
					continue
				}
				expected := fmt.Sprintf(`table inet axottle_management { chain input { type filter hook input priority filter - 6; policy accept; iifname "lo" return ip saddr %s tcp dport %d counter return tcp dport %d counter drop } }`, ip, q.Port, q.Port)
				if strings.Join(strings.Fields(raw), " ") == expected {
					st.API = append(st.API, ip.String())
				}
			}
		}
		if !apply {
			return st, nil
		}
		return st, errors.New("UFW не активен. Правила не менялись")
	}
	if !strings.Contains(status, "Default: deny (incoming)") {
		return st, errors.New("входящие подключения по умолчанию не запрещены")
	}
	added, ok := run(ctx, ufw, "show", "added")
	if !ok {
		return st, errors.New("нет списка правил UFW")
	}
	live := managementLive(status)
	var allow, drop []string
	for _, d := range []struct {
		port uint16
		ips  []netip.Addr
		ssh  bool
	}{{q.Port, q.API, false}, {q.SSH, q.Admin, true}} {
		if d.port == 0 {
			continue
		}
		rule := fmt.Sprintf("%d/tcp", d.port)
		if !d.ssh {
			for _, v := range st.Peers {
				if live[sourceRule(v, d.port)] {
					st.API = append(st.API, v.String())
				}
			}
		}
		if exactPublic(added, rule) {
			st.Broad = append(st.Broad, rule)
		}
		if !apply || len(d.ips) == 0 {
			continue
		}
		if err := checkSources(d.ips, sockets(d.port, d.ssh), d.ssh); err != nil {
			return st, err
		}
		if !exactPublic(added, rule) {
			for _, ip := range d.ips {
				if !live[sourceRule(ip, d.port)] {
					return st, errors.New("нет отдельного общего правила для замены")
				}
			}
			continue
		}
		for _, ip := range d.ips {
			allow = append(allow, sourceRule(ip, d.port))
		}
		drop = append(drop, rule)
	}
	for _, r := range []string{"1234/tcp", "1234/udp"} {
		if exactPublic(added, r) {
			st.Broad = append(st.Broad, r)
			if q.Cleanup {
				drop = append(drop, r)
			}
		}
	}
	if !apply {
		return st, nil
	}
	if q.Cleanup && !st.Free {
		return st, errors.New("порт 1234 используется")
	}
	for _, rule := range allow {
		if live[rule] {
			continue
		}
		if _, ok = run(ctx, ufw, append([]string{"allow"}, strings.Fields(rule)...)...); !ok {
			return st, errors.New("не удалось добавить адрес источника")
		}
	}
	verify := func(removed []string) bool {
		out, ok := run(ctx, ufw, "status", "verbose")
		if !ok || !strings.HasPrefix(out, "Status: active") {
			return false
		}
		actual := managementLive(out)
		for _, r := range allow {
			if !actual[r] {
				return false
			}
		}
		for _, r := range removed {
			if actual[r] {
				return false
			}
		}
		return true
	}
	if !verify(nil) {
		return st, errors.New("UFW не подтвердил разрешение для источника")
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
		defer cancel()
		for _, r := range st.Removed {
			run(clean, ufw, "allow", r)
		}
	}()
	for _, r := range drop {
		if strings.HasPrefix(r, "1234/") && !free() {
			return st, errors.New("порт 1234 занят")
		}
		if time.Now().Unix() > q.Until {
			return st, errors.New("срок подтверждения истёк")
		}
		st.Removed = append(st.Removed, r)
		if _, ok = run(ctx, ufw, "--force", "delete", "allow", r); !ok {
			return st, errors.New("ошибка удаления правила UFW")
		}
	}
	if !verify(st.Removed) {
		return st, errors.New("не пройдена итоговая проверка фильтра")
	}
	committed = true
	return st, nil
}
