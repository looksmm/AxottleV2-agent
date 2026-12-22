package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A restricted SSH rule is a temporary proposal until a local administrator
// confirms it. Neither the web process nor this agent needs to stay running.
type sshChange struct {
	ID      string `json:"id"`
	Step    string `json:"step"`
	Seconds int    `json:"seconds,omitempty"`
}
type sshReply struct {
	ID    string `json:"id"`
	SSH   uint16 `json:"ssh_port"`
	Phase string `json:"phase"`
	Until int64  `json:"rollback_at,omitempty"`
}
type sshJournal struct {
	sshReply
	Sources  []netip.Addr
	Sessions []netip.AddrPort
}
type sshHost struct {
	receipts, units, runtime string
	run                      managementRunner
	now                      func() time.Time
}

func (h sshHost) marker(id, phase string) string {
	return filepath.Join(h.units, ".axottle-ssh-"+id+"."+phase)
}
func (h sshHost) approved(id, phase string) bool {
	path := filepath.Join(h.runtime, "axottle-ssh-"+phase+"-"+id)
	f, err := os.Lstat(path)
	if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0022 != 0 || f.Size() != 0 {
		return false
	}
	stat, ok := f.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && os.Remove(path) == nil
}
func (h sshHost) sessions(ctx context.Context, port uint16) ([]netip.AddrPort, error) {
	s := strconv.Itoa(int(port))
	raw, ok := h.run(ctx, "ss", "-Htnp", "state", "established", "sport", "=", s)
	if !ok {
		return nil, errors.New("не удалось проверить SSH")
	}
	var sessions []netip.AddrPort
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || !strings.Contains(line, `("sshd`) {
			return nil, errors.New("нужно действующее SSH-подключение")
		}
		var found bool
		for i := 2; i+1 < len(f); i++ {
			if !strings.HasSuffix(f[i], ":"+s) {
				continue
			}
			v, err := netip.ParseAddrPort(f[i+1])
			if err != nil || !cascadeAddress(v.Addr().Unmap()) {
				return nil, errors.New("проверьте активные подключения SSH")
			}
			sessions = append(sessions, netip.AddrPortFrom(v.Addr().Unmap(), v.Port()))
			found = true
			break
		}
		if !found || len(sessions) > 128 {
			return nil, errors.New("неизвестный состав подключений SSH")
		}
	}
	return sessions, nil
}
func (h sshHost) system(ctx context.Context, args ...string) bool {
	_, ok := h.run(ctx, "/usr/bin/systemctl", args...)
	return ok
}
func (h sshHost) armed(ctx context.Context, id string) bool {
	unit := "axottle-ssh-" + id + ".timer"
	return h.system(ctx, "is-enabled", "--quiet", unit) && h.system(ctx, "is-active", "--quiet", unit)
}
func createSSHFile(path, data string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.WriteString(data); err != nil {
		return err
	}
	return f.Sync()
}
func (h sshHost) arm(ctx context.Context, j sshJournal) error {
	unit := "axottle-ssh-" + j.ID
	pending := h.marker(j.ID, "pending")
	// A persistent timer is rearmed after a reboot. Only the exact public
	// rule previously observed may be restored, never a caller-provided command.
	service := fmt.Sprintf(`[Unit]
Description=Restore original SSH access
After=ufw.service
ConditionPathExists=%s
[Service]
Type=oneshot
ExecStart=/usr/sbin/ufw allow %d/tcp
ExecStartPost=/usr/bin/mv -- %s %s
Restart=on-failure
RestartSec=10s
`, pending, j.SSH, pending, h.marker(j.ID, "restored"))
	const timer = `[Unit]
Description=Expire unconfirmed SSH change
[Timer]
OnActiveSec=240s
AccuracySec=1s
[Install]
WantedBy=timers.target
`
	if err := createSSHFile(filepath.Join(h.units, unit+".service"), service); err != nil {
		return err
	}
	if err := createSSHFile(filepath.Join(h.units, unit+".timer"), timer); err != nil {
		return err
	}
	if err := persistServiceReceipt(h.units, pending, true); err != nil {
		return err
	}
	if err := persistServiceReceipt(h.receipts, filepath.Join(h.receipts, "ssh-guard.json"), j); err != nil {
		return err
	}
	if !h.system(ctx, "daemon-reload") || !h.system(ctx, "enable", "--now", unit+".timer") || !h.armed(ctx, j.ID) {
		// Access has not yet been changed.
		os.Rename(pending, h.marker(j.ID, "restored"))
		return errors.New("локальный таймер отката не подтверждён")
	}
	return nil
}
func (h sshHost) removeTimer(ctx context.Context, id string) {
	unit := "axottle-ssh-" + id
	if !h.system(ctx, "disable", "--now", unit+".timer") {
		return
	}
	os.Remove(filepath.Join(h.units, unit+".timer"))
	os.Remove(filepath.Join(h.units, unit+".service"))
	h.system(ctx, "daemon-reload")
}
func (h sshHost) prior() (sshJournal, error) {
	var j sshJournal
	b, err := os.ReadFile(filepath.Join(h.receipts, "ssh-guard.json"))
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil || json.Unmarshal(b, &j) != nil || !systemdInvocation.MatchString(j.ID) || j.SSH == 0 {
		return j, errors.New("проверьте журнал SSH на ноде")
	}
	for _, phase := range []string{"restored", "confirmed", "pending"} {
		if nodeFileExists(h.marker(j.ID, phase)) {
			j.Phase = phase
			return j, nil
		}
	}
	return j, errors.New("не подтверждено состояние таймера SSH")
}
func (h sshHost) verify(ctx context.Context, j sshJournal) bool {
	raw, ok := h.run(ctx, "/usr/sbin/ufw", "status", "verbose")
	if !ok || !strings.HasPrefix(raw, "Status: active") || !strings.Contains(raw, "Default: deny (incoming)") {
		return false
	}
	live := managementLive(raw)
	if live[fmt.Sprintf("%d/tcp", j.SSH)] {
		return false
	}
	for _, ip := range j.Sources {
		if !live[sourceRule(ip, j.SSH)] {
			return false
		}
	}
	return len(j.Sources) > 0
}
func (h sshHost) execute(ctx context.Context, q managementRequest, kind string) (sshReply, error) {
	g := q.Guard
	var empty sshReply
	if g == nil || !systemdInvocation.MatchString(g.ID) || q.Cleanup || len(q.API) > 0 || q.Port == 0 || q.Port == q.SSH || q.SSH == 0 ||
		q.Until < h.now().Unix() || q.Until > h.now().Unix()+90 {
		return empty, errors.New("проверьте параметры SSH")
	}
	if strings.HasPrefix(g.Step, "lock_") {
		return h.pauseSSH(ctx, q, kind)
	}
	if g.Seconds != 0 ||
		(g.Step == "plan" || g.Step == "status") != (kind == "ufw.management.inspect") ||
		(g.Step == "apply") != (len(q.Admin) > 0) {
		return empty, errors.New("проверьте параметры SSH")
	}
	if g.Step == "plan" || g.Step == "apply" || g.Step == "confirm" {
		if err := h.checkSSHPause(ctx); err != nil {
			return empty, err
		}
	}
	j, err := h.prior()
	if err != nil {
		return empty, err
	}
	if g.Step == "plan" && j.Phase != "pending" {
		if _, err := h.sessions(ctx, q.SSH); err != nil {
			return empty, err
		}
		st, err := changeManagement(ctx, q, false, h.run)
		if err != nil || !st.Active || !slices.Contains(st.Broad, fmt.Sprintf("%d/tcp", q.SSH)) {
			return empty, errors.New("нет общего правила SSH для замены")
		}
		return sshReply{ID: g.ID, SSH: q.SSH, Phase: "ready"}, nil
	}
	if g.Step == "status" || g.Step == "plan" || g.Step == "confirm" || g.Step == "apply" && g.ID == j.ID {
		if j.SSH != q.SSH || g.Step != "plan" && j.ID != g.ID {
			return empty, errors.New("другая операция SSH")
		}
		if j.Phase == "confirmed" && !h.verify(ctx, j) {
			return empty, errors.New("правила SSH изменились")
		}
		if j.Phase == "restored" {
			raw, ok := h.run(ctx, "/usr/sbin/ufw", "status", "verbose")
			if !ok || !managementLive(raw)[fmt.Sprintf("%d/tcp", j.SSH)] {
				return empty, errors.New("проверьте восстановление SSH")
			}
		}
		if j.Phase != "pending" || g.Step != "confirm" {
			return j.sshReply, nil
		}
		sessions, err := h.sessions(ctx, q.SSH)
		if err != nil {
			return empty, err
		}
		fresh := false
		for _, peer := range sessions {
			if !slices.Contains(j.Sources, peer.Addr()) {
				return empty, errors.New("изменились подключения SSH")
			}
			fresh = fresh || !slices.Contains(j.Sessions, peer)
		}
		if !fresh || !h.armed(ctx, j.ID) || !h.verify(ctx, j) || h.now().Unix()+20 >= j.Until ||
			!h.approved(j.ID, "confirm") {
			return empty, errors.New("откройте новый сеанс SSH и подтвердите доступ на ноде")
		}
		// Atomically invalidate the rollback condition before disabling its timer.
		if err := os.Rename(h.marker(j.ID, "pending"), h.marker(j.ID, "confirmed")); err != nil {
			return empty, err
		}
		h.removeTimer(ctx, j.ID)
		j.Phase = "confirmed"
		return j.sshReply, nil
	}
	if g.Step != "apply" || j.Phase == "pending" {
		return empty, errors.New("не завершена предыдущая операция SSH")
	}
	st, err := changeManagement(ctx, q, false, h.run)
	if err != nil || !st.Active || !slices.Contains(st.Broad, fmt.Sprintf("%d/tcp", q.SSH)) {
		return empty, errors.New("общего правила SSH нет")
	}
	sessions, err := h.sessions(ctx, q.SSH)
	if err != nil {
		return empty, err
	}
	var ips []netip.Addr
	for _, session := range sessions {
		ips = append(ips, session.Addr())
	}
	if err = checkSources(q.Admin, ips, true); err != nil {
		return empty, err
	}
	if _, err := os.Lstat(filepath.Join(h.runtime, "axottle-ssh-confirm-"+g.ID)); !errors.Is(err, os.ErrNotExist) {
		return empty, errors.New("повторите проверку нового входа после изменения")
	}
	if !h.approved(g.ID, "backup") {
		return empty, errors.New("подтвердите резервную консоль на ноде")
	}
	j = sshJournal{sshReply: sshReply{ID: g.ID, SSH: q.SSH, Phase: "pending", Until: h.now().Unix() + 240}, Sources: q.Admin, Sessions: sessions}
	if err = h.arm(ctx, j); err != nil {
		return empty, err
	}
	st, err = changeManagement(ctx, q, true, h.run)
	if err != nil || !slices.Contains(st.Removed, fmt.Sprintf("%d/tcp", q.SSH)) || !h.verify(ctx, j) {
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		h.system(clean, "start", "axottle-ssh-"+j.ID+".service")
		return empty, errors.New("ограничение не подтверждено, проверьте откат")
	}
	return j.sshReply, nil
}
