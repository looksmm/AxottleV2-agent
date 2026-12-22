package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The kernel removes the element even if the agent or the panel stops.
// The dedicated chain is inert without it. Never save nft rules to disk,
// flush the ruleset or install an allow rule on cancellation.
const (
	sshPauseNFT     = "/usr/sbin/nft"
	sshPauseTable   = "axottle_ssh_pause"
	sshPauseSetup   = `create table inet axottle_ssh_pause; add set inet axottle_ssh_pause ports { type inet_service; flags timeout; }; add chain inet axottle_ssh_pause input { type filter hook input priority -10; policy accept; }; add rule inet axottle_ssh_pause input iifname != "lo" tcp dport @ports tcp flags & (syn | ack) == syn drop; `
	sshPausePlan    = "ssh-pause-plan.json"
	sshPauseApplied = "ssh-pause.json"
)

var (
	errPauseState   = errors.New("проверьте состояние временного ограничения SSH на ноде")
	errPauseRequest = errors.New("проверьте параметры временного ограничения SSH")
	errPauseActive  = errors.New("дождитесь окончания временного ограничения SSH")
)

// An action ID alone is insufficient to identify an owned rule. A journal
// must match the port, duration and the element's local ownership marker.
type sshPause struct {
	ID        string
	SSH, Port uint16
	Seconds   int
	At        int64
}

func pauseDuration(s int) bool { return s == 300 || s == 900 || s == 3600 }

func canPauseSSH() bool {
	return os.Geteuid() == 0 && nodeFileExists(sshPauseNFT) && nodeFileExists("/usr/bin/ss")
}

func (h sshHost) pauseReceipt(name string) (sshPause, error) {
	var r sshPause
	b, err := os.ReadFile(filepath.Join(h.receipts, name))
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil || strictTask(b, &r) != nil || !systemdInvocation.MatchString(r.ID) ||
		r.SSH == 0 || r.Port == 0 || r.SSH == r.Port || !pauseDuration(r.Seconds) || r.At < 1 {
		return sshPause{}, errPauseState
	}
	return r, nil
}

func (p sshPause) command(installed bool) string {
	prefix := sshPauseSetup
	if installed {
		prefix = ""
	}
	return prefix + fmt.Sprintf(`create element inet axottle_ssh_pause ports { %d timeout %ds comment "axottle_%s" }`, p.SSH, p.Seconds, p.ID)
}

// Match the complete private table, including the rule and both families.
// An unexpected shape or an extra element is not permission to change it.
// Match initial SYNs directly. If installing this rule activates conntrack,
// existing connections have no tracked state and their next data packets
// can be classified as new. Numeric nft output prints flags as bitmasks.
var pauseTablePattern = regexp.MustCompile(
	`^table inet axottle_ssh_pause \{ set ports \{ type inet_service flags timeout` +
		`(?: elements = \{ ([0-9]+) timeout ([0-9hms]+) expires ([0-9hms]+) comment "axottle_([a-f0-9]{32})" \})? \} ` +
		`chain input \{ type filter hook input priority -10; policy accept; iifname != "lo" tcp dport @ports tcp flags (?:syn / syn,ack|0x0?2 / 0x0?2,0x10) drop \} \}$`)

func (h sshHost) currentPause(ctx context.Context, r sshPause) (sshReply, bool, error) {
	out := sshReply{ID: r.ID, SSH: r.SSH, Phase: "restored"}
	start := h.now()
	raw, ok := h.run(ctx, sshPauseNFT, "-n", "-y", "list", "table", "inet", sshPauseTable)
	if !ok {
		// Differentiate a missing table (first use or reboot) from a failed
		// query. In particular do not report restored on a permission error.
		tables, listed := h.run(ctx, sshPauseNFT, "list", "tables", "inet")
		if !listed {
			return sshReply{}, false, errPauseState
		}
		for l := range strings.SplitSeq(tables, "\n") {
			f := strings.Fields(l)
			if len(f) != 0 && (len(f) != 3 || f[0] != "table" || f[1] != "inet" || f[2] == sshPauseTable) {
				return sshReply{}, false, errPauseState
			}
		}
		return out, false, nil
	}
	m := pauseTablePattern.FindStringSubmatch(strings.Join(strings.Fields(raw), " "))
	if m == nil || r.ID == "" {
		return sshReply{}, false, errPauseState
	}
	if m[1] == "" {
		return out, true, nil
	}
	total, e1 := time.ParseDuration(m[2])
	left, e2 := time.ParseDuration(m[3])
	if m[1] != strconv.Itoa(int(r.SSH)) || m[4] != r.ID || e1 != nil || e2 != nil ||
		total != time.Duration(r.Seconds)*time.Second || left <= 0 || left > total {
		return sshReply{}, false, errPauseState
	}
	out.Phase, out.Until = "locked", start.Add(left).Unix()
	return out, true, nil
}

func (h sshHost) checkSSHPause(ctx context.Context) error {
	prior, err := h.pauseReceipt(sshPauseApplied)
	if err != nil || prior.ID == "" {
		return err
	}
	res, _, err := h.currentPause(ctx, prior)
	if err != nil {
		return err
	}
	if res.Phase == "locked" {
		return errPauseActive
	}
	return nil
}

// An active SSH socket may also be held by systemd. Refuse other programs
// sharing the port and never accept a bare systemd listener as proof of SSH.
func (h sshHost) pauseListener(ctx context.Context, port uint16) bool {
	s := strconv.Itoa(int(port))
	raw, ok := h.run(ctx, "/usr/bin/ss", "-Hltnp", "sport", "=", s)
	if !ok || !sshListener(raw, s) {
		return false
	}
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		if !strings.Contains(line, `("sshd",`) {
			return false
		}
		for _, owner := range strings.Split(line, `("`)[1:] {
			if !strings.HasPrefix(owner, `sshd",`) && !strings.HasPrefix(owner, `systemd",`) {
				return false
			}
		}
	}
	return true
}

func (h sshHost) pauseSSH(ctx context.Context, q managementRequest, kind string) (sshReply, error) {
	var empty sshReply
	g := q.Guard
	plan, apply := g.Step == "lock_plan", g.Step == "lock_apply"
	status, cancel := g.Step == "lock_status", g.Step == "lock_cancel"
	if !(plan || apply || status || cancel) || len(q.Admin) > 0 ||
		(plan || status) && kind != "ufw.management.inspect" || (apply || cancel) && kind != "ufw.management.apply" ||
		(plan || apply) && !pauseDuration(g.Seconds) || (status || cancel) && g.Seconds != 0 {
		return empty, errPauseRequest
	}
	prior, err := h.pauseReceipt(sshPauseApplied)
	if err != nil {
		return empty, err
	}
	state, installed, err := h.currentPause(ctx, prior)
	if err != nil {
		return empty, err
	}
	if status || cancel || apply && g.ID == prior.ID {
		if prior.ID != g.ID || prior.SSH != q.SSH || apply && (prior.Port != q.Port || prior.Seconds != g.Seconds) {
			return empty, errPauseRequest
		}
		// A repeated apply must not extend or re-create an expired lock.
		if !cancel || state.Phase == "restored" {
			return state, nil
		}
		if q.Until < h.now().Unix() {
			return empty, errPauseRequest
		}
		h.run(ctx, sshPauseNFT, fmt.Sprintf("delete element inet axottle_ssh_pause ports { %d }", prior.SSH))
		state, _, err = h.currentPause(ctx, prior)
		if err != nil || state.Phase != "restored" {
			return empty, errPauseState
		}
		return state, nil
	}
	if state.Phase == "locked" {
		if plan && state.SSH == q.SSH {
			return state, nil
		}
		return empty, errPauseActive
	}
	if previous, err := h.prior(); err != nil || previous.Phase == "pending" {
		return empty, errors.New("сначала завершите ограничение SSH по IP")
	}
	if prior.ID == g.ID || !h.pauseListener(ctx, q.SSH) {
		return empty, errors.New("проверьте порт SSH и повторите проверку на ноде")
	}
	next := sshPause{g.ID, q.SSH, q.Port, g.Seconds, h.now().Unix()}
	batch := next.command(installed)
	if _, ok := h.run(ctx, sshPauseNFT, "-c", batch); !ok {
		return empty, errors.New("локальный таймер nftables недоступен")
	}
	if plan {
		if _, e := os.Lstat(filepath.Join(h.runtime, "axottle-ssh-backup-"+g.ID)); !errors.Is(e, os.ErrNotExist) {
			return empty, errPauseRequest
		}
		if err := persistServiceReceipt(h.receipts, filepath.Join(h.receipts, sshPausePlan), next); err != nil {
			return empty, errPauseState
		}
		return sshReply{ID: g.ID, SSH: q.SSH, Phase: "ready"}, nil
	}
	prepared, err := h.pauseReceipt(sshPausePlan)
	now := h.now().Unix()
	if err != nil || prepared.ID != next.ID || prepared.SSH != next.SSH || prepared.Port != next.Port ||
		prepared.Seconds != next.Seconds || now < prepared.At || now-prepared.At > 600 || q.Until < now {
		return empty, errPauseRequest
	}
	if !h.approved(g.ID, "backup") {
		return empty, errors.New("подтвердите резервную консоль на ноде")
	}
	// Record intent before the single atomic nft transaction. A lost
	// response is resolved by re-reading the kernel, never by extending it.
	if err := persistServiceReceipt(h.receipts, filepath.Join(h.receipts, sshPauseApplied), next); err != nil {
		return empty, errPauseState
	}
	h.run(ctx, sshPauseNFT, batch)
	state, _, err = h.currentPause(ctx, next)
	if err != nil || state.Phase != "locked" {
		return empty, errPauseState
	}
	return state, nil
}
