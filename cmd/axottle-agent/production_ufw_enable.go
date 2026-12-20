package main

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Only allow enabling a previously inactive deny-by-default firewall when a
// persistent inbound SSH allowance exists. A source-restricted rule suffices.
func allowsSSH(added string, ports []string) bool {
	for l := range strings.SplitSeq(added, "\n") {
		l, _, _ = strings.Cut(l, " comment ")
		f := strings.Fields(strings.ReplaceAll(l, "'", ""))
		if len(f) < 3 || f[0] != "ufw" || f[1] != "allow" && f[1] != "limit" {
			continue
		}
		f = f[2:]
		if f[0] == "out" || slices.Contains(f, "udp") {
			continue
		}
		if f[0] == "in" {
			f = f[1:]
		}
		if len(f) == 1 {
			if f[0] == "OpenSSH" && slices.Contains(ports, "22") || slices.Contains(ports, strings.TrimSuffix(f[0], "/tcp")) {
				return true
			}
		}
		to := slices.Index(f, "to")
		if to >= 0 {
			for i := to + 2; i+1 < len(f); i++ {
				if f[i] == "port" && slices.Contains(ports, f[i+1]) || f[i] == "app" && f[i+1] == "OpenSSH" && slices.Contains(ports, "22") {
					return true
				}
			}
		}
	}
	return false
}
func guardUFWEnable(ctx context.Context) error {
	status, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "status")
	if !ok {
		return errors.New("не удалось проверить состояние UFW перед включением")
	}
	if strings.HasPrefix(status, "Status: active") {
		return nil
	}
	if !strings.HasPrefix(status, "Status: inactive") {
		return errors.New("неизвестное состояние UFW")
	}
	ports := []string{}
	settings, _ := nodeStatusCommand(ctx, "/usr/sbin/sshd", "-T")
	for l := range strings.SplitSeq(settings, "\n") {
		key, v, _ := strings.Cut(l, " ")
		if key == "port" {
			if n, e := strconv.ParseUint(v, 10, 16); e == nil && n != 0 {
				ports = append(ports, v)
			}
		}
	}
	if len(ports) == 0 {
		ports = []string{"22"}
	}
	added, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "show", "added")
	if !ok || !allowsSSH(added, ports) {
		return errors.New("перед включением UFW добавьте входящее правило TCP для SSH с адреса управления на порт " + strings.Join(ports, ", "))
	}
	return nil
}

func reloadActiveUFW(ctx context.Context, p nativePolicy, t productionTask) (restartOutcome, error) {
	before, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "status")
	if !ok || !strings.HasPrefix(before, "Status: active") {
		return restartOutcome{}, errors.New("UFW не активен. Проверьте правила SSH и включите фильтрацию в карточке UFW")
	}
	t.Kind = "ufw.service_action"
	t.Payload = []byte(`{"action":"reload","confirmed":true}`)
	if _, err := nodeSecurityAction(ctx, p, t); err != nil {
		return restartOutcome{}, err
	}
	after, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "status")
	if !ok || !strings.HasPrefix(after, "Status: active") {
		return restartOutcome{}, errors.New("UFW не подтвердил фильтрацию после перечитывания правил")
	}
	return restartOutcome{"ufw.service", "Правила UFW перечитаны. Фильтрация активна."}, nil
}
