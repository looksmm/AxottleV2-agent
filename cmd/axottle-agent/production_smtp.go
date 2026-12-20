package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func applySMTPPolicy(ctx context.Context, p nativePolicy, raw json.RawMessage) (any, error) {
	var q struct {
		Blocked []uint16 `json:"blocked_ports"`
		Reason  string   `json:"reason,omitempty"`
	}
	if e := strictTask(raw, &q); e != nil {
		return nil, e
	}
	if len(q.Blocked) == 0 || len(q.Blocked) > 128 || slices.Contains(q.Blocked, 0) {
		return nil, errors.New("укажите от 1 до 128 действительных TCP-портов")
	}
	if !p.nodeServices || p.ReceiptDir == "" {
		return nil, errors.New("управление исходящими правилами выключено на ноде")
	}
	slices.Sort(q.Blocked)
	q.Blocked = slices.Compact(q.Blocked)
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	status, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "status")
	if !ok || !(strings.HasPrefix(status, "Status: active") || strings.HasPrefix(status, "Status: inactive")) {
		return nil, errors.New("для правил исходящей почты требуется установленный UFW")
	}
	// UFW deduplicates these persistent rules. A retry completes any ports
	// left after an interrupted request, including on an inactive firewall.
	for _, port := range q.Blocked {
		if e = runUFW(ctx, "deny", "out", strconv.Itoa(int(port))+"/tcp"); e != nil {
			return nil, fmt.Errorf("исходящий порт %d: %w", port, e)
		}
	}
	rawRules, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "show", "added")
	if !ok {
		return nil, errors.New("UFW не подтвердил сохранённые правила")
	}
	rules := map[string]bool{}
	for l := range strings.SplitSeq(rawRules, "\n") {
		l, _, _ = strings.Cut(l, " comment ")
		rules[strings.TrimSpace(l)] = true
	}
	for _, port := range q.Blocked {
		if !rules[fmt.Sprintf("ufw deny out %d/tcp", port)] {
			return nil, fmt.Errorf("правило исходящего порта %d не найдено после сохранения", port)
		}
	}
	return map[string]any{"backend": "ufw", "blocked_ports": q.Blocked, "firewall_enabled": strings.HasPrefix(status, "Status: active")}, nil
}
