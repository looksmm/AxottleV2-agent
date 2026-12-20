package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type securitySystemctl func(context.Context, ...string) (string, error)

func (p nativePolicy) allowsSecurityStart(unit string) bool {
	return (unit == "fail2ban.service" || unit == "crowdsec.service") &&
		p.nodeServices && nativeTaskID.MatchString(p.agentID) &&
		slices.Contains(p.SystemdActions[unit], "start") && p.validateRestarts() == nil
}

func securityUnitReport(ctx context.Context, p nativePolicy, run securitySystemctl, found func(string) bool) map[string]any {
	f2b, f2bActive := securityUnitState(ctx, p, "fail2ban.service", run)
	crowd, crowdActive := securityUnitState(ctx, p, "crowdsec.service", run)
	return map[string]any{
		"fail2ban_present": found("fail2ban-client"), "fail2ban_active": f2bActive, "fail2ban_unit": f2b,
		"crowdsec_present": found("cscli"), "crowdsec_active": crowdActive, "crowdsec_unit": crowd,
	}
}

// Keep the legacy running flag separate. A running service may be disabled
// at boot or outside the local start policy. Neither is eligible for recovery.
func securityUnitState(ctx context.Context, p nativePolicy, unit string, run securitySystemctl) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	const fields = "Id,LoadState,UnitFileState,ActiveState,CanStart,RefuseManualStart"
	raw, err := run(ctx, "show", "--no-pager", "--property="+fields, "--", unit)
	if err != nil || ctx.Err() != nil {
		return "unknown", false
	}
	props := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if _, duplicate := props[k]; !ok || duplicate {
			return "unknown", false
		}
		props[k] = v
	}
	if props["Id"] != unit {
		return "unknown", false
	}
	active := props["ActiveState"] == "active"
	load, file := props["LoadState"], props["UnitFileState"]
	switch {
	case load == "not-found":
		return "absent", false
	case load == "masked" || file == "masked" || file == "masked-runtime" || file == "disabled":
		return "disabled", active
	case load != "loaded" || file != "enabled":
		return "unknown", active
	case props["ActiveState"] == "inactive":
		return "stopped", false
	case !active && props["ActiveState"] != "failed":
		return "unknown", false
	case !p.allowsSecurityStart(unit) || props["CanStart"] == "no" || props["RefuseManualStart"] == "yes":
		return "forbidden", active
	case props["CanStart"] != "yes" || props["RefuseManualStart"] != "no":
		return "unknown", active
	case active:
		return "healthy", true
	default:
		return "failed", false
	}
}

type securityRecoveryReceipt struct {
	Agent, Service string
	ExpiresAt      int64
	Verified       bool
}

func recoverSecurityService(ctx context.Context, p nativePolicy, t productionTask, run securitySystemctl) (map[string]string, error) {
	var q struct {
		Service   string `json:"service"`
		Confirmed bool   `json:"confirmed"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if strictTask(t.Payload, &q) != nil || !q.Confirmed || !nativeTaskID.MatchString(t.ID) || !p.allowsSecurityStart(q.Service+".service") {
		return nil, errors.New("security recovery requires a confirmed service and local start permission")
	}
	now := time.Now().Unix()
	if q.ExpiresAt <= now || q.ExpiresAt > now+120 {
		return nil, errors.New("invalid security recovery deadline")
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(q.ExpiresAt, 0))
	defer cancel()
	lock, err := lockServiceChanges(p.ReceiptDir)
	if err != nil {
		return nil, errors.New("security recovery lock unavailable")
	}
	defer lock.Close()
	unit := q.Service + ".service"
	path := filepath.Join(p.ReceiptDir, "ids-recovery-"+t.ID+".json")
	receipt := securityRecoveryReceipt{Agent: p.agentID, Service: q.Service, ExpiresAt: q.ExpiresAt}
	result := map[string]string{"service": q.Service, "state": "healthy"}
	raw, err := readBoundedRegularFile(path, 1024)
	if err == nil {
		var old securityRecoveryReceipt
		if strictTask(raw, &old) != nil || old.Agent != receipt.Agent || old.Service != receipt.Service || old.ExpiresAt != receipt.ExpiresAt || !old.Verified {
			return nil, errors.New("security recovery receipt does not confirm this operation")
		}
		return result, nil
	}
	// Record intent before the final observation. A crash or uncertain
	// outcome must never turn delivery of the same ID into a second start.
	if !errors.Is(err, os.ErrNotExist) || persistServiceReceipt(p.ReceiptDir, path, receipt) != nil {
		return nil, errors.New("security recovery receipt unavailable")
	}
	if state, _ := securityUnitState(ctx, p, unit, run); state != "failed" || ctx.Err() != nil || time.Now().Unix() >= q.ExpiresAt {
		return nil, errors.New("security service is not eligible for recovery")
	}
	if _, err := run(ctx, "start", "--no-pager", "--no-ask-password", "--", unit); err != nil {
		return nil, errors.New("security service start failed")
	}
	if state, _ := securityUnitState(ctx, p, unit, run); state != "healthy" {
		return nil, errors.New("security service recovery was not confirmed")
	}
	receipt.Verified = true
	if persistServiceReceipt(p.ReceiptDir, path, receipt) != nil {
		return nil, errors.New("security recovery confirmation unavailable")
	}
	return result, nil
}
