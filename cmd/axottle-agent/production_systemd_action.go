package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

func protectedUnit(unit string) bool {
	return unit == "axottle-agent.service" || unit == "axottle-source-agent.service"
}

var unitActions = []string{"start", "stop", "restart", "reload"}

func validateActionPolicy(actions map[string][]string) error {
	if len(actions) > 128 {
		return errors.New("too many service registrations")
	}
	for unit, ops := range actions {
		if !serviceName(unit) || protectedUnit(unit) || len(ops) == 0 || len(ops) > len(unitActions) {
			return errors.New("invalid systemd action registration")
		}
		for i, op := range ops {
			if !slices.Contains(unitActions, op) || slices.Contains(ops[:i], op) {
				return errors.New("invalid or duplicate systemd action")
			}
		}
	}
	return nil
}

type actionReceipt struct {
	Unit      string
	Action    string
	Before    string
	CommandOK bool
	Result    *systemDetail
}

func changeSystemd(ctx context.Context, p nativePolicy, t productionTask) (systemDetail, error) {
	var zero systemDetail
	var args struct {
		Unit      string `json:"unit"`
		Action    string `json:"action"`
		Confirmed bool   `json:"confirmed"`
	}
	if strictTask(t.Payload, &args) != nil || !args.Confirmed || !nativeTaskID.MatchString(t.ID) || !serviceName(args.Unit) || !slices.Contains(p.SystemdActions[args.Unit], args.Action) {
		return zero, errors.New("systemd action requires confirmation and local authorization")
	}
	if e := p.validateRestarts(); e != nil {
		return zero, e
	}
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return zero, e
	}
	defer lock.Close()
	path := filepath.Join(p.ReceiptDir, "systemd-"+t.ID+".json")
	rec := actionReceipt{Unit: args.Unit, Action: args.Action}
	raw, e := os.ReadFile(path)
	existing := e == nil
	if existing {
		if len(raw) > 1<<20 || json.Unmarshal(raw, &rec) != nil || rec.Unit != args.Unit || rec.Action != args.Action {
			return zero, errors.New("systemd receipt belongs to a different operation")
		}
		if rec.Result != nil {
			return *rec.Result, nil
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return zero, e
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	detail, e := unitInfo(ctx, args.Unit, p)
	if e != nil {
		return zero, e
	}
	if detail.Unit.Name != args.Unit || detail.Protected {
		return zero, errors.New("service must be addressed by its authorized canonical name")
	}
	if !existing {
		if !slices.Contains(detail.Actions, args.Action) {
			return zero, fmt.Errorf("action %s unavailable for %s", args.Action, args.Unit)
		}
		if args.Action == "restart" {
			id, e := serviceInstance(ctx, args.Unit)
			if e != nil || !id.Active || id.ID == "" {
				return zero, errors.New("could not identify current service invocation")
			}
			rec.Before = id.ID
		}
		if e = persistServiceReceipt(p.ReceiptDir, path, rec); e != nil {
			return zero, e
		}
		if _, e = runSystemctl(ctx, args.Action, "--no-pager", "--no-ask-password", "--", args.Unit); e != nil {
			return zero, e
		}
		rec.CommandOK = true
		if e = persistServiceReceipt(p.ReceiptDir, path, rec); e != nil {
			return zero, e
		}
		detail, e = unitInfo(ctx, args.Unit, p)
		if e != nil {
			return zero, e
		}
	}
	if detail.Unit.Name != args.Unit {
		return zero, errors.New("service identity changed during operation")
	}
	switch args.Action {
	case "stop":
		if detail.Unit.Active != "inactive" {
			return zero, errors.New("service stop is not confirmed")
		}
	case "start", "reload", "restart":
		if detail.Unit.Active != "active" {
			return zero, errors.New("service is not active after operation")
		}
		if args.Action == "reload" && !rec.CommandOK {
			return zero, errors.New("previous reload result is unknown; inspect the service before starting a new task")
		}
		if args.Action == "restart" {
			id, e := serviceInstance(ctx, args.Unit)
			if e != nil || !id.Active || id.ID == "" || id.ID == rec.Before {
				return zero, errors.New("a new active service instance was not confirmed")
			}
		}
	}
	rec.Result = &detail
	if e = persistServiceReceipt(p.ReceiptDir, path, rec); e != nil {
		return zero, e
	}
	return detail, nil
}
