package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Only inventory and runtime properties are returned. In particular Environment,
// command lines and credentials are never requested from systemd.
const unitProperties = "Id,Names,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,MainPID,User,Group,ControlGroup,ActiveEnterTimestamp,InactiveEnterTimestamp,Result,ExecMainCode,ExecMainStatus,NRestarts,MemoryCurrent,CPUUsageNSec,TasksCurrent,CanStart,CanStop,CanReload,RefuseManualStart,RefuseManualStop"

var escapedUnit = regexp.MustCompile(`^(?:[A-Za-z0-9_.:@-]|\\x[0-9a-fA-F]{2})+\.service$`)

func serviceName(name string) bool {
	return len(name) > len(".service") && len(name) <= 255 && !strings.HasPrefix(name, "-") && escapedUnit.MatchString(name)
}
func strictTask(raw []byte, target any) error {
	data := bytes.TrimSpace(raw)
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) || d.Decode(target) != nil {
		return errors.New("invalid or unsupported task parameters")
	}
	return nil
}

type systemUnit struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Load        string `json:"load_state"`
	Active      string `json:"active_state"`
	Sub         string `json:"sub_state"`
	File        string `json:"file_state"`
}
type systemDetail struct {
	Captured   time.Time         `json:"captured_at"`
	Unit       systemUnit        `json:"unit"`
	Properties map[string]string `json:"properties"`
	Protected  bool              `json:"protected"`
	Actions    []string          `json:"actions"`
}
type systemInventory struct {
	Captured time.Time    `json:"captured_at"`
	Units    []systemUnit `json:"units"`
}

func runSystemctl(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	cmd.WaitDelay = time.Second
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return "", e
	}
	if e = cmd.Start(); e != nil {
		return "", errors.New("systemctl unavailable")
	}
	const limit = 4 << 20
	raw, e := io.ReadAll(io.LimitReader(pipe, limit+1))
	if e != nil || len(raw) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return "", errors.New("incomplete or oversized systemd response")
	}
	if e = cmd.Wait(); e != nil {
		return "", fmt.Errorf("systemctl %s failed: %w", args[0], e)
	}
	return string(raw), nil
}
func parseUnitInventory(loaded, files string) []systemUnit {
	all := map[string]systemUnit{}
	for line := range strings.SplitSeq(loaded, "\n") {
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "● "))
		if len(fields) < 4 || !serviceName(fields[0]) {
			continue
		}
		all[fields[0]] = systemUnit{Name: fields[0], Load: fields[1], Active: fields[2], Sub: fields[3], Description: strings.Join(fields[4:], " ")}
	}
	for line := range strings.SplitSeq(files, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !serviceName(fields[0]) {
			continue
		}
		u, ok := all[fields[0]]
		if !ok {
			u = systemUnit{Name: fields[0], Load: "not-loaded", Active: "unknown"}
		}
		u.File = fields[1]
		all[u.Name] = u
	}
	units := make([]systemUnit, 0, len(all))
	for _, u := range all {
		units = append(units, u)
	}
	sort.Slice(units, func(i, j int) bool { return units[i].Name < units[j].Name })
	return units
}
func unitInfo(ctx context.Context, name string, policy nativePolicy) (systemDetail, error) {
	var detail systemDetail
	if !serviceName(name) {
		return detail, errors.New("invalid systemd service name")
	}
	raw, e := runSystemctl(ctx, "show", "--no-pager", "--property="+unitProperties, "--", name)
	if e != nil {
		return detail, e
	}
	prop := map[string]string{}
	allowed := strings.Split(unitProperties, ",")
	for line := range strings.SplitSeq(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && slices.Contains(allowed, k) {
			prop[k] = v
		}
	}
	id := prop["Id"]
	if !serviceName(id) || prop["LoadState"] == "" || prop["LoadState"] == "not-found" {
		return detail, fmt.Errorf("service %s was not found", name)
	}
	detail = systemDetail{Captured: time.Now().UTC(), Unit: systemUnit{Name: id, Load: prop["LoadState"], Active: prop["ActiveState"], Sub: prop["SubState"], File: prop["UnitFileState"], Description: prop["Description"]}, Properties: prop, Actions: []string{}}
	// Permissions bind to the canonical unit, never to an alias that can be redirected.
	permitted := policy.SystemdActions[id]
	protected := protectedUnit(id)
	detail.Protected = protected
	if protected || prop["LoadState"] != "loaded" {
		return detail, nil
	}
	start := prop["CanStart"] == "yes" && prop["RefuseManualStart"] != "yes"
	stop := prop["CanStop"] == "yes" && prop["RefuseManualStop"] != "yes"
	active := prop["ActiveState"] == "active"
	if name != id {
		return detail, nil
	}
	available := map[string]bool{
		"start":   start && (prop["ActiveState"] == "inactive" || prop["ActiveState"] == "failed"),
		"stop":    stop && active,
		"restart": start && stop && active,
		"reload":  prop["CanReload"] == "yes" && active,
	}
	for _, op := range unitActions {
		if available[op] && slices.Contains(permitted, op) {
			detail.Actions = append(detail.Actions, op)
		}
	}

	return detail, nil
}
func inspectSystemd(ctx context.Context, raw json.RawMessage, policy nativePolicy) (any, error) {
	var args struct {
		Unit string `json:"unit"`
	}
	if err := strictTask(raw, &args); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if args.Unit != "" {
		return unitInfo(ctx, args.Unit, policy)
	}
	loaded, e := runSystemctl(ctx, "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager", "--full")
	if e != nil {
		return nil, e
	}
	files, e := runSystemctl(ctx, "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--full")
	if e != nil {
		return nil, e
	}
	return systemInventory{time.Now().UTC(), parseUnitInventory(loaded, files)}, nil
}

type systemJournalEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Priority  int       `json:"priority"`
	Message   string    `json:"message"`
}

func readSystemJournal(ctx context.Context, payload json.RawMessage, policy nativePolicy) (map[string]any, error) {
	var req struct {
		Unit, Since, Priority string
		Lines                 int
	}
	if strictTask(payload, &req) != nil || !serviceName(req.Unit) || req.Lines < 1 || req.Lines > 300 {
		return nil, errors.New("invalid systemd journal request")
	}
	if !slices.Contains(logSources, "systemd:"+req.Unit) && len(policy.SystemdActions[req.Unit]) == 0 {
		return nil, errors.New("systemd journal is not enabled for this service")
	}
	period, ok := map[string]string{"15m": "15 minutes ago", "1h": "1 hour ago", "24h": "24 hours ago"}[req.Since]
	if !ok {
		return nil, errors.New("unsupported journal period")
	}
	args := []string{"--quiet", "--no-pager", "--output=json", "--output-fields=MESSAGE,PRIORITY,__REALTIME_TIMESTAMP", "--since", period, "--lines", strconv.Itoa(req.Lines), "--unit", req.Unit}
	if req.Priority != "all" {
		level, ok := map[string]string{"warning": "warning", "warnings": "warning", "err": "err", "error": "err", "errors": "err", "3": "err", "4": "warning"}[req.Priority]
		if !ok {
			return nil, errors.New("unsupported journal priority")
		}
		args = append(args, "--priority", level)
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, errors.New("journalctl unavailable")
	}
	const limit = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(pipe, limit+1))
	if err != nil || len(raw) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errors.New("incomplete or oversized journal result")
	}
	if err = cmd.Wait(); err != nil {
		return nil, errors.New("cannot read service journal")
	}
	entries, err := parseSystemJournal(raw)
	if err != nil {
		return nil, err
	}
	return map[string]any{"captured_at": time.Now().UTC(), "unit": req.Unit, "entries": entries, "truncated": len(entries) == req.Lines}, nil
}

func parseSystemJournal(raw []byte) ([]systemJournalEntry, error) {
	entries := []systemJournalEntry{}
	redactPEM := false
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var row struct {
			TS       string `json:"__REALTIME_TIMESTAMP"`
			Priority string
			Message  json.RawMessage
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, errors.New("invalid journal entry")
		}
		us, err := strconv.ParseInt(row.TS, 10, 64)
		if err != nil || us <= 0 {
			return nil, errors.New("invalid journal timestamp")
		}
		level, err := strconv.Atoi(row.Priority)
		if err != nil || level < 0 || level > 7 {
			return nil, errors.New("invalid journal priority")
		}
		var message string
		if err := json.Unmarshal(row.Message, &message); err != nil {
			message = "[binary message]"
		}
		lower := strings.ToLower(message)
		if strings.Contains(lower, "-----begin ") {
			redactPEM = true
		}
		if redactPEM {
			message = "[redacted]"
		}
		if strings.Contains(lower, "-----end ") {
			redactPEM = false
		}
		var safe logWindow
		_, _ = safe.Write([]byte(message))
		entries = append(entries, systemJournalEntry{time.UnixMicro(us).UTC(), level, safe.text()})
	}
	return entries, nil
}
