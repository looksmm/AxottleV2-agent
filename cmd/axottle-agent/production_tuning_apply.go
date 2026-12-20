package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const tuningHeader = "# Managed by looksmm Axottle Agent (performance)\n"

type tuningSnapshot struct {
	Task                  string
	Profile               string
	Before, After         map[string]string
	BeforeFile, AfterFile string
	Phase                 string
}
type tuningResult struct {
	Profile string   `json:"profile"`
	Applied []string `json:"applied"`
	Backup  string   `json:"backup_path"`
	OK      bool     `json:"sysctl_ok"`
	Bytes   int      `json:"written_bytes"`
}
type tuningRuntime struct {
	file  string
	read  func(string) string
	write func(string, string) error
}

func kernelTuning() tuningRuntime {
	return tuningRuntime{"/etc/sysctl.d/99-zz-looksmm-performance.conf", sysctlText, func(k, v string) error {
		f, e := os.OpenFile(sysctlFile(k), os.O_WRONLY, 0)
		if e != nil {
			return e
		}
		_, e = f.WriteString(v + "\n")
		return errors.Join(e, f.Close())
	}}
}
func replaceNodeFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".agent-stage-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	handle, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer handle.Close()
	return handle.Sync()
}
func (r tuningRuntime) fileContent() (string, error) {
	b, e := readBoundedRegularFile(r.file, 64<<10)
	if errors.Is(e, os.ErrNotExist) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	if !strings.HasPrefix(string(b), tuningHeader) {
		return "", errors.New("файл sysctl изменён вручную")
	}
	return string(b), nil
}
func mergeTuningFile(prior string, next map[string]string) string {
	old := map[string]string{}
	for line := range strings.SplitSeq(prior, "\n") {
		k, v, ok := strings.Cut(line, " = ")
		if ok {
			old[k] = v
		}
	}
	maps.Copy(old, next)
	var out strings.Builder
	out.WriteString(tuningHeader)
	for _, k := range slices.Sorted(maps.Keys(old)) {
		fmt.Fprintf(&out, "%s = %s\n", k, old[k])
	}
	return out.String()
}
func (r tuningRuntime) move(ctx context.Context, s tuningSnapshot, restore bool) error {
	from, to, oldFile, newFile := s.Before, s.After, s.BeforeFile, s.AfterFile
	if restore {
		from, to, oldFile, newFile = to, from, newFile, oldFile
	}
	current, e := r.fileContent()
	if e != nil {
		return e
	}
	if current != oldFile && current != newFile {
		return errors.New("файл профиля изменился после создания снимка")
	}
	keys := slices.Sorted(maps.Keys(to))
	for _, k := range keys {
		v := r.read(k)
		if v == "" || (v != from[k] && v != to[k]) {
			return fmt.Errorf("значение %s изменено вне агента", k)
		}
	}
	for _, k := range keys {
		if e = ctx.Err(); e != nil {
			return e
		}
		if r.read(k) == to[k] {
			continue
		}
		if e = r.write(k, to[k]); e != nil {
			return fmt.Errorf("%s: %w", k, e)
		}
		if r.read(k) != to[k] {
			return fmt.Errorf("ядро не подтвердило значение %s", k)
		}
	}
	if current == newFile {
		return nil
	}
	if newFile == "" {
		e = os.Remove(r.file)
		if errors.Is(e, os.ErrNotExist) {
			return nil
		}
		return e
	}
	return replaceNodeFile(r.file, []byte(newFile), 0644)
}
func (r tuningRuntime) run(ctx context.Context, p nativePolicy, t productionTask) (any, error) {
	var q tuningRequest
	if e := strictTask(t.Payload, &q); e != nil {
		return nil, e
	}
	if t.Kind == "performance.plan" {
		return buildTuningPlan(q, r.read)
	}
	if !p.nodeServices || p.agentID == "" || !nativeTaskID.MatchString(t.ID) || p.ReceiptDir == "" {
		return nil, errors.New("профиль производительности требует регистрации ноды")
	}
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	path := filepath.Join(p.ReceiptDir, "performance-rollback.json")
	var s tuningSnapshot
	b, e := readBoundedRegularFile(path, 128<<10)
	if e == nil {
		if json.Unmarshal(b, &s) != nil || s.Task == "" {
			return nil, errors.New("повреждён снимок параметров ядра")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	restore := t.Kind == "performance.rollback"
	if restore && s.Task == "" {
		return nil, errors.New("нет сохранённого снимка для отката")
	}
	if !restore && s.Task != t.ID {
		if s.Phase == "pending" || s.Phase == "restoring" {
			return nil, errors.New("для предыдущего применения требуется откат")
		}
		plan, e := buildTuningPlan(q, r.read)
		if e != nil {
			return nil, e
		}
		if len(plan.values) == 0 {
			return nil, errors.New("нет доступных параметров для применения")
		}
		current, e := r.fileContent()
		if e != nil {
			return nil, e
		}
		s = tuningSnapshot{Task: t.ID, Profile: plan.Profile, Before: map[string]string{}, After: plan.values, BeforeFile: current, AfterFile: mergeTuningFile(current, plan.values), Phase: "pending"}
		for k := range s.After {
			s.Before[k] = r.read(k)
			if s.Before[k] == "" {
				return nil, fmt.Errorf("параметр %s исчез", k)
			}
		}
		if e = persistServiceReceipt(p.ReceiptDir, path, s); e != nil {
			return nil, e
		}
	}
	if !restore && (s.Phase == "rolled_back" || s.Phase == "restoring") {
		return nil, errors.New("задание было откачено, создайте новый план")
	}
	if restore {
		s.Phase = "restoring"
		if e = persistServiceReceipt(p.ReceiptDir, path, s); e != nil {
			return nil, e
		}
	}
	if e = r.move(ctx, s, restore); e != nil {
		if !restore && s.Phase == "pending" {
			if undo := r.move(context.WithoutCancel(ctx), s, true); undo != nil {
				return nil, errors.Join(e, fmt.Errorf("откат: %w", undo))
			}
			s.Phase = "rolled_back"
			return nil, errors.Join(e, persistServiceReceipt(p.ReceiptDir, path, s))
		}
		return nil, e
	}
	s.Phase = "applied"
	size := len(s.AfterFile)
	if restore {
		s.Phase = "rolled_back"
		size = len(s.BeforeFile)
	}
	if e = persistServiceReceipt(p.ReceiptDir, path, s); e != nil {
		return nil, e
	}
	return tuningResult{s.Profile, slices.Sorted(maps.Keys(s.After)), path, true, size}, nil
}
