package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

func kernelText(path string) string {
	raw, e := readBoundedRegularFile(path, 128<<10)
	if e != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}
func sysctlText(key string) string {
	return strings.Join(strings.Fields(kernelText("/proc/sys/"+strings.ReplaceAll(key, ".", "/"))), " ")
}
func kernelInt(value string) int64 { n, _ := strconv.ParseInt(value, 10, 64); return n }
func nativePerformanceCheck(ctx context.Context, raw json.RawMessage) (any, error) {
	var q struct{ Reason string }
	if e := strictTask(raw, &q); e != nil {
		return nil, e
	}
	release := kernelText("/proc/sys/kernel/osrelease")
	if release == "" {
		return nil, errors.New("не удалось прочитать версию ядра")
	}
	controls := strings.Fields(sysctlText("net.ipv4.tcp_available_congestion_control"))
	qdisc := sysctlText("net.core.default_qdisc")
	thp := ""
	for v := range strings.FieldsSeq(kernelText("/sys/kernel/mm/transparent_hugepage/enabled")) {
		if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
			thp = strings.Trim(v, "[]")
		}
	}
	var ram int64
	for line := range strings.SplitSeq(kernelText("/proc/meminfo"), "\n") {
		w := strings.Fields(line)
		if len(w) >= 2 && w[0] == "MemTotal:" {
			ram = kernelInt(w[1]) / 1024
			break
		}
	}
	var lim syscall.Rlimit
	if e := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); e != nil {
		return nil, e
	}
	irq := "absent"
	if text, ok := nodeStatusCommand(ctx, "systemctl", "show", "--property=LoadState,ActiveState", "--", "irqbalance.service"); ok && !strings.Contains(text, "LoadState=not-found") {
		for l := range strings.SplitSeq(text, "\n") {
			if val, ok := strings.CutPrefix(l, "ActiveState="); ok {
				irq = val
			}
		}
	}
	journal, _ := nodeStatusCommand(ctx, "journalctl", "--disk-usage")
	zram := "disabled"
	swaps := strings.Split(kernelText("/proc/swaps"), "\n")
	for _, v := range swaps[1:] {
		if strings.HasPrefix(v, "/dev/zram") {
			zram = "enabled"
		}
	}
	flavor := release
	if i := strings.LastIndex(release, "-"); i >= 0 {
		flavor = release[i+1:]
	}
	_, fq := os.Stat("/sys/module/sch_fq")
	return map[string]any{"kernel": release, "kernel_flavor": flavor, "cpu_count": runtime.NumCPU(), "ram_mb": ram, "nofile_soft": lim.Cur, "nofile_hard": lim.Max, "available_congestion_controls": controls, "current_congestion_control": sysctlText("net.ipv4.tcp_congestion_control"), "bbr_available": slices.Contains(controls, "bbr"), "current_qdisc": qdisc, "fq_available": qdisc == "fq" || fq == nil, "conntrack_count": kernelInt(sysctlText("net.netfilter.nf_conntrack_count")), "conntrack_max": kernelInt(sysctlText("net.netfilter.nf_conntrack_max")), "thp_enabled": thp, "irqbalance": irq, "zram": zram, "journald_max_usage": strings.TrimSpace(journal), "swap_enabled": len(swaps) > 1}, ctx.Err()
}

type tuningSetting struct{ key, value string }
type tuningItem struct {
	ID          string `json:"id"`
	Setting     string `json:"setting"`
	Current     string `json:"current,omitempty"`
	Target      string `json:"target"`
	Applicable  bool   `json:"applicable"`
	Description string `json:"description"`
	Risk        string `json:"risk"`
	values      []tuningSetting
}
type tuningChange struct {
	ID      string `json:"id"`
	Setting string `json:"setting"`
	From    string `json:"from"`
	To      string `json:"to"`
	Note    string `json:"note"`
}
type tuningPlan struct {
	Profile   string         `json:"profile"`
	Available []tuningItem   `json:"available_items"`
	Changes   []tuningChange `json:"will_change"`
	Kept      []string       `json:"will_not_change"`
	Reboot    bool           `json:"requires_reboot"`
	values    map[string]string
}
type tuningRequest struct {
	Profile    string   `json:"profile"`
	Selections []string `json:"selections"`
}

func performanceCatalog() []tuningItem {
	single := func(id, key, value, description string) tuningItem {
		return tuningItem{ID: id, Setting: key, Target: value, Description: description, values: []tuningSetting{{key, value}}}
	}
	items := []tuningItem{single("bbr", "net.ipv4.tcp_congestion_control", "bbr", "Управление перегрузкой TCP"), single("fq", "net.core.default_qdisc", "fq", "Дисциплина очереди по умолчанию")}
	for _, size := range []int{16, 32, 128} {
		v := strconv.Itoa(size << 20)
		items = append(items, tuningItem{ID: fmt.Sprintf("tcp_buffers_%dm", size), Setting: "TCP socket buffers", Target: fmt.Sprintf("%dMB", size), Description: "Максимальные размеры сетевых буферов", values: []tuningSetting{{"net.core.rmem_max", v}, {"net.core.wmem_max", v}, {"net.ipv4.tcp_rmem", "4096 87380 " + v}, {"net.ipv4.tcp_wmem", "4096 65536 " + v}}})
	}
	for _, v := range []struct{ id, somax, syn string }{{"tcp_backlog", "16384", "8192"}, {"tcp_backlog_high", "65535", "65535"}} {
		items = append(items, tuningItem{ID: v.id, Setting: "TCP backlog", Target: v.somax + "/" + v.syn, Description: "Размеры очередей TCP", values: []tuningSetting{{"net.core.somaxconn", v.somax}, {"net.ipv4.tcp_max_syn_backlog", v.syn}}})
	}
	return append(items, single("conntrack_1m", "net.netfilter.nf_conntrack_max", "1048576", "Лимит conntrack"), single("conntrack_4m", "net.netfilter.nf_conntrack_max", "4194304", "Лимит conntrack"), single("file_max_2m", "fs.file-max", "2097152", "Лимит файловых дескрипторов"), single("file_max_4m", "fs.file-max", "4194304", "Лимит файловых дескрипторов"), single("netdev_backlog", "net.core.netdev_max_backlog", "65536", "Очередь входящих пакетов"), single("tcp_fastopen", "net.ipv4.tcp_fastopen", "3", "TCP Fast Open"))
}
func buildTuningPlan(q tuningRequest, read func(string) string) (tuningPlan, error) {
	p := tuningPlan{Profile: q.Profile, Available: performanceCatalog(), Changes: []tuningChange{}, Kept: []string{"NIC offloads", "IP/firewall rules"}, values: map[string]string{}}
	if p.Profile == "" {
		p.Profile = "recommended"
	}
	selected := q.Selections
	switch p.Profile {
	case "conservative":
		selected = []string{"bbr", "fq", "tcp_buffers_16m"}
	case "recommended":
		selected = []string{"bbr", "fq", "tcp_buffers_32m", "tcp_backlog", "conntrack_1m", "file_max_2m"}
	case "aggressive":
		selected = []string{"bbr", "fq", "tcp_buffers_128m", "tcp_backlog_high", "conntrack_4m", "file_max_4m", "netdev_backlog", "tcp_fastopen"}
	case "custom":
	default:
		return p, fmt.Errorf("неизвестный профиль %q", q.Profile)
	}
	if p.Profile != "custom" && len(q.Selections) > 0 {
		return p, errors.New("для выбора отдельных параметров требуется профиль custom")
	}
	seen := map[string]bool{}
	for i := range p.Available {
		item := &p.Available[i]
		same := true
		item.Applicable = true
		var prev []string
		for _, kv := range item.values {
			v := read(kv.key)
			prev = append(prev, v)
			if v == "" {
				item.Applicable = false
			}
			// Preset limits are minimum targets. A larger existing kernel capacity is already sufficient.
			if q.Profile != "custom" && (kv.key == "fs.file-max" || kv.key == "net.netfilter.nf_conntrack_max") {
				current, e := strconv.ParseUint(v, 10, 64)
				needed, _ := strconv.ParseUint(kv.value, 10, 64)
				if e == nil && current > needed {
					item.values[0].value = v
					item.Target = v
					continue
				}
			}
			if kv.value != v {
				same = false
			}
		}
		item.Current = strings.Join(prev, "/")
		item.Risk = "Изменяет значение для всей ноды"
		if item.ID == "bbr" && !slices.Contains(strings.Fields(read("net.ipv4.tcp_available_congestion_control")), "bbr") {
			item.Applicable = false
		}
		if !slices.Contains(selected, item.ID) {
			continue
		}
		seen[item.ID] = true
		if !item.Applicable {
			if p.Profile == "custom" {
				return p, fmt.Errorf("ядро ноды не поддерживает %s", item.ID)
			}
			continue
		}
		for _, kv := range item.values {
			if _, ok := p.values[kv.key]; ok {
				return p, fmt.Errorf("выбраны два значения %s", kv.key)
			}
			p.values[kv.key] = kv.value
		}
		if !same {
			p.Changes = append(p.Changes, tuningChange{item.ID, item.Setting, item.Current, item.Target, item.Description})
		}
	}
	if len(selected) != len(seen) {
		return p, errors.New("неизвестный или повторяющийся параметр профиля")
	}
	return p, nil
}
func sysctlFile(key string) string {
	return filepath.Join("/proc/sys", strings.ReplaceAll(key, ".", "/"))
}
