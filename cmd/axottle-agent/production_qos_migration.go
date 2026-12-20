package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const legacyQoSFile = "/var/lib/axottle/qos/assignments.json"

type legacyQoS struct {
	Version int    `json:"version"`
	Next    uint32 `json:"next"`
	Users   map[string]struct {
		Mark   uint32 `json:"mark"`
		Class  int    `json:"class"`
		Active bool   `json:"active"`
	} `json:"users"`
}
type legacyClass struct {
	Type   string `json:"class"`
	Handle string
	Parent string
	Rate   uint64
	Ceil   uint64
}
type legacyFilter struct {
	Protocol, Kind string
	Pref           int
	Options        *struct {
		FW      struct{ Mark, Mask string }
		ClassID string
	}
}

func tcJSON(ctx context.Context, target any, args ...string) error {
	return readNetworkJSON(ctx, target, "tc", append([]string{"-j"}, args...)...)
}

func readNetworkJSON(ctx context.Context, target any, program string, args ...string) error {
	cmd := exec.CommandContext(ctx, program, args...)
	out, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	cmd.WaitDelay = time.Second
	if e = cmd.Start(); e != nil {
		return e
	}
	b, e := io.ReadAll(io.LimitReader(out, (8<<20)+1))
	out.Close()
	if e = errors.Join(e, cmd.Wait()); e != nil {
		return e
	}
	if len(b) > 8<<20 {
		return errors.New("слишком большой ответ сетевого инструмента")
	}
	return json.Unmarshal(b, target)
}
func readQoSClasses(ctx context.Context, dev, major string, want map[int]qosUser) (map[int]int, error) {
	var cs []legacyClass
	var fs []legacyFilter
	if e := tcJSON(ctx, &cs, "class", "show", "dev", dev); e != nil {
		return nil, e
	}
	if e := tcJSON(ctx, &fs, "filter", "show", "dev", dev, "parent", major+":"); e != nil {
		return nil, e
	}
	rates := map[int]int{}
	marks := map[int]bool{}
	for _, c := range cs {
		if c.Type != "htb" {
			return nil, errors.New("обнаружен другой тип очереди")
		}
		if c.Handle == major+":1" || c.Handle == major+":fffe" {
			continue
		}
		i, e := strconv.ParseUint(strings.TrimPrefix(c.Handle, major+":"), 16, 16)
		key := int(i)
		if e != nil || want[key].Mark == 0 || c.Parent != major+":1" || c.Rate == 0 || c.Rate > 12500000000 || c.Ceil != c.Rate || c.Rate%125 != 0 {
			return nil, errors.New("класс tc не соответствует назначениям предыдущего агента")
		}
		rates[key] = int(c.Rate / 125)
	}
	for _, f := range fs {
		u, ok := want[f.Pref]
		if !ok || f.Kind != "fw" || f.Protocol != "all" {
			return nil, errors.New("посторонний фильтр tc на исходном интерфейсе")
		}
		if f.Options == nil {
			continue
		}
		m, e := strconv.ParseUint(f.Options.FW.Mark, 0, 32)
		if e != nil || uint32(m) != u.Mark || f.Options.FW.Mask != "0xffffffff" || f.Options.ClassID != fmt.Sprintf("%s:%x", major, u.Class) {
			return nil, errors.New("метка tc не совпадает с UUID назначения")
		}
		marks[f.Pref] = true
	}
	if len(rates) != len(want) || len(marks) != len(want) {
		return nil, errors.New("не все действующие назначения QoS подтверждены ядром")
	}
	return rates, nil
}
func importQoS(ctx context.Context, nic *net.Interface, prior []byte) (qosState, error) {
	s := qosState{WAN: nic.Name, Index: nic.Index, Boot: kernelText("/proc/sys/kernel/random/boot_id"), Users: map[string]qosUser{}}
	var l legacyQoS
	if e := json.Unmarshal(prior, &l); e != nil || l.Version != 1 || l.Users == nil || l.Next > 0x0fffffff {
		return s, errors.New("неизвестный формат назначений QoS")
	}
	s.Next = l.Next
	classes := map[int]qosUser{}
	marks := map[uint32]bool{}
	for uuid, entry := range l.Users {
		if !entry.Active {
			continue
		}
		if !qosUUID.MatchString(uuid) || entry.Class < 2 || entry.Class >= 0xfffe || entry.Mark>>28 != 0xa || entry.Mark&0xfffffff > l.Next || marks[entry.Mark] || classes[entry.Class].Mark != 0 {
			return s, errors.New("некорректное или повторяющееся назначение QoS")
		}
		u := qosUser{Mark: entry.Mark, Class: entry.Class}
		s.Users[strings.ToLower(uuid)] = u
		classes[u.Class] = u
		marks[u.Mark] = true
	}
	d, e := rootDisc(ctx, nic.Name)
	if e != nil {
		return s, e
	}
	if len(classes) == 0 && kernelDefault(d) {
		return s, nil
	}
	for _, q := range []struct{ dev, major string }{{nic.Name, "1"}, {"ifb0", "2"}} {
		root, e := rootDisc(ctx, q.dev)
		if e != nil || root.Kind != "htb" || root.Handle != q.major+":" {
			return s, errors.New("активное дерево HTB предыдущего агента не обнаружено")
		}
		rates, e := readQoSClasses(ctx, q.dev, q.major, classes)
		if e != nil {
			return s, e
		}
		for id, u := range s.Users {
			rate := rates[u.Class]
			if u.Rate > 0 && rate != u.Rate {
				return s, errors.New("различаются входящий и исходящий лимиты")
			}
			u.Rate = rate
			s.Users[id] = u
		}
	}
	if _, e = qosCommand(ctx, "", "nft", "list", "table", "inet", "vff_qos_ctmark"); e != nil {
		return s, errors.New("таблица меток предыдущего агента не обнаружена")
	}
	for i := range 2 {
		out, e := qosCommand(ctx, "", "tc", "filter", "show", "dev", nic.Name, "parent", "ffff:", "pref", strconv.Itoa(49150+i))
		if e != nil || !strings.Contains(out, "ctinfo") || !strings.Contains(out, "ifb0") {
			return s, errors.New("входящий фильтр старого агента не подтверждён")
		}
	}
	alias := kernelText("/sys/class/net/ifb0/ifalias")
	if alias != "" && alias != "looksmm-qos:"+nic.Name {
		return s, errors.New("интерфейс ifb0 помечен другим сервисом")
	}
	if _, e = qosCommand(ctx, "", "ip", "link", "set", "dev", "ifb0", "alias", "looksmm-qos:"+nic.Name); e != nil {
		return s, e
	}
	return s, nil
}
func restoreQoS(ctx context.Context, p nativePolicy) error {
	path := filepath.Join(p.ReceiptDir, "qos-classes.json")
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		return nil
	}
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return e
	}
	defer lock.Close()
	b, e := readBoundedRegularFile(path, 4<<20)
	if e != nil {
		return e
	}
	var s qosState
	if json.Unmarshal(b, &s) != nil || s.Users == nil {
		return errors.New("повреждено сохранённое состояние QoS")
	}
	boot := kernelText("/proc/sys/kernel/random/boot_id")
	if boot == "" || s.Boot == boot || len(s.Users) == 0 {
		return nil
	}
	nic, e := net.InterfaceByName(s.WAN)
	if e != nil {
		return e
	}
	marker := kernelText("/sys/class/net/ifb0/ifalias")
	existing := marker == "looksmm-qos:"+nic.Name
	if !existing {
		if _, e := net.InterfaceByName("ifb0"); e == nil {
			return errors.New("восстановить QoS мешает чужой ifb0")
		}
		d, e := rootDisc(ctx, nic.Name)
		if e != nil || !kernelDefault(d) {
			return errors.New("восстановить QoS мешает сторонняя очередь")
		}
		if out, e := qosCommand(ctx, "", "tc", "-j", "qdisc", "show", "dev", nic.Name); e != nil || strings.Contains(out, "\"ingress\"") || strings.Contains(out, "\"clsact\"") {
			return errors.New("входящая очередь уже занята")
		}
	}
	if e = qosBase(ctx, nic.Name, existing); e != nil {
		return e
	}
	for _, u := range s.Users {
		if e = qosUserClass(ctx, nic.Name, u, false); e != nil {
			return e
		}
	}
	s.Index, s.Boot = nic.Index, boot
	return persistServiceReceipt(p.ReceiptDir, path, s)
}
func recoverNodeQoS(ctx context.Context, p nativePolicy) {
	if p.ReceiptDir == "" {
		return
	}
	for attempt := 0; attempt < 6; attempt++ {
		run, done := context.WithTimeout(ctx, 30*time.Second)
		e := restoreQoS(run, p)
		done()
		if e == nil || ctx.Err() != nil {
			return
		}
		log.Printf("QoS: %v", e)
		if !warpSleep(ctx, time.Duration(attempt+1)*5*time.Second) {
			return
		}
	}
}
