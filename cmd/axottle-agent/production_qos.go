package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/networkstatus"
)

var qosUUID = regexp.MustCompile(`^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)

type qosUser struct {
	Mark  uint32 `json:"mark"`
	Class int    `json:"class"`
	Rate  int    `json:"rate_kbps"`
}
type qosState struct {
	Boot  string             `json:"boot_id,omitempty"`
	WAN   string             `json:"wan"`
	Index int                `json:"wan_ifindex"`
	Next  uint32             `json:"next"`
	Users map[string]qosUser `json:"users"`
}
type qosRequest struct {
	UUID   string `json:"user_uuid"`
	Rate   int    `json:"rate_kbps"`
	Reason string `json:"reason"`
}

func qosCommand(ctx context.Context, input string, program string, args ...string) (string, error) {
	path, e := exec.LookPath(program)
	if e != nil {
		return "", e
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	cmd.Stdin = strings.NewReader(input)
	var out aptDiagnostics
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w (%s)", program, args[0], err, strings.TrimSpace(string(out.tail)))
	}
	return string(out.tail), nil
}

type qosRoot struct {
	Kind   string
	Handle string
	Root   bool
}

func rootDisc(ctx context.Context, dev string) (qosRoot, error) {
	out, e := qosCommand(ctx, "", "tc", "-j", "qdisc", "show", "dev", dev)
	if e != nil {
		return qosRoot{}, e
	}
	var ds []qosRoot
	if e = json.Unmarshal([]byte(out), &ds); e != nil {
		return qosRoot{}, e
	}
	for _, d := range ds {
		if d.Root {
			return d, nil
		}
	}
	return qosRoot{}, nil
}
func kernelDefault(d qosRoot) bool {
	return d.Handle == "" || d.Handle == "0:" && slices.Contains([]string{"noqueue", "fq", "fq_codel", "pfifo_fast"}, d.Kind)
}
func qosRootFor(ctx context.Context, dev, major string, owned bool) error {
	d, e := rootDisc(ctx, dev)
	if e != nil {
		return e
	}
	if owned && d.Kind == "htb" && d.Handle == major+":" {
		return nil
	}
	if !kernelDefault(d) {
		return fmt.Errorf("существующая очередь %s %s на %s принадлежит другому сервису", d.Kind, d.Handle, dev)
	}
	_, e = qosCommand(ctx, "", "tc", "qdisc", "add", "dev", dev, "root", "handle", major+":", "htb", "default", "fffe")
	return e
}

const qosNFT = "table inet looksmm_qos {\n chain mark_output { type filter hook output priority mangle; policy accept; meta mark & 0xf0000000 == 0xa0000000 ct mark set meta mark; ct mark & 0xf0000000 == 0xa0000000 meta mark set ct mark; }\n chain mark_pre { type filter hook prerouting priority mangle; policy accept; ct mark & 0xf0000000 == 0xa0000000 meta mark set ct mark; }\n chain mark_post { type filter hook postrouting priority mangle; policy accept; meta mark & 0xf0000000 == 0xa0000000 ct mark set meta mark; }\n}\n"

func qosBase(ctx context.Context, wan string, owned bool) (failure error) {
	var undo [][]string
	defer func() {
		if failure == nil {
			return
		}
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		for _, args := range slices.Backward(undo) {
			_, e := qosCommand(recovery, "", args[0], args[1:]...)
			failure = errors.Join(failure, e)
		}
	}()
	marker := "looksmm-qos:" + wan
	if _, e := net.InterfaceByName("ifb0"); e != nil {
		if _, e = qosCommand(ctx, "", "ip", "link", "add", "ifb0", "type", "ifb"); e != nil {
			return e
		}
		undo = append(undo, []string{"ip", "link", "del", "dev", "ifb0"})
		if _, e = qosCommand(ctx, "", "ip", "link", "set", "dev", "ifb0", "alias", marker); e != nil {
			return e
		}
	} else if !owned || kernelText("/sys/class/net/ifb0/ifalias") != marker {
		return errors.New("интерфейс ifb0 уже занят")
	}
	if _, e := qosCommand(ctx, "", "ip", "link", "set", "dev", "ifb0", "up"); e != nil {
		return e
	}
	// The ingress filter for each family restores the
	// connection mark before ifb0 classifies it. Never flush an existing filter.
	for _, q := range []struct{ dev, major string }{{wan, "1"}, {"ifb0", "2"}} {
		orig, e := rootDisc(ctx, q.dev)
		if e != nil {
			return e
		}
		if e := qosRootFor(ctx, q.dev, q.major, owned); e != nil {
			return e
		}
		if kernelDefault(orig) {
			undo = append(undo, []string{"tc", "qdisc", "del", "dev", q.dev, "root", "handle", q.major + ":"})
		}
		for _, id := range []string{"1", "fffe"} {
			parent := q.major + ":"
			if id == "fffe" {
				parent = q.major + ":1"
			}
			if _, e := qosCommand(ctx, "", "tc", "class", "replace", "dev", q.dev, "parent", parent, "classid", q.major+":"+id, "htb", "rate", "100gbit", "ceil", "100gbit"); e != nil {
				return e
			}
		}
	}
	var filters []struct {
		Kind   string
		Parent string
		Handle string
	}
	txt, e := qosCommand(ctx, "", "tc", "-j", "qdisc", "show", "dev", wan)
	if e != nil {
		return e
	}
	if e = json.Unmarshal([]byte(txt), &filters); e != nil {
		return e
	}
	ingress := false
	for _, d := range filters {
		if d.Kind == "ingress" {
			ingress = true
		}
		if d.Kind == "clsact" {
			return errors.New("на интерфейсе установлен сторонний clsact")
		}
	}
	if !ingress {
		if _, e = qosCommand(ctx, "", "tc", "qdisc", "add", "dev", wan, "handle", "ffff:", "ingress"); e != nil {
			return e
		}
		undo = append(undo, []string{"tc", "qdisc", "del", "dev", wan, "ingress"})
	}
	for i, proto := range []string{"ip", "ipv6"} {
		pref := strconv.Itoa(49150 + i)
		txt, e = qosCommand(ctx, "", "tc", "filter", "show", "dev", wan, "parent", "ffff:", "pref", pref)
		if e != nil {
			return e
		}
		if strings.TrimSpace(txt) != "" && !(strings.Contains(txt, "ifb0") && strings.Contains(txt, "ctinfo")) {
			return fmt.Errorf("приоритет фильтра %s занят", pref)
		}
		if strings.TrimSpace(txt) == "" {
			if _, e = qosCommand(ctx, "", "tc", "filter", "add", "dev", wan, "parent", "ffff:", "protocol", proto, "pref", pref, "u32", "match", "u32", "0", "0", "action", "ctinfo", "cpmark", "action", "mirred", "egress", "redirect", "dev", "ifb0"); e != nil {
				return e
			}
			undo = append(undo, []string{"tc", "filter", "del", "dev", wan, "parent", "ffff:", "protocol", proto, "pref", pref})
		}
	}
	tables, e := qosCommand(ctx, "", "nft", "list", "tables")
	if e != nil {
		return e
	}
	present := slices.Contains(strings.Split(strings.TrimSpace(tables), "\n"), "table inet looksmm_qos")
	if present && !owned {
		return errors.New("таблица looksmm_qos уже используется")
	}
	if !present {
		_, e = qosCommand(ctx, qosNFT, "nft", "-f", "-")
	}
	return e
}

func qosUserClass(ctx context.Context, wan string, user qosUser, remove bool) error {
	for _, q := range []struct{ dev, major string }{{wan, "1"}, {"ifb0", "2"}} {
		classID := fmt.Sprintf("%s:%04x", q.major, user.Class)
		parent := q.major + ":"
		mark := fmt.Sprintf("0x%x", user.Mark)
		pref := strconv.Itoa(user.Class)
		txt, e := qosCommand(ctx, "", "tc", "filter", "show", "dev", q.dev, "parent", parent, "pref", pref)
		if e != nil {
			return e
		}
		have := strings.TrimSpace(txt) != ""
		if have && (!strings.Contains(txt, mark) || !strings.Contains(txt, " fw ")) {
			return fmt.Errorf("приоритет %s занят другим фильтром", pref)
		}
		if remove {
			if have {
				if _, e = qosCommand(ctx, "", "tc", "filter", "del", "dev", q.dev, "parent", parent, "protocol", "all", "pref", pref, "handle", mark, "fw"); e != nil {
					return e
				}
			}
			txt, e = qosCommand(ctx, "", "tc", "class", "show", "dev", q.dev, "classid", classID)
			if e != nil {
				return e
			}
			if strings.TrimSpace(txt) != "" {
				if _, e = qosCommand(ctx, "", "tc", "class", "del", "dev", q.dev, "classid", classID); e != nil {
					return e
				}
			}
			continue
		}
		rate := strconv.Itoa(user.Rate) + "kbit"
		if _, e = qosCommand(ctx, "", "tc", "class", "replace", "dev", q.dev, "parent", parent+"1", "classid", classID, "htb", "rate", rate, "ceil", rate); e != nil {
			return e
		}
		if !have {
			if _, e = qosCommand(ctx, "", "tc", "filter", "add", "dev", q.dev, "parent", parent, "protocol", "all", "pref", pref, "handle", mark, "fw", "flowid", classID); e != nil {
				return e
			}
		}
	}
	return nil
}
func nativeQoSAction(ctx context.Context, p nativePolicy, t productionTask) (any, error) {
	var q qosRequest
	if e := strictTask(t.Payload, &q); e != nil {
		return nil, e
	}
	apply := t.Kind == "qos.apply"
	if !p.nodeServices || p.ReceiptDir == "" || p.agentID == "" || !qosUUID.MatchString(q.UUID) || apply && (q.Rate < 1 || q.Rate > 100000000) {
		return nil, errors.New("для QoS требуется UUID пользователя, положительная скорость и регистрация ноды")
	}
	q.UUID = strings.ToLower(q.UUID)
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	path := filepath.Join(p.ReceiptDir, "qos-classes.json")
	s := qosState{}
	b, e := readBoundedRegularFile(path, 4<<20)
	owned := e == nil
	if owned {
		if json.Unmarshal(b, &s) != nil || s.Users == nil {
			return nil, errors.New("повреждено состояние QoS")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	result := map[string]any{"user_uuid": q.UUID}
	var legacy []byte
	if !owned {
		legacy, e = readBoundedRegularFile(legacyQoSFile, 4<<20)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
	}
	if !apply && len(legacy) == 0 && s.Users[q.UUID].Mark == 0 {
		return result, nil
	}
	for _, dep := range []struct{ cmd, pkg string }{{"tc", "iproute2"}, {"nft", "nftables"}} {
		if _, e := exec.LookPath(dep.cmd); e != nil {
			if !p.manageNodePackages {
				return nil, fmt.Errorf("для QoS требуется %s", dep.pkg)
			}
			if _, _, e = systemPackages().ensure(ctx, dep.pkg); e != nil {
				return nil, e
			}
		}
	}
	info, e := networkstatus.InspectNativeQoS(ctx)
	if e != nil {
		return nil, e
	}
	netif, e := net.InterfaceByName(info.WAN)
	if e != nil {
		return nil, e
	}
	if len(legacy) > 0 {
		if e = trustedSiteDir(filepath.Dir(legacyQoSFile)); e != nil {
			return nil, e
		}
		s, e = importQoS(ctx, netif, legacy)
		if e != nil {
			return nil, e
		}
		if e = persistServiceReceipt(p.ReceiptDir, path, s); e != nil {
			return nil, e
		}
		owned = true
	}
	u, exists := s.Users[q.UUID]
	if !apply && !exists {
		return result, nil
	}
	if owned && (s.WAN != info.WAN || s.Index != netif.Index) {
		return nil, errors.New("исходный сетевой интерфейс QoS изменился")
	}
	if !owned {
		disc, e := rootDisc(ctx, info.WAN)
		if e != nil {
			return nil, e
		}
		if !kernelDefault(disc) {
			return nil, errors.New("на сетевом интерфейсе уже работает другая дисциплина очереди")
		}
		if _, e := net.InterfaceByName("ifb0"); e == nil {
			return nil, errors.New("ifb0 уже существует вне конфигурации агента")
		}
		if out, e := qosCommand(ctx, "", "tc", "-j", "qdisc", "show", "dev", info.WAN); e != nil || strings.Contains(out, "\"ingress\"") || strings.Contains(out, "\"clsact\"") {
			return nil, errors.New("входящая очередь уже занята или недоступна")
		}
		if out, e := qosCommand(ctx, "", "nft", "list", "tables"); e != nil || strings.Contains(out, "table inet looksmm_qos") {
			return nil, errors.New("проверить свободную таблицу nftables для QoS не удалось")
		}
		s = qosState{Boot: kernelText("/proc/sys/kernel/random/boot_id"), WAN: info.WAN, Index: netif.Index, Users: map[string]qosUser{}}
	}
	if apply && !exists {
		used := map[int]bool{}
		for _, other := range s.Users {
			used[other.Class] = true
		}
		class := 2
		for used[class] {
			class++
		}
		if class >= 0xfffe || s.Next >= 0xffffffe {
			return nil, errors.New("исчерпаны идентификаторы QoS")
		}
		s.Next++
		u = qosUser{Mark: 0xa0000000 | s.Next, Class: class}
	}
	if apply {
		old := u
		u.Rate = q.Rate
		s.Users[q.UUID] = u
		if e = persistServiceReceipt(p.ReceiptDir, path, s); e != nil {
			return nil, e
		}
		if e = qosBase(ctx, s.WAN, owned); e != nil {
			if exists {
				s.Users[q.UUID] = old
			} else {
				delete(s.Users, q.UUID)
			}
			return nil, errors.Join(e, persistServiceReceipt(p.ReceiptDir, path, s))
		}
		if e = qosUserClass(ctx, s.WAN, u, false); e != nil {
			undo := qosUserClass(ctx, s.WAN, old, !exists)
			if undo == nil {
				if exists {
					s.Users[q.UUID] = old
				} else {
					delete(s.Users, q.UUID)
				}
				undo = persistServiceReceipt(p.ReceiptDir, path, s)
			}
			return nil, errors.Join(e, undo)
		}
		result["rate"] = strconv.Itoa(q.Rate) + "kbit"
		result["mark"] = u.Mark
		result["wan_device"] = s.WAN
	} else {
		if e = qosUserClass(ctx, s.WAN, u, true); e != nil {
			return nil, e
		}
		delete(s.Users, q.UUID)
		if e = persistServiceReceipt(p.ReceiptDir, path, s); e != nil {
			return nil, e
		}
	}
	return result, nil
}
