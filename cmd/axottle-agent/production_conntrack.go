package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func countConnections(in io.Reader) (map[string]any, error) {
	lim := &io.LimitedReader{R: in, N: 32 << 20}
	sc := bufio.NewScanner(lim)
	seen := map[netip.AddrPort]bool{}
	// Only export counts. Ignore reply tuples, which would turn ephemeral
	// client ports into apparent service ports. These are node totals,
	// not evidence against a subscriber.
	var ports [65536]bool
	var count, unique, mail int
	for sc.Scan() {
		var protocol string
		var ip netip.Addr
		for _, w := range strings.Fields(sc.Text()) {
			if w == "udp" || w == "tcp" {
				protocol = w
			}
			if protocol == "" {
				continue
			}
			if s, ok := strings.CutPrefix(w, "dst="); ok {
				if ip.IsValid() {
					break
				}
				ip, _ = netip.ParseAddr(s)
			}
			if s, ok := strings.CutPrefix(w, "dport="); ok {
				p, err := strconv.ParseUint(s, 10, 16)
				if err != nil || p == 0 || !ip.IsValid() {
					break
				}
				count++
				if !ports[p] {
					ports[p] = true
					unique++
				}
				if protocol == "udp" {
					seen[netip.AddrPortFrom(ip.Unmap(), uint16(p))] = true
				} else if p == 25 || p == 465 || p == 587 || p == 2525 {
					mail++
				}
				break
			}
		}
	}
	if e := sc.Err(); e != nil {
		return nil, e
	}
	r := map[string]any{"udp_dest_fanout": len(seen), "tcp_udp_count": count, "unique_ports": unique, "smtp_count": mail}
	if lim.N == 0 {
		r["partial"] = true
	}
	return r, nil
}
func hasConntrack() bool {
	for _, path := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		if f, e := os.Open(path); e == nil {
			f.Close()
			return true
		}
	}
	_, e := exec.LookPath("conntrack")
	return e == nil
}
func nativeConntrack(ctx context.Context, raw json.RawMessage) (any, error) {
	var q struct {
		Reason string
		Limit  int
	}
	if e := strictTask(raw, &q); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for _, p := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		f, e := os.Open(p)
		if e == nil {
			defer f.Close()
			return countConnections(f)
		}
		if !errors.Is(e, os.ErrNotExist) && !errors.Is(e, os.ErrPermission) {
			return nil, e
		}
	}
	c := exec.CommandContext(ctx, "conntrack", "-L")
	c.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	c.WaitDelay = time.Second
	pipe, e := c.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = c.Start(); e != nil {
		return nil, errors.New("установите conntrack или включите таблицу nf_conntrack")
	}
	r, e := countConnections(pipe)
	pipe.Close()
	wait := c.Wait()
	if e != nil {
		return nil, e
	}
	if wait != nil && r["partial"] != true {
		return nil, errors.New("получить таблицу conntrack не удалось")
	}
	return r, nil
}
