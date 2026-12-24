package main

import (
	"context"
	"errors"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type siteSockets struct {
	counts  map[string]int
	owners  map[string]bool
	master  string
	workers map[string]bool
}

var nginxOwner = regexp.MustCompile(`\("nginx",pid=([1-9][0-9]*),fd=[0-9]+\)`)

func parseSiteSockets(raw string) (siteSockets, error) {
	out := siteSockets{counts: make(map[string]int), owners: make(map[string]bool)}
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 6 || fields[0] != "LISTEN" {
			return out, errors.New("incomplete Nginx socket inspection")
		}
		owners := nginxOwner.FindAllStringSubmatch(fields[5], -1)
		if len(owners) == 0 || nginxOwner.ReplaceAllString(fields[5], "x") != "users:(x"+strings.Repeat(",x", len(owners)-1)+")" {
			return out, errors.New("unexpected listener owner on " + fields[3])
		}
		out.counts[fields[3]]++
		if strings.HasSuffix(fields[3], ":443") {
			for _, m := range owners {
				out.owners[m[1]] = true
			}
		}
	}
	return out, nil
}

func readSiteSockets(ctx context.Context) (siteSockets, error) {
	raw, ok := nodeStatusCommand(ctx, "ss", "-Hltnp", "sport", "=", "443", "or", "sport", "=", "8443", "or", "sport", "=", "80", "or", "sport", "=", "8080")
	if !ok {
		return siteSockets{}, errors.New("cannot inspect site listeners")
	}
	snapshot, err := parseSiteSockets(raw)
	if err != nil {
		return snapshot, err
	}
	// ss can report only the master for shared descriptors. Verify the
	// accepting workers via that master's process tree, as for Nginx Stream.
	for id := range snapshot.owners {
		pid, err := strconv.Atoi(id)
		if err != nil || pid <= 0 {
			return snapshot, errors.New("invalid Nginx PID")
		}
		workers, err := nginxActiveWorkers(pid)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return snapshot, err
		}
		if len(workers) == 0 {
			continue
		}
		if snapshot.master != "" {
			return snapshot, errors.New("multiple Nginx masters on 443")
		}
		snapshot.master, snapshot.workers = id, workers
	}
	if snapshot.master == "" {
		return snapshot, errors.New("no active Nginx worker on 443")
	}
	return snapshot, nil
}

// Only the intermediate reloads deliberately use one socket per worker.
func (s siteSockets) matches(site legacyFlowSite, sharing bool) bool {
	want := slices.Concat(site.https, site.tls)
	if site.backend != "" {
		want = append(want, net.JoinHostPort(site.backend, "8080"))
	}
	if site.http4 {
		want = append(want, "0.0.0.0:80")
	}
	if site.http6 {
		want = append(want, "[::]:80")
	}
	if len(s.counts) != len(want) || len(s.owners) == 0 {
		return false
	}
	for _, addr := range want {
		if s.counts[addr] != 1 && !(sharing && s.counts[addr] > 1 && slices.Contains(site.https, addr)) {
			return false
		}
	}
	return true
}

func (s siteSockets) replacedWorkers(previous siteSockets) bool {
	if s.master == "" || (previous.master != "" && s.master != previous.master) || len(s.workers) == 0 {
		return false
	}
	for pid := range previous.workers {
		if s.workers[pid] {
			return false
		}
	}
	return true
}

func (f flowSiteForms) checkPublic(ctx context.Context, ops flowSiteOps) (siteSockets, error) {
	site := f.legacy
	for _, ip := range f.addresses {
		anyAddr := "0.0.0.0:443"
		if ip.Is6() {
			anyAddr = "[::]:443"
		}
		if !slices.Contains(site.https, anyAddr) && !slices.Contains(site.https, net.JoinHostPort(ip.String(), "443")) {
			return siteSockets{}, errors.New("site does not cover the current DNS addresses")
		}
	}
	sockets, err := ops.sockets(ctx)
	if err != nil {
		return sockets, err
	}
	if !sockets.matches(site, false) {
		return sockets, errors.New("public site listeners differ from the registered configuration")
	}
	return sockets, ops.probePublic(ctx)
}

// Nginx acknowledges HUP before binding the new sockets. Require a new
// worker on 443 even when the addresses did not change.
func (ops flowSiteOps) waitPublic(ctx context.Context, before siteSockets, site legacyFlowSite, sharing bool) (siteSockets, error) {
	for attempt := 0; ; attempt++ {
		now, err := ops.sockets(ctx)
		if err == nil && now.matches(site, sharing) && now.replacedWorkers(before) {
			return now, nil
		}
		if attempt >= 20 {
			return now, errors.Join(errors.New("new Nginx listeners not confirmed"), err)
		}
		select {
		case <-ctx.Done():
			return now, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}
