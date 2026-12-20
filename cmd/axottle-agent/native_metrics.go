package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Stable Engine reports network rates in bytes per second. It derives CPU usage
// from aggregate tick deltas; the first observation only provides a baseline.
type hostCounters struct {
	at                time.Time
	cpuTotal, cpuIdle uint64
	rx, tx            uint64
	fields            map[string]any
}

func kernelFile(root, name string) (string, error) {
	f, e := os.Open(filepath.Join(root, name))
	if e != nil {
		return "", e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return "", errors.New("kernel telemetry exceeds size limit")
	}
	return string(b), nil
}
func numbers(fields []string) ([]uint64, error) {
	out := make([]uint64, len(fields))
	for i, x := range fields {
		n, e := strconv.ParseUint(x, 10, 64)
		if e != nil {
			return nil, e
		}
		out[i] = n
	}
	return out, nil
}
func readHostCounters(proc, volume string) (hostCounters, error) {
	s := hostCounters{at: time.Now(), fields: make(map[string]any)}
	for _, name := range []string{"stat", "loadavg", "uptime", "meminfo", "net/dev"} {
		raw, e := kernelFile(proc, name)
		if e != nil {
			return s, e
		}
		switch name {
		case "stat":
			first, _, _ := strings.Cut(raw, "\n")
			f := strings.Fields(first)
			if len(f) < 9 || f[0] != "cpu" {
				return s, errors.New("missing CPU counters")
			}
			ticks, e := numbers(f[1:9])
			if e != nil {
				return s, e
			}
			for _, n := range ticks {
				s.cpuTotal += n
			}
			s.cpuIdle = ticks[3] + ticks[4]
		case "loadavg":
			fields := strings.Fields(raw)
			if len(fields) < 3 {
				return s, errors.New("missing load averages")
			}
			for i, k := range []string{"load_avg_1", "load_avg_5", "load_avg_15"} {
				v, e := strconv.ParseFloat(fields[i], 64)
				if e != nil {
					return s, e
				}
				s.fields[k] = v
			}
		case "uptime":
			f := strings.Fields(raw)
			if len(f) == 0 {
				return s, errors.New("missing uptime")
			}
			u, e := strconv.ParseFloat(f[0], 64)
			if e != nil || u < 0 {
				return s, errors.New("invalid uptime")
			}
			s.fields["uptime_seconds"] = int64(u)
		case "meminfo":
			m := make(map[string]uint64)
			for line := range strings.SplitSeq(raw, "\n") {
				f := strings.Fields(line)
				if len(f) != 3 || f[2] != "kB" {
					continue
				}
				n, e := strconv.ParseUint(f[1], 10, 64)
				if e != nil {
					return s, e
				}
				m[f[0]] = n * 1024
			}
			for _, g := range []struct{ prefix, total, avail string }{{"mem", "MemTotal:", "MemAvailable:"}, {"swap", "SwapTotal:", "SwapFree:"}} {
				t, tok := m[g.total]
				a, aok := m[g.avail]
				if !tok || !aok || a > t {
					return s, errors.New("incomplete memory counters")
				}
				s.fields[g.prefix+"_total_bytes"] = t
				s.fields[g.prefix+"_used_bytes"] = t - a
			}
		case "net/dev":
			for line := range strings.SplitSeq(raw, "\n") {
				iface, values, ok := strings.Cut(line, ":")
				if !ok || strings.TrimSpace(iface) == "lo" {
					continue
				}
				f := strings.Fields(values)
				if len(f) < 16 {
					return s, errors.New("invalid interface counters")
				}
				n, e := numbers([]string{f[0], f[8]})
				if e != nil {
					return s, e
				}
				s.rx += n[0]
				s.tx += n[1]
			}
		}
	}
	var fs unix.Statfs_t
	if e := unix.Statfs(volume, &fs); e != nil {
		return s, e
	}
	if fs.Bfree > fs.Blocks {
		return s, errors.New("invalid filesystem counters")
	}
	s.fields["disk_total_bytes"] = uint64(fs.Blocks) * uint64(fs.Bsize)
	s.fields["disk_used_bytes"] = uint64(fs.Blocks-fs.Bfree) * uint64(fs.Bsize)
	s.fields["net_rx_bytes"] = s.rx
	s.fields["net_tx_bytes"] = s.tx
	s.fields["timestamp"] = s.at.UTC()
	return s, nil
}
func (s hostCounters) measure(prev hostCounters) (map[string]any, bool) {
	elapsed := s.at.Sub(prev.at).Seconds()
	if prev.at.IsZero() || elapsed <= 0 || s.cpuTotal <= prev.cpuTotal || s.cpuIdle < prev.cpuIdle || s.rx < prev.rx || s.tx < prev.tx {
		return nil, false
	}
	total, idle := s.cpuTotal-prev.cpuTotal, s.cpuIdle-prev.cpuIdle
	if idle > total {
		return nil, false
	}
	s.fields["cpu_percent"] = 100 * float64(total-idle) / float64(total)
	s.fields["net_rx_bps"] = float64(s.rx-prev.rx) / elapsed
	s.fields["net_tx_bps"] = float64(s.tx-prev.tx) / elapsed
	return s.fields, true
}
func postNativeObservation(ctx context.Context, c *http.Client, origin, key, path string, body any) error {
	res, err := nativeRequest(ctx, c, origin, key, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusAccepted && res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("observation returned HTTP %d", res.StatusCode)
	}
	return nil
}
func sendNativeServices(ctx context.Context, c *http.Client, origin, key string) error {
	data, e := productionServices(ctx, json.RawMessage(`{}`))
	if e != nil {
		return e
	}
	return postNativeObservation(ctx, c, origin, key, "/agent/v1/services", struct {
		Timestamp time.Time `json:"timestamp"`
		productionServiceList
	}{time.Now().UTC(), data})
}
func sampleNativeMetrics(ctx context.Context, c *http.Client, origin, key string) error {
	first, err := readHostCounters("/proc", "/")
	if err != nil {
		return err
	}
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	second, err := readHostCounters("/proc", "/")
	if err != nil {
		return err
	}
	m, ok := second.measure(first)
	if !ok {
		return errors.New("metrics counters changed during sampling")
	}
	return postNativeObservation(ctx, c, origin, key, "/agent/v1/metrics", m)
}

func streamNativeHealth(ctx context.Context, c *http.Client, origin, key string, interval time.Duration) {
	var prev hostCounters
	var lastServices time.Time
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s, err := readHostCounters("/proc", "/")
		if err == nil {
			if m, ready := s.measure(prev); ready {
				err = postNativeObservation(ctx, c, origin, key, "/agent/v1/metrics", m)
			}
			prev = s
		}
		if err != nil && ctx.Err() == nil {
			log.Print("native agent: node metrics unavailable")
		}
		if time.Since(lastServices) >= 2*time.Minute {
			if sendNativeServices(ctx, c, origin, key) == nil {
				lastServices = time.Now()
			} else if ctx.Err() == nil {
				log.Print("native agent: service report unavailable")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
