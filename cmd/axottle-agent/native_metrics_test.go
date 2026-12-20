package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeMetricsUseDeltasAndExcludeLoopback(t *testing.T) {
	dir := t.TempDir()
	if e := os.Mkdir(filepath.Join(dir, "net"), 0700); e != nil {
		t.Fatal(e)
	}
	write := func(name, value string) {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("stat", "cpu 100 0 0 100 0 0 0 0 90 0\n")
	write("meminfo", "MemTotal: 20 kB\nMemAvailable: 4 kB\nSwapTotal: 2 kB\nSwapFree: 1 kB\n")
	write("loadavg", "1.3 2 3 2/102 45\n")
	write("uptime", "234.91 233.91\n")
	write("net/dev", "lo: 6000 0 0 0 0 0 0 0 3000 0 0 0 0 0 0 0\neth0: 160 0 0 0 0 0 0 0 480 0 0 0 0 0 0 0\n")
	s, e := readHostCounters(dir, dir)
	if e != nil {
		t.Fatal(e)
	}
	if s.cpuTotal != 200 || s.rx != 160 || s.tx != 480 || s.fields["mem_used_bytes"] != uint64(16*1024) {
		t.Fatal(s)
	}
	prev := s
	prev.cpuTotal = 100
	prev.cpuIdle = 50
	prev.rx = 100
	prev.tx = 360
	prev.at = prev.at.Add(-2 * time.Second)
	m, ok := s.measure(prev)
	if !ok || m["cpu_percent"] != float64(50) || m["net_rx_bps"] != float64(30) || m["net_tx_bps"] != float64(60) {
		t.Fatal(m)
	}
	prev.rx = 500
	if _, ok = s.measure(prev); ok {
		t.Fatal("counter reset produced a rate")
	}
	if _, ok = s.measure(hostCounters{}); ok {
		t.Fatal("first sample produced a rate")
	}
}

func TestStableEngineAcceptsQueuedObservations(t *testing.T) {
	status := http.StatusAccepted
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	send := func() error {
		return postNativeObservation(t.Context(), srv.Client(), srv.URL, "fixture", "/agent/v1/metrics", map[string]any{})
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	status = http.StatusServiceUnavailable
	if err := send(); err == nil {
		t.Fatal("unacknowledged sample reported as sent")
	}
}
