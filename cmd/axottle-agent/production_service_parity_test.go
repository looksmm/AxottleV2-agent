package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeServiceInventory(t *testing.T) {
	r := parseUnitInventory("● a.service loaded failed failed A service\nx.service loaded active running X\n", "alias.service alias -\na.service disabled disabled\n")
	if len(r) != 3 || r[0].Name != "a.service" || r[0].File != "disabled" || r[1].Load != "not-loaded" || r[2].File != "" {
		t.Fatalf("%+v", r)
	}
	for _, bad := range []string{"-oops.service", "../bad.service", "a@.timer", "a\n.service"} {
		if serviceName(bad) {
			t.Fatal(bad)
		}
	}
	if !serviceName(`dev-disk\x2d0.service`) {
		t.Fatal("escaped service not recognized")
	}
}
func TestNativeSystemdActionReplaysReceipt(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	const unit = "fixture.service"
	policy := nativePolicy{ReceiptDir: dir, SystemdActions: map[string][]string{unit: unitActions}}
	script := `#!/bin/sh
cd "$(dirname "$0")" || exit 1
case "$1" in
 show)
  state=$(cat state)
  id=$(cat invocation)
  printf 'Id=%s\nLoadState=loaded\nActiveState=%s\nInvocationID=%s\nCanStart=yes\nCanStop=yes\nCanReload=yes\n' "$(cat name)" "$state" "$id"
  ;;
 start|stop|reload|restart)
  echo "$1" >> calls
  case "$1" in start) echo active > state;; stop) echo inactive > state;; restart) echo bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb > invocation;; esac
  ;;
 *) exit 2;;
esac`
	for filename, content := range map[string]string{"systemctl": script, "state": "inactive", "name": unit, "invocation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		if e := os.WriteFile(filepath.Join(dir, filename), []byte(content), 0700); e != nil {
			t.Fatal(e)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	run := func(id, action string, confirmed bool) productionResult {
		p, _ := json.Marshal(map[string]any{"unit": unit, "action": action, "confirmed": confirmed})
		return executeProductionTask(t.Context(), productionTask{ID: id, Kind: "systemd.action", Payload: p}, policy)
	}
	if run("unconfirmed", "start", false).Status != "failed" {
		t.Fatal("confirmation bypass")
	}
	for _, op := range []string{"start", "restart", "reload", "stop"} {
		for range 2 {
			r := run("id-"+op, op, true)
			if r.Status != "succeeded" {
				t.Fatal(op, r.Error)
			}
		}
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if string(calls) != "start\nrestart\nreload\nstop\n" {
		t.Fatal(string(calls))
	}
	if run("id-start", "restart", true).Status != "failed" {
		t.Fatal("task ID rebound")
	}
	if err := os.WriteFile(filepath.Join(dir, "name"), []byte("different.service"), 0600); err != nil {
		t.Fatal(err)
	}
	if run("alias", "start", true).Status != "failed" {
		t.Fatal("retargeted alias accepted")
	}
	if validateActionPolicy(map[string][]string{"axottle-agent.service": {"stop"}}) == nil {
		t.Fatal("agent could stop itself")
	}
}
func TestNativeHAProxyDrift(t *testing.T) {
	dir := t.TempDir()
	state := haStatus{State: "not_applied", Installed: true}
	r, e := haConfiguration(dir, state)
	if e != nil || r.State != "not_applied" {
		t.Fatal(r, e)
	}
	for target, fixture := range map[string]string{"state.json": "haproxy-v1.json", "haproxy.cfg": "haproxy-v1.cfg"} {
		data, e := os.ReadFile(filepath.Join("testdata", fixture))
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, target), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.WriteFile(filepath.Join(dir, "runtime.lock"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	r, e = haConfiguration(dir, state)
	if e != nil || r.State != "valid" || r.FlowCount != 2 {
		t.Fatal(r, e)
	}
	f := filepath.Join(dir, "haproxy.cfg")
	b, _ := os.ReadFile(f)
	if e = os.WriteFile(f, []byte(strings.Replace(string(b), "127.0.0.1:23456", "127.0.0.1:23457", 1)), 0600); e != nil {
		t.Fatal(e)
	}
	r, e = haConfiguration(dir, state)
	if e != nil || r.State != "invalid" {
		t.Fatal(r, e)
	}
	for _, s := range []string{`{"flows":[]}`, `{"flows":{},"pending":{"token":"testing"}}`} {
		if e = os.WriteFile(filepath.Join(dir, "state.json"), []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = haConfiguration(dir, state); e == nil {
			t.Fatal("ambiguous state accepted")
		}
	}
}

// Run only against an explicitly supplied, disposable systemd unit on a Linux staging node.
func TestNativeFixtureServiceLifecycle(t *testing.T) {
	unit := os.Getenv("AXOTTLE_TEST_DISPOSABLE_UNIT")
	if unit == "" {
		t.Skip("requires a disposable systemd unit")
	}
	if !strings.HasPrefix(unit, "axottle-parity-fixture-") || !serviceName(unit) {
		t.Fatal("expected disposable test unit")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p := nativePolicy{ReceiptDir: dir, SystemdActions: map[string][]string{unit: unitActions}}
	for _, op := range []string{"start", "reload", "restart", "stop"} {
		raw, _ := json.Marshal(map[string]any{"unit": unit, "action": op, "confirmed": true})
		task := productionTask{Kind: "systemd.action", ID: "test-" + op, Payload: raw}
		a := executeProductionTask(context.Background(), task, p)
		if a.Status != "succeeded" {
			t.Fatalf("%s: %s", op, a.Error)
		}
		b := executeProductionTask(t.Context(), task, p)
		if b.Status != "succeeded" || a.Result.(systemDetail).Captured != b.Result.(systemDetail).Captured {
			t.Fatalf("redelivery %s: %s", op, b.Error)
		}
	}
}

func TestNativeHAProxyDrainedIPv6AndBandwidth(t *testing.T) {
	dir := t.TempDir()
	for file, fixture := range map[string]string{"haproxy.cfg": "haproxy-ipv6.cfg", "state.json": "haproxy-ipv6.json"} {
		b, e := os.ReadFile(filepath.Join("testdata", fixture))
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, file), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(dir, "runtime.lock"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := haConfiguration(dir, haStatus{})
	if e != nil || r.State != "valid" {
		t.Fatal(r, e)
	}
}

func TestServiceJournalEntries(t *testing.T) {
	entries, err := parseSystemJournal([]byte(`{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"5","MESSAGE":"service ready"}
{"__REALTIME_TIMESTAMP":"1700000000000001","PRIORITY":"3","MESSAGE":"password=synthetic"}`))
	if err != nil || len(entries) != 2 || entries[0].Message != "service ready" || entries[0].Timestamp.IsZero() || entries[1].Priority != 3 || entries[1].Message != "[redacted]" {
		t.Fatal(entries, err)
	}
}
