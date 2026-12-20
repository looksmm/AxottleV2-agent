package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeEnrollmentRequiresMatchingLocalPolicy(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	policy := filepath.Join(dir, "policy")
	body := `{"agent_id":"ag_1","node_id":"test","auth_token":"axa_` + strings.Repeat("x", 40) + `","role":"node"}`
	if e := os.WriteFile(state, []byte(body), 0600); e != nil {
		t.Fatal(e)
	}
	set := func(s string) {
		if e := os.WriteFile(policy, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	set(`{"node_id":"test","agent_id":"ag_1","report_node_health":true}`)
	if _, _, e := parseNativeRegistration(state, policy); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{`{"node_id":"another","agent_id":"ag_1"}`, `{"node_id":"test","agent_id":"ag_2"}`, `{"node_id":"test","agent_id":"ag_1","managed_egress_node":"other"}`, `{"node_id":"test","agent_id":"ag_1","exec":"ls"}`} {
		set(bad)
		if _, _, e := parseNativeRegistration(state, policy); e == nil {
			t.Fatal(bad)
		}
	}
	set(`{"node_id":"test","agent_id":"ag_1"}`)
	if e := os.Chmod(state, 0644); e != nil {
		t.Fatal(e)
	}
	if _, _, e := parseNativeRegistration(state, policy); e == nil {
		t.Fatal("world-readable credential accepted")
	}
	if e := os.Symlink(policy, policy+".link"); e != nil {
		t.Fatal(e)
	}
	if _, e := privateNativeFile(policy + ".link"); e == nil {
		t.Fatal("policy symlink accepted")
	}
}

func TestNativeHeartbeatRetriesTransientResponse(t *testing.T) {
	attempts := 0
	err := awaitNativeHeartbeat(t.Context(), func(context.Context) error {
		attempts++
		if attempts == 1 {
			return nativeHeartbeatHTTPError(503)
		}
		return nil
	}, time.Millisecond)
	if err != nil || attempts != 2 {
		t.Fatal(attempts, err)
	}
	attempts = 0
	err = awaitNativeHeartbeat(t.Context(), func(context.Context) error { attempts++; return nativeHeartbeatHTTPError(403) }, time.Millisecond)
	if err == nil || attempts != 1 {
		t.Fatal(attempts, err)
	}
}

func TestRemnawaveEnrollmentMatchesConnection(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	policy := filepath.Join(dir, "policy")
	save := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	save(state, `{"agent_id":"ag_1","role":"remnawave","node_id":"","remnawave_connection_id":"rw_1","auth_token":"axa_`+strings.Repeat("x", 40)+`"}`)
	p := `{"agent_id":"ag_1","remnawave_connection_id":"rw_1","remnawave":{"app_container":"app","postgres_container":"db","database":"remna","username":"postgres","archive_directory":"/var/lib/test-archive"}}`
	save(policy, p)
	if _, _, err := parseNativeRegistration(state, policy); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(p, "rw_1", "rw_2", 1), strings.Replace(p, "ag_1", "ag_2", 1), strings.Replace(p, `"agent_id"`, `"node_id":"vpn","agent_id"`, 1)} {
		save(policy, bad)
		if _, _, err := parseNativeRegistration(state, policy); err == nil {
			t.Fatal("cross-registration policy accepted")
		}
	}
}
