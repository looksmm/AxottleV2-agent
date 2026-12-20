package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeEnrollmentSurvivesInterruptedPolicyWrite(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body struct {
			Token string `json:"enrollment_token"`
		}
		if r.Method != "POST" || r.URL.Path != "/agent/v1/enroll" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Token != "axe_"+strings.Repeat("x", 36) {
			http.Error(w, "bad request", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(nativeEnrollment{AgentID: "ag_one", NodeID: "node-one", Role: "node", Token: "axa_" + strings.Repeat("s", 40)})
	}))
	defer srv.Close()
	root, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(root, "enroll-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	state := filepath.Join(dir, "state", "state.json")
	policy := filepath.Join(dir, "policy", "source.json")
	args := []string{"--panel", srv.URL, "--node", "node-one", "--state", state, "--policy", policy, "--receipts", filepath.Join(dir, "receipts")}
	enroll := func(v string) error { return enrollNative(context.Background(), args, strings.NewReader(v)) }
	if err := enroll("bad"); err == nil || calls != 0 {
		t.Fatal("invalid invitation accepted")
	}
	if err := enroll("axe_" + strings.Repeat("x", 36)); err != nil {
		t.Fatal(err)
	}
	st, p, err := parseNativeRegistration(state, policy)
	if err != nil || st.SourcePanel != srv.URL || p.NodeID != "node-one" || !p.ReportNodeHealth {
		t.Fatal("node identity or defaults missing", err)
	}
	for _, path := range []string{state, policy} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal(path, err)
		}
	}
	if err = os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	if err = enroll(""); err != nil || calls != 1 {
		t.Fatal("retry used the invitation again", err)
	}
	args[3] = "other"
	if err = enroll(""); err == nil || calls != 1 {
		t.Fatal("rebound existing credentials")
	}
}

func TestNativeEnrollmentRejectsResponseForDifferentNode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(nativeEnrollment{AgentID: "ag_other", NodeID: "other", Role: "node", Token: "axa_" + strings.Repeat("x", 40)})
	}))
	defer srv.Close()
	if _, err := requestNativeEnrollment(context.Background(), srv.URL, "selected", "axe_"+strings.Repeat("x", 36)); err == nil {
		t.Fatal("accepted wrong node")
	}
}

func TestAutoEnrollFromEnvCreatesStateAndPolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Token string `json:"enrollment_token"`
		}
		if r.Method != "POST" || r.URL.Path != "/agent/v1/enroll" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Token != "axe_"+strings.Repeat("z", 36) {
			http.Error(w, "bad request", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(nativeEnrollment{AgentID: "ag_auto", NodeID: "node-auto", Role: "node", Token: "axa_" + strings.Repeat("k", 40)})
	}))
	defer srv.Close()

	root, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(root, "auto-enroll-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	t.Setenv("AXE_ROLE", "node")
	t.Setenv("AXE_TOKEN", "axe_"+strings.Repeat("z", 36))

	state := filepath.Join(dir, "state", "state.json")
	policy := filepath.Join(dir, "policy", "source-policy.json")
	if err := autoEnrollFromEnv(context.Background(), srv.URL, state, policy); err != nil {
		t.Fatalf("autoEnrollFromEnv failed: %v", err)
	}
	st, p, err := parseNativeRegistration(state, policy)
	if err != nil {
		t.Fatalf("parseNativeRegistration failed: %v", err)
	}
	if st.NodeID != "node-auto" || st.AgentID != "ag_auto" || st.SourcePanel != srv.URL {
		t.Fatalf("unexpected state: %+v", st)
	}
	if !p.nodeServices || !p.manageNodePackages || p.WarpControl == nil || !p.WarpControl.AllowInstall || !p.WarpControl.AcceptTerms {
		t.Fatalf("unexpected policy defaults: %+v", p)
	}
}

func TestProductionTasksRejectUnavailableOperations(t *testing.T) {
	p := nativePolicy{nodeServices: true, ManagedEgressNode: "node-1"}
	for _, kind := range []string{"capabilities.provision", "scanner_guard.status", "abuse.log_excerpt"} {
		res := executeProductionTask(context.Background(), productionTask{
			ID:      "tsk_" + strings.ReplaceAll(kind, ".", "_"),
			Kind:    kind,
			Payload: json.RawMessage(`{"reason":"test"}`),
		}, p)
		if res.Status != "failed" || !strings.Contains(res.Error, kind) || res.Result != nil {
			t.Fatalf("unsupported task %s: %+v", kind, res)
		}
	}
}
