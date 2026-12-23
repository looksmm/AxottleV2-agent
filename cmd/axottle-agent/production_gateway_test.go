package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const gatewayCheck = `{"Release":"1.24.0","axottle_expected_agent_id":"ag_1","CoreURL":"https://core.example.org","Domain":"sub.example.org","Origin":"1.1.1.1","Target":"8.8.8.8","Prefix":""}`

func TestSubscriptionGatewayEnvelope(t *testing.T) {
	policy := nativePolicy{agentID: "ag_1", sourcePanel: "https://core.example.org"}
	key := strings.Repeat("a", 64)
	for _, field := range []string{"", `"Key":"` + key + `",`, `"KeySHA256":"` + key + `",`} {
		raw := strings.Replace(gatewayCheck, "{", "{"+field, 1)
		install := strings.HasPrefix(field, `"Key"`)
		if _, ok := decodeGateway([]byte(raw), install, policy); !ok {
			t.Fatal("valid task declined")
		}
		if _, ok := decodeGateway([]byte(raw), !install, policy); ok {
			t.Fatal("secret disclosure or install with missing key")
		}
		for _, bad := range []string{
			strings.Replace(raw, "1.24.0", "latest", 1),
			strings.Replace(raw, "{", `{"PreviousSHA256":"short",`, 1),
			strings.Replace(raw, `"ag_1"`, `"ag_2"`, 1),
			strings.Replace(raw, "core.example", "other.example", 1),
			strings.Replace(raw, "8.8.8.8", "1.1.1.1", 1),
			strings.Replace(raw, "{", `{"Key":"x",`, 1),
			strings.Replace(raw, "{", `{"KeySHA256":"",`, 1),
			strings.Replace(raw, "{", `{"KeySHA256":null,`, 1),
			strings.Replace(raw, "{", `{"Archive":"file:///test",`, 1),
			strings.Replace(raw, "{", `{"Domain":"extra",`, 1),
			strings.Replace(raw, "{", `{"domain":"x",`, 1),
			strings.Replace(raw, "{", `{"axottle_expected_agent_id":"ag_1",`, 1),
		} {
			if _, ok := decodeGateway([]byte(bad), install, policy); ok {
				t.Fatal("accepted invalid task")
			}
		}
		kind := "subscription.gateway.check"
		if install {
			kind = "subscription.gateway.install"
		}
		r := executeProductionTask(t.Context(), productionTask{Kind: kind, ID: "one", Payload: []byte(raw)}, policy)
		if r.Status != "failed" || r.Result != nil || strings.Contains(r.Error, key) || nativeCapabilities(policy)["subscription_gateway"] {
			t.Fatal("restricted registration accepted")
		}
	}
}

func TestSubscriptionGatewayHost(t *testing.T) {
	f := deliveryTestHost(t)
	if err := os.Mkdir(f.path("/run"), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := gatewayConfig{deliveryIdentity: f.check.deliveryIdentity, CoreURL: "https://core.example.org", KeySHA256: strings.Repeat("b", 64)}
	base := f.run
	worker, unit, starts := "missing", "inactive", 0
	var fail bool
	f.run = func(ctx context.Context, action, name string, args ...string) (string, error) {
		command := name + " " + strings.Join(args, " ")
		if strings.Contains(command, strings.Repeat("a", 64)) || action != "" {
			t.Fatal("credentials in command")
		}
		switch {
		case strings.HasSuffix(command, "--value "+gatewayUnit):
			return unit, nil
		case name == "/usr/bin/python3" && args[len(args)-1] == "check":
			dir := filepath.Dir(args[2])
			raw, err := os.ReadFile(filepath.Join(dir, "job.json"))
			if err != nil || bytes.Contains(raw, []byte(strings.Repeat("a", 64))) {
				t.Fatal("private value in check")
			}
			if _, err := os.Lstat(filepath.Join(dir, "edge.json")); !os.IsNotExist(err) {
				t.Fatal("key staged for check")
			}
			return worker, nil
		case name == "/usr/bin/systemd-run":
			starts++
			dir := filepath.Dir(args[len(args)-2])
			info, err := os.Stat(filepath.Join(dir, "edge.json"))
			if err != nil || info.Mode() != 0600 || args[len(args)-1] != "install" {
				t.Fatal("wrong job")
			}
			if fail {
				return "", errors.New("failure")
			}
			return "", nil
		}
		return base(ctx, action, name, args...)
	}
	expect := func(want, problem string, count int) {
		t.Helper()
		got := f.gateway(t.Context(), cfg)
		raw, _ := json.Marshal(got)
		if got.Gateway != want || got.Problem != problem || got.deliveryIdentity != cfg.deliveryIdentity || starts != count ||
			bytes.Contains(raw, []byte("Key")) || bytes.Contains(raw, []byte(cfg.CoreURL)) {
			t.Fatalf("unexpected status %s / %s / starts %d", got.Gateway, got.Problem, starts)
		}
	}
	expect("missing", "", 0)
	cfg.key = strings.Repeat("a", 64)
	worker = "ready"
	expect("ready", "", 0)
	worker = "conflict"
	expect("failed", "conflict", 0)
	worker = "unexpected-private-output"
	expect("failed", "conflict", 0)
	worker = "outdated"
	fail = true
	expect("failed", "activation", 1)
	if entries, _ := os.ReadDir(f.path("/run")); len(entries) > 0 {
		t.Fatal("failed handoff left credentials")
	}
	fail = false
	expect("running", "", 2)
	unit = "activating"
	expect("running", "", 2)
	cfg.Target = "9.9.9.9"
	expect("failed", "target_mismatch", 2)
}

func TestSubscriptionGatewayKit(t *testing.T) {
	path, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires Python 3.11+")
	}
	if exec.Command(path, "-I", "-B", "-c", "import hashlib; assert hasattr(hashlib,'file_digest')").Run() != nil {
		t.Skip("requires Python 3.11+")
	}
	dir := t.TempDir()
	if err := stageGateway(dir, gatewayConfig{}); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-I", "-B", "gatewaykit/test_worker.py", dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Log(string(out))
}
