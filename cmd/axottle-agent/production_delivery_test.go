package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const deliveryTestCheck = `{"axottle_expected_agent_id":"ag_1","Domain":"sub.example.org","Origin":"1.1.1.1","Target":"8.8.8.8","Prefix":""}`
const deliveryTestInstall = `{"axottle_expected_agent_id":"ag_1","Domain":"sub.example.org","Origin":"1.1.1.1","Target":"8.8.8.8","Prefix":"","PanelURL":"https://panel.example.org","Token":"example-test-token"}`

func TestSubscriptionDeliveryBinding(t *testing.T) {
	for kind, raw := range map[string]string{"subscription.install": deliveryTestInstall, "subscription.check": deliveryTestCheck} {
		task := productionTask{ID: "one", Kind: kind, Payload: []byte(raw)}
		for _, policy := range []nativePolicy{
			{}, {agentID: "ag_1", ManagedEgressNode: "node"},
			{agentID: "ag_1", nodeServices: true}, {agentID: "ag_1", manageNodePackages: true},
		} {
			r := executeProductionTask(t.Context(), task, policy)
			if nativeCapabilities(policy)["subscription_delivery"] || r.Status != "failed" || r.Result != nil || strings.Contains(r.Error, "example-test-token") {
				t.Fatal("replay or restricted registration accepted")
			}
		}
		data, _ := json.Marshal(task)
		var out bytes.Buffer
		if replayProductionTask(t.Context(), bytes.NewReader(data), &out) != nil || !strings.Contains(out.String(), `"status":"failed"`) || strings.Contains(out.String(), "example-test-token") {
			t.Fatal("unexpected replay result")
		}
		if _, ok := decodeDelivery([]byte(raw), kind == "subscription.install", "ag_1"); !ok {
			t.Fatal("valid task declined")
		}
		for _, bad := range []string{
			strings.Replace(raw, `"axottle_expected_agent_id":"ag_1",`, "", 1),
			strings.Replace(raw, "ag_1", "ag_2", 1),
			strings.Replace(raw, "{", `{"axottle_expected_agent_id":"ag_2",`, 1),
			strings.Replace(raw, "{", `{"Domain":"extra.test",`, 1),
			strings.Replace(raw, "{", `{"script":"test",`, 1),
			strings.Replace(raw, "Prefix", "prefix", 1),
			strings.Replace(raw, `"Prefix":""`, `"Prefix":null`, 1),
			strings.Replace(raw, `"Prefix":""`, `"Prefix":"_axottle_probe_204"`, 1),
			strings.Replace(raw, "example.org", "example.01", 1),
			strings.Replace(raw, "8.8.8.8", "1.1.1.1", 1),
		} {
			if _, ok := decodeDelivery([]byte(bad), kind == "subscription.install", "ag_1"); ok {
				t.Fatal("invalid task accepted")
			}
		}
		if _, ok := decodeDelivery([]byte(raw), kind != "subscription.install", "ag_1"); ok {
			t.Fatal("wrong field set accepted")
		}
	}
	for _, bad := range []string{
		strings.Replace(deliveryTestInstall, "panel.", "sub.", 1),
		strings.Replace(deliveryTestInstall, "panel.", "user@panel.", 1),
		strings.Replace(deliveryTestInstall, "https:", "http:", 1),
		strings.Replace(deliveryTestInstall, "example-test-token", `test\n`, 1),
		strings.Replace(deliveryTestInstall, "example-test-token", strings.Repeat("x", 8193), 1),
		strings.Replace(deliveryTestInstall, "{", `{"HorizonSHA256":"fake",`, 1),
	} {
		if _, ok := decodeDelivery([]byte(bad), true, "ag_1"); ok {
			t.Fatal("invalid settings accepted")
		}
	}
	for _, ip := range []string{"::1", "10.0.0.1", "127.0.0.1", "100.64.0.1", "192.0.2.1", "198.18.1.1", "224.1.1.1", "250.1.1.1", "169.254.1.1", "0.1.1.1"} {
		if deliveryIPv4(ip) {
			t.Fatalf("accepted non-public %s", ip)
		}
	}
}

type deliveryFixture struct {
	deliveryHost
	check, install      deliveryConfig
	reply               deliveryState
	loaded, reloadFails bool
	failCommand, output string
	calls               []string
}

func deliveryTestHost(t *testing.T) *deliveryFixture {
	t.Helper()
	f := &deliveryFixture{}
	f.root = t.TempDir()
	f.local = func(ip netip.Addr) bool { return ip.String() == "8.8.8.8" }
	f.check, _ = decodeDelivery([]byte(deliveryTestCheck), false, "ag_1")
	f.install, _ = decodeDelivery([]byte(deliveryTestInstall), true, "ag_1")
	f.reply = deliveryState{deliveryIdentity: f.check.deliveryIdentity, Installation: "running"}
	for _, dir := range []string{"/opt", "/var/lib", "/usr/local/lib", "/etc/systemd/system", "/proc/net"} {
		if err := os.MkdirAll(f.path(dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(f.path("/proc/net/tcp"), []byte("sl local_address remote_address st\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.run = func(_ context.Context, action, name string, args ...string) (string, error) {
		command := name + " " + strings.Join(args, " ")
		if strings.Contains(command, f.install.Token) || strings.Contains(action, f.install.Token) {
			t.Fatal("token in command")
		}
		f.calls = append(f.calls, command)
		if f.failCommand != "" && strings.Contains(command, f.failCommand) {
			return "", errors.New("unavailable")
		}
		if action != "" {
			if command != "/usr/bin/python3 -I -B "+deliveryKit+"/role.py" || (action != "check" && action != "install") {
				t.Fatal("unexpected controller")
			}
			if f.output != "" {
				return f.output, nil
			}
			b, _ := json.Marshal(f.reply)
			return string(b), nil
		}
		switch {
		case command == "/usr/bin/python3 --version":
			return "Python 3.11.1", nil
		case strings.HasPrefix(command, "/usr/bin/docker context inspect "):
			return "unix:///var/run/docker.sock", nil
		case strings.HasPrefix(command, "/usr/bin/docker --host unix:///var/run/docker.sock info "):
			return "28.1", nil
		case command == "/usr/bin/systemctl is-active --quiet docker.service":
			return "", nil
		case command == "/usr/bin/docker compose up --help":
			return "--wait-timeout --pull", nil
		case command == "/usr/bin/docker compose pull --help":
			return "--policy", nil
		case command == "/usr/bin/systemctl daemon-reload":
			if f.reloadFails {
				return "", errors.New("example-test-token")
			}
			f.loaded = true
			return "", nil
		case strings.HasPrefix(command, "/usr/bin/systemctl show "):
			if !f.loaded {
				if strings.Contains(command, "FragmentPath") {
					return "LoadState=not-found", nil
				}
				return "not-found", nil
			}
			return "LoadState=loaded\nFragmentPath=" + deliveryUnitFile + "\nNeedDaemonReload=no", nil
		default:
			t.Fatal("unexpected command")
			return "", nil
		}
	}
	return f
}

func (f *deliveryFixture) expect(t *testing.T, c deliveryConfig, installation, problem string) deliveryState {
	t.Helper()
	s, err := f.apply(t.Context(), c)
	if err != nil || s.deliveryIdentity != c.deliveryIdentity || s.Installation != installation || s.Problem != problem {
		t.Fatalf("got %q / %q / %v, want %q / %q", s.Installation, s.Problem, err, installation, problem)
	}
	out, _ := json.Marshal(s)
	if bytes.Contains(out, []byte(f.install.Token)) || bytes.Contains(out, []byte("PanelURL")) {
		t.Fatal("private config in state")
	}
	return s
}

func TestSubscriptionDeliveryPreflight(t *testing.T) {
	f := deliveryTestHost(t)
	f.expect(t, f.check, "staged", "")
	if !f.missing(deliveryKit) || !f.missing(deliverySettings) || !f.missing(deliveryUnitFile) || f.loaded {
		t.Fatal("check modified host")
	}
	for _, command := range []string{"python3 --version", "docker context", "docker.service", "docker --host", "compose up", "compose pull"} {
		f.failCommand = command
		f.expect(t, f.check, "", "prerequisites")
		f.expect(t, f.install, "", "prerequisites")
	}
	f.failCommand = ""
	if err := os.WriteFile(f.path("/proc/net/tcp6"), []byte("0: 00000000000000000000000000000000:01BB 00:00 0A\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.expect(t, f.check, "", "prerequisites")
	f.expect(t, f.install, "", "prerequisites")
	f.local = func(netip.Addr) bool { return false }
	f.calls = nil
	f.expect(t, f.install, "", "target_mismatch")
	if len(f.calls) > 0 || !f.missing(deliveryKit) || !f.missing(deliverySettings) {
		t.Fatal("touched wrong host")
	}
}

func TestSubscriptionDeliveryInstall(t *testing.T) {
	f := deliveryTestHost(t)
	f.reloadFails = true
	f.expect(t, f.install, "", "conflict")
	f.reloadFails = false
	f.expect(t, f.install, "running", "")
	f.expect(t, f.check, "running", "")
	f.reply.Installation = "failed"
	f.expect(t, f.check, "failed", "")
	f.reply.Installation = "running"
	f.expect(t, f.install, "running", "")
	if !f.loaded || !f.trusted(deliverySettings, 0600) || !f.trusted(deliveryKit, os.ModeDir|0700) || !f.trusted(deliveryUnitFile, 0644) {
		t.Fatal("bad permissions")
	}
	controller, _ := deliveryFiles.ReadFile("deliverykit/control.py")
	snapshot, _ := deliveryFiles.ReadFile("deliverykit/snapshot.cjs")
	if err := os.Mkdir(f.path("/opt/axottle-subscription"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := createDeliveryFile(f.path("/opt/axottle-subscription/snapshot.cjs"), snapshot, 0644); err != nil {
		t.Fatal(err)
	}
	if err := createDeliveryFile(f.path(deliveryController), controller, 0755); err != nil {
		t.Fatal(err)
	}
	inv := `{"Domain":"sub.example.org","Origin":"1.1.1.1","Target":"8.8.8.8","Prefix":"","Role":"target","Probe":"/_axottle_probe_204"}`
	if err := createDeliveryFile(f.path(deliveryInventory), []byte(inv), 0600); err != nil {
		t.Fatal(err)
	}
	f.reply = deliveryState{deliveryIdentity: f.check.deliveryIdentity, Installed: true, HTTPS: true, Synced: true, Pages: 4, Days: 15}
	if s := f.expect(t, f.check, "", ""); s != f.reply {
		t.Fatal("lost health observations")
	}
	other := f.install
	other.Token = "different"
	f.expect(t, other, "", "conflict")
	f.expect(t, f.check, "", "")
	if err := os.WriteFile(f.path(deliveryController), []byte("changed"), 0755); err != nil {
		t.Fatal(err)
	}
	f.expect(t, f.check, "", "conflict")
	f.expect(t, f.install, "", "conflict")
	if raw, _ := os.ReadFile(f.path(deliveryController)); string(raw) != "changed" {
		t.Fatal("overwrote controller")
	}
}

func TestSubscriptionDeliveryConflicts(t *testing.T) {
	for _, name := range []string{deliveryKit, deliverySettings, deliveryUnitFile, deliveryInventory, deliveryController, "/opt/axottle-subscription"} {
		t.Run(name, func(t *testing.T) {
			f := deliveryTestHost(t)
			if err := os.Symlink(f.path("absent"), f.path(name)); err != nil {
				t.Fatal(err)
			}
			f.expect(t, f.install, "", "conflict")
			if _, err := os.Readlink(f.path(name)); err != nil || f.loaded {
				t.Fatal("replaced existing path")
			}
		})
	}
	f := deliveryTestHost(t)
	if err := createDeliveryFile(f.path(deliveryUnitFile), []byte("owned"), 0644); err != nil {
		t.Fatal(err)
	}
	if f.stage(f.install) == nil || !f.missing(deliveryKit) || !f.missing(deliverySettings) || !f.matches(deliveryUnitFile, []byte("owned"), 0644) {
		t.Fatal("failed stage did not unwind safely")
	}
	g := deliveryTestHost(t)
	g.expect(t, g.install, "running", "")
	if err := os.WriteFile(g.path(deliveryKit+"/role.py"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	g.expect(t, g.check, "", "conflict")
	g.expect(t, g.install, "", "conflict")
}

func TestSubscriptionDeliveryRejectsOtherUnit(t *testing.T) {
	for _, status := range []string{
		"LoadState=loaded\nFragmentPath=/run/systemd/system/" + deliveryUnit + "\nNeedDaemonReload=no",
		"LoadState=loaded\nFragmentPath=" + deliveryUnitFile + "\nDropInPaths=/etc/override.conf\nNeedDaemonReload=yes",
	} {
		f := deliveryTestHost(t)
		f.expect(t, f.install, "running", "")
		run := f.run
		f.run = func(ctx context.Context, action, name string, args ...string) (string, error) {
			if action != "" || args[0] == "daemon-reload" {
				t.Fatal("attempted to activate another unit")
			}
			if args[0] == "show" {
				return status, nil
			}
			return run(ctx, action, name, args...)
		}
		f.expect(t, f.install, "", "conflict")
		f.expect(t, f.check, "", "conflict")
	}
}

func TestSubscriptionDeliveryRejectsUnexpectedOutput(t *testing.T) {
	f := deliveryTestHost(t)
	f.expect(t, f.install, "running", "")
	raw, _ := json.Marshal(f.reply)
	for _, output := range []string{"example-test-token", strings.Replace(string(raw), "sub.", "other.", 1),
		strings.Replace(string(raw), "running", f.install.Token, 1), strings.Replace(string(raw), "{", `{"Token":"example-test-token",`, 1),
		strings.Replace(string(raw), "{", `{"Problem":"example-test-token",`, 1)} {
		f.output = output
		s, err := f.apply(t.Context(), f.check)
		if err == nil || strings.Contains(err.Error(), f.install.Token) || s != (deliveryState{}) {
			t.Fatal("unsafe output")
		}
	}
	out := deliveryOutput{limit: 4096}
	if _, err := io.Copy(&out, io.LimitReader(strings.NewReader(strings.Repeat("a", 4097)), 4097)); err == nil {
		t.Fatal("output limit not enforced")
	}
}

func TestSubscriptionDeliveryPythonKit(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires Python 3.11+")
	}
	f := deliveryTestHost(t)
	f.expect(t, f.install, "running", "")
	// Exercise the real packaged role and archive parser on the staged files.
	// Keep all systemd interaction in memory, even on developer machines.
	const script = `
import runpy, sys, pathlib
if sys.version_info < (3,11):
    sys.exit(77)
base = pathlib.Path(sys.argv[1])
kit = base / "usr/local/lib/axottle-delivery"
handle = runpy.run_path(str(kit / "role.py"))["handle"]
calls = []
def systemctl(*args):
    calls.append(args)
    return b"loaded" if "LoadState" in args else b"inactive"
handle.__globals__.update(CONFIG=base/"etc/axottle-delivery.json", INVENTORY=base/"etc/axottle-subscription.json", systemctl=systemctl)
assert handle("check")["Installation"] == "staged"
assert handle("install")["Installation"] == "running"
assert calls[-1] == ("start", "--no-block")
`
	cmd := exec.CommandContext(t.Context(), python, "-I", "-B", "-c", script, f.root)
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 77 {
			t.Skip("requires Python 3.11+")
		}
		t.Fatalf("packaged role rejected staged configuration: %v", err)
	}
}

func TestDeliveryPageProblems(t *testing.T) {
	f := deliveryTestHost(t)
	f.expect(t, f.install, "running", "")
	for _, problem := range []string{"page_stopped", "page_unhealthy"} {
		f.reply = deliveryState{deliveryIdentity: f.check.deliveryIdentity, Installed: true, Problem: problem}
		if !f.expect(t, f.check, "", problem).Installed {
			t.Fatal("lost installed state")
		}
		f.reply.HTTPS = true
		if _, err := f.apply(t.Context(), f.check); err == nil {
			t.Fatal("contradictory status accepted")
		}
	}
}

func TestDeliveryScriptUpgrade(t *testing.T) {
	f := deliveryTestHost(t)
	f.expect(t, f.install, "running", "")
	path := f.path(deliveryKit + "/refresh.py")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := bytes.Replace(data, []byte("if (attempt.exists() and attempt.read_text().strip() == desired\n            and 0 <= time.time() - attempt.stat().st_mtime < 300):"), []byte("if attempt.exists() and 0 <= time.time() - attempt.stat().st_mtime < 300:"), 1)
	if bytes.Equal(data, old) || os.WriteFile(path, old, 0600) != nil {
		t.Fatal("old fixture")
	}
	f.expect(t, f.check, "update", "")
	if got, _ := os.ReadFile(path); !bytes.Equal(got, old) {
		t.Fatal("check edited the script")
	}
	if err := os.WriteFile(path, append(bytes.Clone(old), ' '), 0600); err != nil {
		t.Fatal(err)
	}
	f.expect(t, f.install, "", "conflict")
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	f.expect(t, f.install, "running", "")
	if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
		t.Fatal("script was not upgraded")
	}
}
