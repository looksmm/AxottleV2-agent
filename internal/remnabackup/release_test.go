package remnabackup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditOnlyTheEnrolledImage(t *testing.T) {
	const old = "remnawave/backend:3.4.10"
	next := "remnawave/backend:3.4.11@sha256:" + strings.Repeat("a", 64)
	for _, raw := range []string{
		"# π — note\r\nservices:\r\n  api:\r\n    image: '" + old + "'  # keep\r\n  other:\r\n    image: " + old + "\r\n",
		`{"name":"Тест","services":{"api":{"image":"` + old + `"},"other":{"image":"` + old + `"}}}`,
	} {
		field, e := backendField([]byte(raw), "api")
		if e != nil {
			t.Fatal(e)
		}
		got := string(field.replace([]byte(raw), next))
		if got != strings.Replace(raw, old, next, 1) {
			t.Fatalf("unrelated change in %q", got)
		}
		changed, e := backendField([]byte(got), "api")
		if e != nil {
			t.Fatal(e)
		}
		if string(changed.replace([]byte(got), old)) != raw {
			t.Fatal("did not preserve the exact original")
		}
	}
	for _, raw := range []string{
		"services: {api: {image: evil/backend:3.4.10}}",
		"services: {api: {image: &shared remnawave/backend:3.4.10}, other: {image: *shared}}",
		"x-base: &base {image: remnawave/backend:3.4.10}\nservices: {api: {<<: *base}}",
		"services: {api: {image: remnawave/backend:3.4.10, image: remnawave/backend:3.4.11}}",
		"services: {api: {image: 'remnawave/backend:${TAG}'}}",
	} {
		if _, e := backendField([]byte(raw), "api"); e == nil {
			t.Fatalf("accepted unsafe or ambiguous image: %s", raw)
		}
	}
}
func TestFixedReleaseOrdering(t *testing.T) {
	for _, c := range []struct {
		a, b string
		ok   bool
	}{
		{"3.4.11", "3.4.9", true}, {"v3.10.0", "3.9.9", true}, {"3.4.8", "3.4.9", false}, {"v3.4.9", "3.4.9", false},
		{"3", "2.0.0", false}, {"3.4.10-rc.2", "3.4.9", false}, {"latest", "3.4.9", false}, {"3.04.10", "3.4.9", false},
	} {
		if newer(c.a, c.b) != c.ok {
			t.Fatal(c)
		}
	}
}

func TestManifestConflictAndPermissions(t *testing.T) {
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "compose.yaml")
	old := []byte("original\n")
	next := []byte("next\n")
	if e = os.WriteFile(path, old, 0600); e != nil {
		t.Fatal(e)
	}
	if e = replaceManifest(path, fingerprint(old), next); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("manifest mode changed", e)
	}
	if e = replaceManifest(path, fingerprint(old), old); e == nil {
		t.Fatal("overwrote a concurrently changed manifest")
	}
	b, e := os.ReadFile(path)
	if e != nil || string(b) != string(next) {
		t.Fatal("concurrent edit lost", e)
	}
	link := filepath.Join(dir, "link")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, _, e = readManifest(link); e == nil {
		t.Fatal("followed manifest symlink")
	}
	if e = os.Chmod(path, 0666); e != nil {
		t.Fatal(e)
	}
	if _, _, e = readManifest(path); e == nil {
		t.Fatal("accepted a world-writable manifest")
	}
}
func TestCompletedReleaseDelivery(t *testing.T) {
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	p := Policy{App: "app", Postgres: "db", User: "postgres", Database: "test", Directory: dir, ReleaseCompose: filepath.Join(dir, "compose.yml")}
	s := releaseState{UpdateID: "task_1", Phase: "active", Update: releaseRequest{Target: "3.4.11"}, From: "3.4.10", To: "3.4.11"}
	if e = p.keepTerminalReceipt(s); e != nil {
		t.Fatal(e)
	}
	out, e := p.Release(t.Context(), "task_1", "remnawave.update", []byte(`{"target_tag":"3.4.11"}`))
	if e != nil || out.(releaseResult).Stage != "recreate" {
		t.Fatal(out, e)
	}
	if _, e = p.Release(t.Context(), "task_1", "remnawave.update", []byte(`{"target_tag":"3.4.12"}`)); e == nil {
		t.Fatal("task ID reused for a different version")
	}
	for _, args := range []string{`{"target_tag":"latest"}`, `{"target_tag":"3.4.11","compose_file":"/tmp/foreign.yml"}`, `{"target_tag":"3.4.11","repository":"example.invalid/backend"}`} {
		if v, e := p.Release(t.Context(), "new", "remnawave.update", []byte(args)); e == nil || v != nil {
			t.Fatalf("accepted unsafe target %s", args)
		}
	}
}

func TestRecoverReleaseReceiptAfterRestart(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{App: "backend", Postgres: "db", User: "u", Database: "db", Directory: dir, ReleaseCompose: filepath.Join(dir, strings.Repeat("long-segment/", 200), "compose.yaml")}
	s := releaseState{Binding: p.binding(), UpdateID: "previous", RevertID: "last", Phase: "reverted", From: "3.4.10", To: "3.4.11"}
	s.Update = releaseRequest{Expected: s.From, Target: s.To, Compose: p.ReleaseCompose}
	s.Revert = releaseRequest{Expected: s.To, Target: s.From, Compose: p.ReleaseCompose}
	if err = p.saveState(s); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(s.Revert)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Release(t.Context(), s.RevertID, "remnawave.revert", raw)
	if err != nil || !got.(releaseResult).RolledBack {
		t.Fatal("terminal receipt recovery failed", err)
	}
	p.Database = "other"
	if _, err = p.Release(t.Context(), s.RevertID, "remnawave.revert", raw); err == nil {
		t.Fatal("accepted another deployment's receipt")
	}
}
func TestDockerReportsFinalCauseWithoutCommandOutput(t *testing.T) {
	var stream dockerStderr
	for range 200 {
		stream.Write([]byte(strings.Repeat("x", 159)))
	}
	stream.Write([]byte("sensitive-example unhealthy"))
	if len(stream.data) != 4096 || clientError(string(stream.data)) != "backend failed its container health check" {
		t.Fatal("missing or unfiltered health check diagnostic")
	}
}
