package remnabackup

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func managed(t *testing.T) (Policy, Runtime) {
	t.Helper()
	p := Policy{App: "backend", Postgres: "db", Database: "remna", User: "postgres", Directory: t.TempDir()}
	return p, Runtime{Project: "fixture", Container: p.Postgres, Database: p.Database, Username: p.User}
}
func TestLocalDiscoveryChecksActualDatabase(t *testing.T) {
	p, _ := managed(t)
	inspect := func(body string) inspection {
		t.Helper()
		var i inspection
		if err := json.Unmarshal([]byte(body), &i); err != nil {
			t.Fatal(err)
		}
		return i
	}
	app := inspect(`{"Name":"/backend","Config":{"Image":"docker.io/remnawave/backend@sha256:123","Env":["DATABASE_URL=postgresql://postgres:private@sql:5544/remna?schema=public"],"Labels":{"com.docker.compose.project":"case"}},"State":{"Running":true},"NetworkSettings":{"Networks":{"private":{"NetworkID":"network"}}}}`)
	db := inspect(`{"Name":"/db","Config":{"Labels":{"com.docker.compose.project":"case"}},"State":{"Running":true},"NetworkSettings":{"Networks":{"private":{"NetworkID":"network","Aliases":["sql"]}}}}`)
	db.ID = strings.Repeat("a", 64)
	r, err := p.resolve(app, db)
	if err != nil || r.Port != 5544 || r.Host != "sql" || r.dbID != db.ID {
		t.Fatalf("runtime %+v, %v", r, err)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "private@") || strings.Contains(string(raw), "database_source_container") {
		t.Fatal("managed discovery must not expose credentials or select the external database transport")
	}
	for _, url := range []string{"postgres://postgres@external:5544/remna", "postgres://postgres@sql:5544/remna?host=other", "postgres://postgres@sql:5544/other", "postgres://other@sql:5544/remna", "postgres://postgres@sql:0/remna"} {
		app.Config.Env = []string{"DATABASE_URL=" + url}
		if _, err = p.resolve(app, db); err == nil {
			t.Fatal("accepted changed database")
		}
	}
	app.Config.Env = []string{"DATABASE_URL=postgres://postgres@sql/remna"}
	db.Config.Labels["com.docker.compose.project"] = "different"
	if _, err = p.resolve(app, db); err == nil {
		t.Fatal("accepted different Compose project")
	}
}
func seed(t *testing.T, p Policy, r Runtime, id int64, expires time.Time) backupRecord {
	t.Helper()
	data := []byte("synthetic archive")
	path := filepath.Join(p.Directory, fmt.Sprintf("remnawave_%d.rwbak", id))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	b := backupRecord{Database: r.Database, Username: r.Username, Container: r.Container, ExpiresAt: expires, Archive: archive{int64(len(data)), path, fmt.Sprintf("%x", sha256.Sum256(data)), "agent"}}
	if err := writeRecord(p.Directory, filepath.Join(p.Directory, fmt.Sprintf(".backup-%d.json", id)), b); err != nil {
		t.Fatal(err)
	}
	return b
}
func TestArchivePublicationCanResumeAfterCrash(t *testing.T) {
	p, r := managed(t)
	b := seed(t, p, r, 39, time.Time{})
	if err := os.Rename(b.Archive.Path, b.Archive.Path+".pending"); err != nil {
		t.Fatal(err)
	}
	out, err := p.backup(t.Context(), r, request{BackupID: 39})
	if err != nil || out != b.Archive {
		t.Fatalf("resume: %+v %v", out, err)
	}
	if err = os.WriteFile(b.Archive.Path+".pending", []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = p.publishArchive(b.Archive.Path); err == nil {
		t.Fatal("accepted conflicting publication")
	}
}
func TestRetentionUsesOriginalProfileAndLeavesLegacyArchives(t *testing.T) {
	p, r := managed(t)
	now := time.Now()
	old := seed(t, p, r, 31, now.Add(-time.Hour))
	later := seed(t, p, r, 32, now.Add(time.Hour))
	forever := seed(t, p, r, 33, time.Time{})
	other := r
	other.Database = "another"
	foreign := seed(t, p, other, 34, now.Add(-time.Hour))
	legacy := filepath.Join(p.Directory, "remnawave_20261010_100000_18.rwbak")
	if err := os.WriteFile(legacy, []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.prune(t.Context(), r, 45, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old.Archive.Path); !os.IsNotExist(err) {
		t.Fatal("expired archive still present")
	}
	for _, path := range []string{later.Archive.Path, forever.Archive.Path, foreign.Archive.Path, legacy} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
}
func TestVerifyBeforeRestore(t *testing.T) {
	p, r := managed(t)
	b := seed(t, p, r, 19, time.Time{}).Archive
	for _, change := range []func(*archive){func(a *archive) { a.Checksum = strings.Repeat("f", 64) }, func(a *archive) { a.Size++ }, func(a *archive) { a.Path = filepath.Join(p.Directory, "remnawave_89.rwbak") }, func(a *archive) { a.Path = p.Directory + "/../" + filepath.Base(p.Directory) + "/remnawave_19.rwbak" }} {
		bad := b
		change(&bad)
		if f, err := p.openArchive(t.Context(), bad, 19); err == nil {
			f.Close()
			t.Fatal("untrusted archive accepted")
		}
	}
	target := b.Path + ".original"
	if err := os.Rename(b.Path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, b.Path); err != nil {
		t.Fatal(err)
	}
	if f, err := p.openArchive(t.Context(), b, 19); err == nil {
		f.Close()
		t.Fatal("followed symlink")
	}
}
func TestRestoreReceiptProtectsLaterDatabaseWrites(t *testing.T) {
	p, r := managed(t)
	a := request{BackupID: 91, Checksum: strings.Repeat("a", 64), Path: filepath.Join(p.Directory, "remnawave_91.rwbak"), Size: 64}
	rec := restoreRecord{r.Project + "/" + r.Container + "/" + r.Database + "/" + r.Username, a.BackupID, a.Checksum, "started", a.Path, a.Size}
	path := filepath.Join(p.Directory, ".restore-repeat.json")
	for _, state := range []string{"started", "done"} {
		rec.Status = state
		if err := writeRecord(p.Directory, path, rec); err != nil {
			t.Fatal(err)
		}
		_, err := p.restore(t.Context(), r, "repeat", a)
		if (err == nil) != (state == "done") {
			t.Fatalf("state %s: %v", state, err)
		}
	}
	a.BackupID++
	if _, err := p.restore(t.Context(), r, "repeat", a); err == nil {
		t.Fatal("accepted changed replay")
	}
}
func TestConcurrentWorkerCanCancelLockWait(t *testing.T) {
	p, _ := managed(t)
	path := filepath.Join(p.Directory, "lock")
	one, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	two, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer two.Close()
	if err = waitForLock(t.Context(), one); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err = waitForLock(ctx, two); err != context.Canceled {
		t.Fatalf("expected cancellation: %v", err)
	}
}

func TestVerifyWithoutDatabaseAccess(t *testing.T) {
	p, r := managed(t)
	a := seed(t, p, r, 15, time.Time{}).Archive
	for _, valid := range []bool{true, false} {
		if !valid {
			a.Checksum = strings.Repeat("0", 64)
		}
		data, _ := json.Marshal(map[string]any{"path": a.Path, "size_bytes": a.Size, "checksum": a.Checksum})
		result, err := p.Run(t.Context(), "verification", "remnawave.verify", data)
		if err != nil || result.(map[string]any)["valid"] != valid {
			t.Fatalf("verify %t: %v, %v", valid, result, err)
		}
	}
}
