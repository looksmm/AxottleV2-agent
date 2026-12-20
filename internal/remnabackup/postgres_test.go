package remnabackup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// Run explicitly on Linux with a local Docker daemon and the two images cached.
// All resources belong to a new internal network. No production names or
// credentials are accepted, and no ports are published.
func TestPostgresBackupCycle(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_BACKUP_DOCKER") != "1" {
		t.Skip("requires disposable local Docker containers")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	id := strings.ToLower(rand.Text()[:12])
	name := "axo-backup-" + id
	pg, app := name+"-db", name+"-app"
	password := rand.Text()
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if e := docker(ctx, nil, &out, args...); e != nil {
			t.Fatal(e)
		}
		return strings.TrimSpace(out.String())
	}
	cleanup := func(args ...string) {
		t.Cleanup(func() {
			c, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			if e := docker(c, nil, nil, args...); e != nil {
				t.Error(e)
			}
		})
	}
	run("network", "create", "--internal", name)
	cleanup("network", "rm", name)
	label := "com.docker.compose.project=" + name
	run("run", "-d", "--pull=never", "--name", pg, "--network", name, "--label", label, "-e", "POSTGRES_DB=fixture", "-e", "POSTGRES_PASSWORD="+password, "postgres:18.4")
	cleanup("rm", "-fv", pg)
	run("run", "-d", "--pull=never", "--name", app, "--network", name, "--label", label, "-e", "DATABASE_URL=postgres://postgres:"+password+"@"+pg+"/fixture", "--entrypoint", "sleep", "remnawave/backend:3.4.10", "120")
	cleanup("rm", "-fv", app)
	sql := func(q string) string {
		t.Helper()
		return run("exec", pg, "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "fixture", "-c", q)
	}
	p := Policy{App: app, Postgres: pg, Database: "fixture", User: "postgres", Directory: t.TempDir()}
	for {
		// The official image briefly starts a socket-only server during init.
		if docker(ctx, nil, nil, "exec", pg, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", "fixture") == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
	task := func(id, kind string, a any) (any, error) {
		t.Helper()
		raw, e := json.Marshal(a)
		if e != nil {
			t.Fatal(e)
		}
		return p.Run(ctx, id, "remnawave."+kind, raw)
	}
	discovered, e := p.Run(ctx, "discovery", "remnawave.discover", []byte(`{"match":"remnawave","include_compose":true,"include_postgres":true}`))
	if e != nil || discovered.(Runtime).Container != pg {
		t.Fatal("scheduled discovery", e)
	}
	sql("CREATE TABLE marker(id integer primary key); INSERT INTO marker VALUES(101)")
	input := request{Container: pg, BackupID: 12, Destination: "local", Retention: 7}
	v, e := task("copy", "backup", input)
	if e != nil {
		t.Fatal(e)
	}
	saved := v.(archive)
	v, e = task("copy", "backup", input)
	if e != nil || v.(archive) != saved {
		t.Fatal("redelivered backup changed", e)
	}
	input.Path, input.Size, input.Checksum = saved.Path, saved.Size, saved.Checksum
	v, e = task("integrity", "verify", input)
	if e != nil || !v.(map[string]any)["valid"].(bool) {
		t.Fatal("archive did not verify", e)
	}
	rows := func() string { return sql("SELECT array_agg(id ORDER BY id) FROM marker") }
	sql("INSERT INTO marker VALUES(202)")
	if _, e = task("unconfirmed", "restore", input); e == nil {
		t.Fatal("restore did not require confirmation")
	}
	input.Confirmed = true
	if _, e = task("restore", "restore", input); e != nil || rows() != "{101}" {
		t.Fatal("restore failed", e)
	}
	sql("INSERT INTO marker VALUES(303)")
	if _, e = task("restore", "restore", input); e != nil || rows() != "{101,303}" {
		t.Fatal("redelivery overwrote new data", e)
	}
	sql("CREATE VIEW dependent AS SELECT * FROM marker")
	if _, e = task("rollback", "restore", input); e == nil || rows() != "{101,303}" || sql("SELECT count(*) FROM dependent") != "2" {
		t.Fatal("transaction did not roll back", e)
	}
	f, e := os.OpenFile(saved.Path, os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteAt([]byte("X"), 0); e != nil {
		f.Close()
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	v, e = task("corrupt", "verify", input)
	if e != nil || v.(map[string]any)["valid"].(bool) {
		t.Fatal("corrupt archive passed verification", e)
	}
	if _, e = task("bad-copy", "restore", input); e == nil || rows() != "{101,303}" {
		t.Fatalf("corrupt archive accepted: %v", e)
	}
}
