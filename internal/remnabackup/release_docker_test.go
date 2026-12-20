package remnabackup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Runs against local Docker on Linux using official backend images. Each run
// owns a new internal Compose project with no published ports or host mounts.
func TestBackendReleaseCycle(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_RELEASE_DOCKER") != "1" {
		t.Skip("requires disposable local Docker containers")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := "axo-release-" + strings.ToLower(rand.Text()[:12])
	manifest := filepath.Join(dir, "compose.yaml")
	// The package comes from the real image. A controllable health check
	// reproduces an unsuccessful migration without changing an actual database.
	template := `services:
  backend:
    image: remnawave/backend:3.4.10
    entrypoint: ["node", "-e", "setInterval(() => {}, 10000)"]
    environment:
      DATABASE_URL: postgres://postgres@db/fixture
    healthcheck:
      test: ["CMD", "node", "-e", "process.exit(REJECT && require('./package.json').version === '3.4.11' ? 1 : 0)"]
      interval: 1s
      timeout: 3s
      retries: 2
  db:
    image: postgres:18.4
    environment:
      POSTGRES_DB: fixture
      POSTGRES_HOST_AUTH_METHOD: trust
networks:
  default:
    internal: true
`
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := docker(ctx, nil, &out, args...); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String())
	}
	compose := []string{"compose", "-p", project, "-f", manifest}
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 45*time.Second)
		defer stop()
		if err := docker(c, nil, nil, append(compose, "down", "-v")...); err != nil {
			t.Error(err)
		}
	})
	p := Policy{App: project + "-backend-1", Postgres: project + "-db-1", User: "postgres", Database: "fixture", Directory: dir, ReleaseCompose: manifest}
	task := func(id, kind, from, to string) (releaseResult, error) {
		t.Helper()
		args, err := json.Marshal(releaseRequest{Expected: from, Target: to, Compose: manifest})
		if err != nil {
			t.Fatal(err)
		}
		out, err := p.Release(ctx, id, "remnawave."+kind, args)
		res, ok := out.(releaseResult)
		if !ok {
			t.Fatalf("missing release result: %v", err)
		}
		return res, err
	}
	for _, reject := range []string{"false", "true"} {
		raw := strings.Replace(template, "REJECT", reject, 1)
		if err := os.WriteFile(manifest, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		run(append(compose, "up", "-d", "--wait", "--pull", "never")...)
		dbID := run("inspect", "-f", "{{.Id}}", p.Postgres)
		original := run("inspect", "-f", "{{.Image}}", p.App)
		updateID := "update_" + reject
		res, err := task(updateID, "update", "3.4.10", "3.4.11")
		if (err != nil) != (reject == "true") || res.Stage != "recreate" || res.RolledBack {
			t.Fatalf("wrong update outcome: %+v, %v", res, err)
		}
		if reject == "false" {
			id := run("inspect", "-f", "{{.Id}}", p.App)
			if err := os.Remove(p.receiptPath(updateID)); err != nil {
				t.Fatal(err)
			}
			if _, err := task(updateID, "update", "3.4.10", "3.4.11"); err != nil || id != run("inspect", "-f", "{{.Id}}", p.App) {
				t.Fatal("terminal journal did not recover the delivery", err)
			}
		}
		res, err = task("revert_"+reject, "revert", "3.4.11", "3.4.10")
		if err != nil || !res.RolledBack {
			t.Fatal("could not restore the previous image", err)
		}
		back, err := os.ReadFile(manifest)
		if err != nil || string(back) != raw || original != run("inspect", "-f", "{{.Image}}", p.App) || dbID != run("inspect", "-f", "{{.Id}}", p.Postgres) {
			t.Fatal("rollback did not restore the original stack", err)
		}
	}
}
