// Package remnabackup handles native Remnawave tasks for a locally enrolled
// Compose stack. Task payloads cannot select a Docker daemon or database.
package remnabackup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Policy struct {
	App            string `json:"app_container"`
	Postgres       string `json:"postgres_container"`
	Database       string `json:"database"`
	User           string `json:"username"`
	Directory      string `json:"archive_directory"`
	ReleaseCompose string `json:"release_compose,omitempty"`
	MaxBytes       int64  `json:"max_archive_bytes,omitempty"`
}

var containerName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var ident = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$-]{0,62}$`)

func (p *Policy) Validate() error {
	if p == nil {
		return nil
	}
	if p.ReleaseCompose != "" && (!filepath.IsAbs(p.ReleaseCompose) || filepath.Clean(p.ReleaseCompose) != p.ReleaseCompose) {
		return errors.New("release_compose must be an absolute path to the enrolled Compose file")
	}
	if !containerName.MatchString(p.App) || !containerName.MatchString(p.Postgres) || p.App == p.Postgres ||
		!ident.MatchString(p.Database) || !ident.MatchString(p.User) ||
		!filepath.IsAbs(p.Directory) || p.Directory == "/" || filepath.Clean(p.Directory) != p.Directory ||
		p.MaxBytes < 0 || p.MaxBytes > 1<<40 {
		return errors.New("invalid local Remnawave backup policy")
	}
	return nil
}

func (p Policy) checkDirectory() error {
	st, err := os.Lstat(p.Directory)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || !owned(st) {
		return errors.New("Remnawave archive directory must belong to the agent and be protected against other writers")
	}
	return nil
}
func owned(st os.FileInfo) bool {
	owner, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(owner.Uid) == os.Geteuid()
}
func (p Policy) limit() int64 {
	if p.MaxBytes > 0 {
		return p.MaxBytes
	}
	return 8 << 30
}

var errLimit = errors.New("output exceeds configured size or disk-space limit")

type limitedWriter struct {
	w    io.Writer
	left int64
}

func (l *limitedWriter) Write(b []byte) (int, error) {
	if int64(len(b)) > l.left {
		return 0, errLimit
	}
	n, e := l.w.Write(b)
	l.left -= int64(n)
	return n, e
}

// Keep only the leading diagnostic bytes while draining the complete stream.
type prefixBuffer struct {
	data bytes.Buffer
	max  int
}

func (p *prefixBuffer) Write(b []byte) (int, error) {
	n := len(b)
	p.data.Write(b[:min(n, p.max-p.data.Len())])
	return n, nil
}
func (p *prefixBuffer) String() string { return p.data.String() }

// Docker writes progress before the final failure. Keep the end of stderr
// bounded and translate only known messages into operator-facing diagnostics.
type dockerStderr struct{ data []byte }

func (t *dockerStderr) Write(b []byte) (int, error) {
	const size = 4096
	n := len(b)
	if n >= size {
		t.data = append(t.data[:0], b[n-size:]...)
	} else {
		drop := max(0, len(t.data)+n-size)
		t.data = t.data[:copy(t.data, t.data[drop:])]
		t.data = append(t.data, b...)
	}
	return n, nil
}

func clientError(raw string) string {
	switch {
	case strings.Contains(raw, "manifest unknown") || strings.Contains(raw, "manifest for") && strings.Contains(raw, "not found") || strings.Contains(raw, "failed to resolve reference") && strings.Contains(raw, "not found"):
		return "requested image tag is unavailable in the registry"
	case strings.Contains(raw, "toomanyrequests") || strings.Contains(raw, "pull rate limit"):
		return "registry pull rate limit reached"
	case strings.Contains(raw, "unhealthy"):
		return "backend failed its container health check"
	case strings.Contains(raw, "other objects depend on it"):
		return "dependent database objects prevent replacement"
	case strings.Contains(raw, "password authentication failed"):
		return "PostgreSQL authentication failed"
	case strings.Contains(raw, "lock timeout"):
		return "PostgreSQL lock timeout"
	case strings.Contains(raw, "No space left on device"):
		return "insufficient disk space"
	case strings.Contains(raw, "permission denied"):
		return "permission denied by database or local service"
	case strings.Contains(raw, "unsupported version") && strings.Contains(raw, "file header"):
		return "archive requires a newer PostgreSQL client"
	case strings.Contains(raw, "could not connect") || strings.Contains(raw, "Connection refused"):
		return "PostgreSQL connection unavailable"
	default:
		return ""
	}
}

func docker(ctx context.Context, in io.Reader, out io.Writer, args ...string) error {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C", "DOCKER_HOST=unix:///var/run/docker.sock"}
	cmd.Stdin = in
	cmd.Stdout = out
	diagnostic := &dockerStderr{}
	cmd.Stderr = diagnostic
	cmd.WaitDelay = 2 * time.Second
	// inspect and client errors can contain DATABASE_URL or dump contents.
	if err := cmd.Run(); err != nil {
		if errors.Is(err, errLimit) {
			return errLimit
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if detail := clientError(string(diagnostic.data)); detail != "" {
			return fmt.Errorf("docker %s: %s", args[0], detail)
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("docker %s exited with status %d", args[0], exit.ExitCode())
		}
		return fmt.Errorf("docker %s failed", args[0])
	}
	return nil
}

type inspection struct {
	Image  string
	ID     string `json:"Id"`
	Name   string
	Config struct {
		Image  string
		Env    []string
		Labels map[string]string
	}
	State struct {
		Running bool
		Health  *struct{ Status string }
	}
	NetworkSettings struct {
		Networks map[string]struct {
			NetworkID, IPAddress, GlobalIPv6Address string
			Aliases                                 []string
		}
	}
}
type Runtime struct {
	Status        string   `json:"status"`
	Project       string   `json:"project_name"`
	Directory     string   `json:"project_dir,omitempty"`
	Compose       string   `json:"compose_file,omitempty"`
	AppContainers []string `json:"app_containers"`
	Container     string   `json:"postgres_container"`
	Host          string   `json:"postgres_host"`
	Port          int      `json:"postgres_port"`
	Database      string   `json:"postgres_database"`
	Username      string   `json:"postgres_username"`
	dbID          string
}

func imageName(ref string) string {
	name, _, _ := strings.Cut(ref, "@")
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	return strings.TrimPrefix(name, "docker.io/")
}
func (p Policy) inspect(ctx context.Context) (Runtime, error) { return p.inspectForRestore(ctx, false) }

func (p Policy) inspectForRestore(ctx context.Context, allowStoppedApp bool) (Runtime, error) {
	var out bytes.Buffer
	var stack []inspection
	if err := docker(ctx, nil, &limitedWriter{&out, 2 << 20}, "inspect", "--type", "container", p.App, p.Postgres); err != nil {
		return Runtime{}, errors.New("cannot inspect enrolled Remnawave and PostgreSQL containers")
	}
	if json.Unmarshal(out.Bytes(), &stack) != nil || len(stack) != 2 {
		return Runtime{}, errors.New("invalid Docker runtime response")
	}
	if allowStoppedApp {
		// The previous image may require its original schema before the app can start.
		// Docker retains the enrolled container's labels, image and DATABASE_URL.
		return p.resolveStack(stack[0], stack[1], true)
	}
	return p.resolve(stack[0], stack[1])
}

func (p Policy) resolve(app, db inspection) (Runtime, error) {
	return p.resolveStack(app, db, false)
}
func (p Policy) resolveStack(app, db inspection, allowStoppedApp bool) (Runtime, error) {
	const project = "com.docker.compose.project"
	if app.Name != "/"+p.App || db.Name != "/"+p.Postgres ||
		(!app.State.Running && !allowStoppedApp) || !db.State.Running || !containerID.MatchString(db.ID) ||
		app.Config.Labels[project] == "" || db.Config.Labels[project] != app.Config.Labels[project] ||
		imageName(app.Config.Image) != "remnawave/backend" {
		return Runtime{}, errors.New("enrolled containers are not a running Remnawave Compose stack")
	}
	var raw string
	for _, v := range app.Config.Env {
		if s, ok := strings.CutPrefix(v, "DATABASE_URL="); ok {
			raw = s
			break
		}
	}
	u, e := url.Parse(raw)
	if e != nil || u.User == nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Path != "/"+p.Database || u.User.Username() != p.User || u.Hostname() == "" {
		return Runtime{}, errors.New("Remnawave database or user changed; repeat discovery and check local registration")
	}
	// libpq query parameters can override the address, role or database in the URL.
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return Runtime{}, errors.New("invalid Remnawave database query")
	}
	for key := range q {
		switch strings.ToLower(key) {
		case "host", "hostaddr", "port", "dbname", "user", "service":
			return Runtime{}, errors.New("database target overrides in DATABASE_URL require separate enrollment")
		}
	}
	port := 5432
	if u.Port() != "" {
		port, e = strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return Runtime{}, errors.New("invalid Remnawave database port")
		}
	}
	host := u.Hostname()
	for netname, net := range db.NetworkSettings.Networks {
		peer, ok := app.NetworkSettings.Networks[netname]
		if !ok || net.NetworkID == "" || net.NetworkID != peer.NetworkID {
			continue
		}
		if host == p.Postgres || slices.Contains(net.Aliases, host) || host == net.IPAddress || host == net.GlobalIPv6Address {
			return Runtime{
				Status: "ready", Project: app.Config.Labels[project],
				Directory:     app.Config.Labels[project+".working_dir"],
				Compose:       app.Config.Labels[project+".config_files"],
				AppContainers: []string{p.App}, Container: p.Postgres,
				Host: host, Port: port, Database: p.Database, Username: p.User, dbID: db.ID,
			}, nil
		}
	}
	return Runtime{}, errors.New("Remnawave DATABASE_URL does not identify the enrolled PostgreSQL container on a shared network")
}

func (r Runtime) postgres(ctx context.Context, tool string, in io.Reader, out io.Writer, options ...string) error {
	args := []string{"exec", "-i", r.dbID, "sh", "-c", `export PGPASSWORD="${POSTGRES_PASSWORD:-}"; exec "$@"`, "axottle", tool}
	args = append(args, options...)
	if tool != "pg_restore" || !slices.Contains(options, "--list") {
		args = append(args, "--no-password", "--host=/var/run/postgresql", "--port="+strconv.Itoa(r.Port), "--username="+r.Username, "--dbname="+r.Database)
	}
	if err := docker(ctx, in, out, args...); err != nil {
		return fmt.Errorf("PostgreSQL %s failed: %w", tool, err)
	}
	return nil
}

// pg_restore reads the entire table of contents and identifies the original
// database in its header, including for archives produced before migration.
func (r Runtime) checkArchive(ctx context.Context, f *os.File) error {
	if _, e := f.Seek(0, 0); e != nil {
		return e
	}
	out := &prefixBuffer{max: 4096}
	if e := r.postgres(ctx, "pg_restore", f, out, "--list"); e != nil {
		return fmt.Errorf("cannot read PostgreSQL archive: %w", e)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		field := strings.TrimSpace(strings.TrimPrefix(line, ";"))
		name, ok := strings.CutPrefix(field, "dbname:")
		if ok && strings.TrimSpace(name) == r.Database {
			_, e := f.Seek(0, 0)
			return e
		}
	}
	return errors.New("archive was not created from the enrolled database")
}
