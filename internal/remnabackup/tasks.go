package remnabackup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type request struct {
	BackupID    int64  `json:"backup_id"`
	Container   string `json:"postgres_container"`
	Source      string `json:"database_source_container"`
	Host        string `json:"postgres_host"`
	Port        int    `json:"postgres_port"`
	Database    string `json:"postgres_database"`
	Username    string `json:"postgres_username"`
	Destination string `json:"destination"`
	LocalPath   string `json:"local_path"`
	Path        string `json:"path"`
	Size        int64  `json:"size_bytes"`
	Checksum    string `json:"checksum"`
	Confirmed   bool   `json:"confirmed"`
	Retention   int    `json:"retention_days"`
	S3Endpoint  string `json:"s3_endpoint"`
	S3Bucket    string `json:"s3_bucket"`
	S3Region    string `json:"s3_region"`
	S3AccessKey string `json:"s3_access_key"`
	S3SecretKey string `json:"s3_secret_key"`
}
type archive struct {
	Size     int64  `json:"size_bytes"`
	Path     string `json:"path"`
	Checksum string `json:"checksum"`
	Storage  string `json:"storage_location"`
}

var taskID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
var dumpName = regexp.MustCompile(`^remnawave_(?:[0-9]{8}_[0-9]{6}_)?([1-9][0-9]*)\.rwbak$`)
var checksum = regexp.MustCompile(`^[a-f0-9]{64}$`)

func decode(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' || !json.Valid(raw) || d.Decode(v) != nil {
		return errors.New("invalid or unsupported Remnawave task parameters")
	}
	return nil
}
func (p *Policy) Run(ctx context.Context, id, kind string, raw []byte) (any, error) {
	if p == nil {
		return nil, errors.New("Remnawave database operations are not enabled for this registration")
	}
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if !taskID.MatchString(id) {
		return nil, errors.New("invalid Remnawave task ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	if kind == "remnawave.discover" {
		var args struct {
			Check           bool   `json:"check_database"`
			ListOnly        bool   `json:"list_only"`
			Match           string `json:"match"`
			IncludeCompose  bool   `json:"include_compose"`
			IncludePostgres bool   `json:"include_postgres"`
			ComposeFile     string `json:"compose_file"`
		}
		if e := decode(raw, &args); e != nil {
			return nil, e
		}
		if args.Match != "" && args.Match != "remnawave" {
			return nil, errors.New("discovery is limited to the enrolled Remnawave stack")
		}
		r, e := p.inspect(ctx)
		if e != nil {
			return nil, e
		}
		if args.ComposeFile != "" && args.ComposeFile != r.Compose {
			return nil, errors.New("requested Compose stack does not match local registration")
		}
		if args.Check {
			if e = r.postgres(ctx, "psql", nil, io.Discard, "-XAt", "-v", "ON_ERROR_STOP=1", "-c", "SELECT 1"); e != nil {
				return nil, e
			}
		}
		if args.ListOnly {
			return map[string]any{"candidates": []Runtime{r}, "discovery_version": 2}, nil
		}
		return r, nil
	}
	if e := p.checkDirectory(); e != nil {
		return nil, e
	}
	var a request
	if e := decode(raw, &a); e != nil {
		return nil, e
	}
	if a.LocalPath != "" && a.LocalPath != p.Directory {
		return nil, errors.New("requested archive directory differs from local registration")
	}
	if a.S3Endpoint != "" || a.S3Bucket != "" || a.S3Region != "" || a.S3AccessKey != "" || a.S3SecretKey != "" {
		return nil, errors.New("S3 backups are not enabled for this local registration")
	}
	if kind == "remnawave.verify" {
		if (a.Destination != "" && a.Destination != "local") || (a.Container != "" && a.Container != p.Postgres) {
			return nil, errors.New("only enrolled local archives can be verified")
		}
		return p.verify(ctx, a)
	}
	if a.BackupID <= 0 || (a.Destination != "" && a.Destination != "local") || a.Container != p.Postgres {
		return nil, errors.New("task must select a local backup of the enrolled Postgres container")
	}
	if kind == "remnawave.restore" && !a.Confirmed {
		return nil, errors.New("restore requires explicit confirmation")
	}
	if kind == "remnawave.backup" && (a.Path != "" || a.Checksum != "" || a.Size != 0 || a.Retention < 0 || a.Retention > 36500) {
		return nil, errors.New("invalid backup output or retention settings")
	}
	lock, e := os.OpenFile(filepath.Join(p.Directory, ".backup.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	if e = waitForLock(ctx, lock); e != nil {
		return nil, e
	}
	r, e := p.inspectForRestore(ctx, kind == "remnawave.restore")
	if e != nil {
		return nil, e
	}
	if (a.Source != "" && a.Source != p.App) || (a.Host != "" && a.Host != r.Host) ||
		(a.Port != 0 && a.Port != r.Port) || (a.Username != "" && a.Username != r.Username) ||
		(a.Database != "" && a.Database != r.Database) {
		return nil, errors.New("Remnawave PostgreSQL target changed; repeat discovery")
	}
	switch kind {
	case "remnawave.backup":
		return p.backup(ctx, r, a)
	case "remnawave.restore":
		return p.restore(ctx, r, id, a)
	default:
		return nil, errors.New("unsupported Remnawave backup operation")
	}
}

func waitForLock(ctx context.Context, lock *os.File) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Keep the archive and restore receipts on the same local filesystem. Sync the
// directory as well as file contents before acknowledging a durable transition.
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func writeRecord(dir, path string, v any) error {
	f, e := os.CreateTemp(dir, ".record-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = json.NewEncoder(f).Encode(v); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return syncDir(dir)
}
func readRecord(path string, v any) error {
	return readSizedRecord(path, v, 4096)
}

func readSizedRecord(path string, v any, limit int64) error {
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || !owned(s) || s.Mode().Perm()&0077 != 0 || s.Size() > limit {
		return errors.New("invalid local operation record")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return e
	}
	return decode(b, v)
}

var errIntegrity = errors.New("archive size or checksum mismatch")

func (p Policy) archiveID(path string) (int64, error) {
	m := dumpName.FindStringSubmatch(filepath.Base(path))
	if filepath.Dir(path) != p.Directory || filepath.Join(p.Directory, filepath.Base(path)) != path || len(m) != 2 {
		return 0, errors.New("backup path is outside the enrolled archive set")
	}
	return strconv.ParseInt(m[1], 10, 64)
}

func (p Policy) verify(ctx context.Context, a request) (any, error) {
	id, err := p.archiveID(a.Path)
	if err != nil {
		return nil, err
	}
	if a.BackupID != 0 && id != a.BackupID {
		return nil, errors.New("archive ID does not match the request")
	}
	f, err := p.openArchive(ctx, archive{a.Size, a.Path, a.Checksum, "agent"}, id)
	if errors.Is(err, errIntegrity) {
		return map[string]any{"valid": false, "error": errIntegrity.Error()}, nil
	}
	if err != nil {
		return nil, err
	}
	f.Close()
	return map[string]any{"valid": true, "error": ""}, nil
}

func (p Policy) openArchive(ctx context.Context, a archive, id int64) (*os.File, error) {
	actual, e := p.archiveID(a.Path)
	if e != nil {
		return nil, e
	}
	if actual != id {
		return nil, errors.New("archive ID does not match the request")
	}
	f, e := os.OpenFile(a.Path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	var valid bool
	defer func() {
		if !valid {
			f.Close()
		}
	}()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0022 != 0 || !owned(s) {
		return nil, errors.New("archive has unexpected ownership or mode")
	}
	if s.Size() != a.Size || a.Size <= 0 || a.Size > p.limit() || !checksum.MatchString(a.Checksum) {
		return nil, errIntegrity
	}
	h := sha256.New()
	buf := make([]byte, 128<<10)
	input := io.LimitReader(f, a.Size+1)
	var total int64
	for {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		n, err := input.Read(buf)
		total += int64(n)
		h.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if total != a.Size || hex.EncodeToString(h.Sum(nil)) != a.Checksum {
		return nil, errIntegrity
	}
	if _, e = f.Seek(0, 0); e != nil {
		return nil, e
	}
	valid = true
	return f, nil
}

type backupRecord struct {
	Database, Username, Container string
	Archive                       archive
	ExpiresAt                     time.Time
}

func (p Policy) backup(ctx context.Context, r Runtime, a request) (archive, error) {
	var zero archive
	suffix := strconv.FormatInt(a.BackupID, 10)
	path := filepath.Join(p.Directory, "remnawave_"+suffix+".rwbak")
	recordPath := filepath.Join(p.Directory, ".backup-"+suffix+".json")
	var prior backupRecord
	if e := readRecord(recordPath, &prior); e == nil {
		if prior.Database != r.Database || prior.Username != r.Username || prior.Container != r.Container || prior.Archive.Path != path {
			return zero, errors.New("backup ID already belongs to another database")
		}
		if e := p.publishArchive(path); e != nil {
			return zero, e
		}
		f, e := p.openArchive(ctx, prior.Archive, a.BackupID)
		if e != nil {
			return zero, e
		}
		f.Close()
		return prior.Archive, p.prune(ctx, r, a.BackupID, time.Now())
	} else if !errors.Is(e, os.ErrNotExist) {
		return zero, e
	}
	if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		return zero, errors.New("existing backup has no matching receipt; review the archive before retrying")
	}
	var space unix.Statfs_t
	if e := unix.Statfs(p.Directory, &space); e != nil {
		return zero, e
	}
	free := int64(space.Bavail)*int64(space.Bsize) - (64 << 20)
	if free <= 0 {
		return zero, errors.New("insufficient free space in archive directory")
	}
	// Only this worker holds the directory lock. A fixed staging name lets a
	// retry replace an incomplete dump left before the receipt became durable.
	pending := path + ".pending"
	if e := os.Remove(pending); e != nil && !errors.Is(e, os.ErrNotExist) {
		return zero, e
	}
	f, e := os.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return zero, e
	}
	defer f.Close()
	keepPending := false
	defer func() {
		if !keepPending {
			os.Remove(pending)
		}
	}()
	h := sha256.New()
	e = r.postgres(ctx, "pg_dump", nil, &limitedWriter{io.MultiWriter(f, h), min(free, p.limit())}, "--format=custom", "--no-owner", "--no-privileges")
	if e != nil {
		return zero, e
	}
	size, e := f.Seek(0, io.SeekCurrent)
	if e != nil || size <= 0 {
		return zero, errors.New("PostgreSQL produced an empty archive")
	}
	if e = r.checkArchive(ctx, f); e != nil {
		return zero, e
	}
	if e = f.Sync(); e != nil {
		return zero, e
	}
	result := archive{size, path, hex.EncodeToString(h.Sum(nil)), "agent"}
	record := backupRecord{Database: r.Database, Username: r.Username, Container: r.Container, Archive: result}
	if a.Retention > 0 {
		record.ExpiresAt = time.Now().UTC().AddDate(0, 0, a.Retention)
	}
	// The receipt and staged archive survive an interruption between writing
	// the receipt and making the final name visible.
	keepPending = true
	if e = writeRecord(p.Directory, recordPath, record); e != nil {
		return zero, e
	}
	if e = p.publishArchive(path); e != nil {
		return zero, e
	}
	return result, p.prune(ctx, r, a.BackupID, time.Now())
}

func (p Policy) publishArchive(path string) error {
	pending := path + ".pending"
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		if e = os.Link(pending, path); e != nil {
			return errors.New("cannot publish archive from its local receipt")
		}
		if e = syncDir(p.Directory); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else if staged, err := os.Lstat(pending); err == nil {
		final, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !os.SameFile(staged, final) {
			return errors.New("archive differs from staged file; refusing to remove either copy")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Retention belongs to the archive's original profile. Expiring archives
// using the latest task's retention would delete longer-lived profiles.
func (p Policy) prune(ctx context.Context, r Runtime, current int64, now time.Time) error {
	dir, err := os.Open(p.Directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	for {
		entries, e := dir.ReadDir(128)
		for _, entry := range entries {
			if err = ctx.Err(); err != nil {
				return err
			}
			n := entry.Name()
			if !strings.HasPrefix(n, ".backup-") || !strings.HasSuffix(n, ".json") {
				continue
			}
			raw := strings.TrimSuffix(strings.TrimPrefix(n, ".backup-"), ".json")
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id < 1 || id == current || strconv.FormatInt(id, 10) != raw {
				continue
			}
			var prev backupRecord
			if err = readRecord(filepath.Join(p.Directory, n), &prev); err != nil {
				return err
			}
			if prev.ExpiresAt.IsZero() || prev.ExpiresAt.After(now) || prev.Database != r.Database || prev.Username != r.Username || prev.Container != r.Container {
				continue
			}
			if prev.Archive.Path != filepath.Join(p.Directory, "remnawave_"+raw+".rwbak") {
				return errors.New("expired record has an unexpected archive path")
			}
			f, err := p.openArchive(ctx, prev.Archive, id)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			f.Close()
			if err = os.Remove(prev.Archive.Path); err != nil {
				return err
			}
			if err = syncDir(p.Directory); err != nil {
				return err
			}
		}
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
	}
}

type restoreRecord struct {
	Target           string
	BackupID         int64
	Checksum, Status string
	Path             string
	Size             int64
}

func (p Policy) restore(ctx context.Context, r Runtime, id string, a request) (any, error) {
	ar := archive{a.Size, a.Path, a.Checksum, "agent"}
	receipt := filepath.Join(p.Directory, ".restore-"+id+".json")
	actual, e := p.archiveID(ar.Path)
	if e != nil {
		return nil, e
	}
	if actual != a.BackupID || ar.Size <= 0 || ar.Size > p.limit() || !checksum.MatchString(ar.Checksum) {
		return nil, errors.New("invalid restore archive identity")
	}
	want := restoreRecord{
		Target:   strings.Join([]string{r.Project, r.Container, r.Database, r.Username}, "/"),
		BackupID: a.BackupID, Checksum: ar.Checksum, Status: "started", Path: ar.Path, Size: ar.Size,
	}
	success := map[string]any{"backup_id": a.BackupID, "restored": true, "atomic_restore": true}
	var old restoreRecord
	if e := readRecord(receipt, &old); e == nil {
		if old.Target != want.Target || old.BackupID != want.BackupID || old.Checksum != want.Checksum || old.Path != want.Path || old.Size != want.Size {
			return nil, errors.New("restore task ID already used with different parameters")
		}
		if old.Status == "done" {
			return success, nil
		}
		return nil, errors.New("prior restore outcome requires reconciliation; refusing a second restore under the same task ID")
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	f, e := p.openArchive(ctx, ar, a.BackupID)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if e = r.checkArchive(ctx, f); e != nil {
		return nil, e
	}
	if e = writeRecord(p.Directory, receipt, want); e != nil {
		return nil, e
	}
	if e = r.postgres(ctx, "pg_restore", f, io.Discard, "--clean", "--if-exists", "--no-owner", "--no-privileges", "--exit-on-error", "--single-transaction"); e != nil {
		return nil, fmt.Errorf("restore did not acknowledge commit: %w", e)
	}
	want.Status = "done"
	if e = writeRecord(p.Directory, receipt, want); e != nil {
		return nil, e
	}
	return success, nil
}
