package remnabackup

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

const maxManifest = 2 << 20

var officialBackend = regexp.MustCompile(`^(?:docker\.io/)?remnawave/backend(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(?:@sha256:[0-9a-f]{64})?$`)
var officialNode = regexp.MustCompile(`^(?:docker\.io/)?remnawave/node(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(?:@sha256:[0-9a-f]{64})?$`)
var imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func fingerprint(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// Compose runs with the privileges of the agent. Only use the single manifest
// explicitly registered by the local operator in a protected project directory.
func checkReleasePath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, ",\r\n") {
		return errors.New("invalid enrolled Compose file")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		f, e := os.Lstat(dir)
		if e != nil {
			return e
		}
		if !f.IsDir() {
			return errors.New("Compose directory is not a real directory")
		}
		owner, ok := f.Sys().(*syscall.Stat_t)
		if !ok || (owner.Uid != 0 && int(owner.Uid) != os.Geteuid()) || f.Mode().Perm()&0022 != 0 && (dir == filepath.Dir(path) || f.Mode()&os.ModeSticky == 0) {
			return errors.New("Compose directory is writable by another account")
		}
		if dir == "/" {
			break
		}
	}
	return nil
}

func readManifest(path string) ([]byte, os.FileInfo, error) {
	if e := checkReleasePath(path); e != nil {
		return nil, nil, e
	}
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, nil, e
	}
	if !st.Mode().IsRegular() || !owned(st) || st.Mode().Perm()&0022 != 0 || st.Size() > maxManifest {
		return nil, nil, errors.New("Compose file must be a protected regular file owned by the agent")
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if e != nil || len(raw) > maxManifest {
		return nil, nil, errors.New("cannot read the enrolled Compose file")
	}
	return raw, st, nil
}

func mappingField(n *yaml.Node, key string) (*yaml.Node, error) {
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("expected a Compose mapping")
	}
	var v *yaml.Node
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			if v != nil {
				return nil, fmt.Errorf("duplicate Compose key %q", key)
			}
			v = n.Content[i+1]
		}
	}
	if v == nil {
		return nil, fmt.Errorf("missing explicit Compose key %q", key)
	}
	return v, nil
}

type imageField struct {
	value      string
	start, end int
}

func backendField(raw []byte, service string) (imageField, error) {
	return composeImageField(raw, service, officialBackend)
}
func composeImageField(raw []byte, service string, official *regexp.Regexp) (imageField, error) {
	var zero imageField
	d := yaml.NewDecoder(bytes.NewReader(raw))
	var doc, next yaml.Node
	if d.Decode(&doc) != nil || len(doc.Content) != 1 || d.Decode(&next) != io.EOF {
		return zero, errors.New("expected one Compose YAML or JSON document")
	}
	n := doc.Content[0]
	var e error
	for _, key := range []string{"services", service, "image"} {
		n, e = mappingField(n, key)
		if e != nil {
			return zero, e
		}
		if n.Anchor != "" || n.Kind == yaml.AliasNode {
			return zero, errors.New("shared Compose image definitions require a dedicated service image")
		}
	}
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" || !official.MatchString(n.Value) {
		return zero, errors.New("expected a literal official Remnawave service image in Compose")
	}
	// yaml.Node uses one-based character columns, including for JSON. Preserve
	// comments, anchors on unrelated services, quote style and line endings.
	offset := 0
	for line := 1; line < n.Line; line++ {
		pos := bytes.IndexByte(raw[offset:], '\n')
		if pos < 0 {
			return zero, errors.New("invalid Compose source position")
		}
		offset += pos + 1
	}
	for col := 1; col < n.Column; col++ {
		if offset >= len(raw) {
			return zero, errors.New("invalid Compose image column")
		}
		_, width := utf8.DecodeRune(raw[offset:])
		offset += width
	}
	if offset < len(raw) && (raw[offset] == '"' || raw[offset] == '\'') {
		offset++
	}
	if !bytes.HasPrefix(raw[offset:], []byte(n.Value)) {
		return zero, errors.New("escaped or indirect Compose image cannot be edited safely")
	}
	return imageField{n.Value, offset, offset + len(n.Value)}, nil
}
func (f imageField) replace(raw []byte, value string) []byte {
	out := make([]byte, 0, len(raw)+len(value))
	out = append(out, raw[:f.start]...)
	out = append(out, value...)
	return append(out, raw[f.end:]...)
}

func replaceManifest(path, oldHash string, raw []byte) error {
	current, st, e := readManifest(path)
	if e != nil {
		return e
	}
	if fingerprint(current) != oldHash {
		return errors.New("Compose file changed since the plan was reviewed")
	}
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".axottle-release-*")
	if e != nil {
		return e
	}
	defer f.Close()
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e != nil {
		return e
	}
	owner := st.Sys().(*syscall.Stat_t)
	if e = f.Chown(int(owner.Uid), int(owner.Gid)); e != nil {
		return e
	}
	if e = f.Chmod(st.Mode().Perm()); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	now, info, e := readManifest(path)
	if e != nil {
		return e
	}
	if !os.SameFile(st, info) || fingerprint(now) != oldHash {
		return errors.New("Compose file changed during update")
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return syncDir(dir)
}

// NodeImage checks a root-owned Compose manifest and changes only remnanode's literal image.
func NodeImage(path, target string, write bool, expected string) (source, before, after string, err error) {
	if !officialNode.MatchString(target) {
		err = errors.New("expected an official Remnawave node image")
		return
	}
	raw, _, err := readManifest(path)
	if err != nil {
		return
	}
	field, err := composeImageField(raw, "remnanode", officialNode)
	if err != nil {
		return
	}
	data := field.replace(raw, target)
	source, before, after = field.value, fingerprint(raw), fingerprint(data)
	if write {
		err = replaceManifest(path, expected, data)
	}
	return
}
