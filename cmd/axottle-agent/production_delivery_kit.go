package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	deliveryKit        = "/usr/local/lib/axottle-delivery"
	deliverySettings   = "/etc/axottle-delivery.json"
	deliveryUnit       = "axottle-subscription-bootstrap.service"
	deliveryUnitFile   = "/etc/systemd/system/" + deliveryUnit
	deliveryInventory  = "/etc/axottle-subscription.json"
	deliveryController = "/usr/local/lib/axottle-subscription.py"
)

//go:embed deliverykit/role.py deliverykit/bootstrap.py deliverykit/control.py deliverykit/refresh.py deliverykit/snapshot.cjs
//go:embed deliverykit/compose.yml deliverykit/Caddyfile deliverykit/axottle-page-refresh.service deliverykit/axottle-page-refresh.timer
//go:embed deliverykit/axottle-subscription-bootstrap.service deliverykit/horizon.tar.gz
var deliveryFiles embed.FS

func (h deliveryHost) path(name string) string { return filepath.Join(h.root, name) }

func (h deliveryHost) missing(name string) bool {
	_, err := os.Lstat(h.path(name))
	return errors.Is(err, os.ErrNotExist)
}

func (h deliveryHost) trusted(name string, mode os.FileMode) bool {
	st, err := os.Lstat(h.path(name))
	if err != nil {
		return false
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() {
		return false
	}
	if mode == os.ModeDir {
		return st.IsDir() && st.Mode().Perm()&0022 == 0
	}
	return st.Mode() == mode && (st.IsDir() || owner.Nlink == 1)
}

func (h deliveryHost) trustedDirectories() bool {
	for _, path := range []string{"/etc", "/etc/systemd", "/etc/systemd/system", "/usr", "/usr/local",
		"/usr/local/lib", "/opt", "/var", "/var/lib"} {
		if !h.trusted(path, os.ModeDir) {
			return false
		}
	}
	return true
}

func (h deliveryHost) matches(path string, data []byte, mode os.FileMode) bool {
	if !h.trusted(path, mode) {
		return false
	}
	raw, err := readBoundedRegularFile(h.path(path), int64(len(data)))
	return err == nil && bytes.Equal(raw, data)
}

// The previous official kit differs only in the controller and refresh
// worker. Recognise those exact files, including an interrupted upgrade.
// A check is read-only. Only a separate owner-authorised install may write.
type deliveryScript struct {
	path string
	data []byte
	mode os.FileMode
}

func (h deliveryHost) script(path string, data []byte, mode os.FileMode, pending *[]deliveryScript) bool {
	if h.matches(path, data, mode) {
		return true
	}
	var previous string
	switch filepath.Base(path) {
	case "control.py", "axottle-subscription.py":
		previous = "e3a3cec1920c28a59dcfad69f400c83a01d8afa6dc562a776a2ddcdb44dd76da"
	case "refresh.py":
		previous = "8c38e04bfb08bb48fa1ae30c4d0ed469062dbd49e36fd92783dd48a52d2033dd"
	default:
		return false
	}
	if !h.trusted(path, mode) {
		return false
	}
	old, err := readBoundedRegularFile(h.path(path), 64<<10)
	sum := sha256.Sum256(old)
	if err != nil || hex.EncodeToString(sum[:]) != previous {
		return false
	}
	*pending = append(*pending, deliveryScript{path, data, mode})
	return true
}

func (h deliveryHost) checkController(c deliveryConfig, pending *[]deliveryScript) bool {
	if h.missing(deliveryInventory) && h.missing(deliveryController) {
		return true
	}
	control, _ := deliveryFiles.ReadFile("deliverykit/control.py")
	snapshot, _ := deliveryFiles.ReadFile("deliverykit/snapshot.cjs")
	if !h.script(deliveryController, control, 0755, pending) || !h.trusted(deliveryInventory, 0600) ||
		!h.trusted("/opt/axottle-subscription", os.ModeDir|0700) ||
		!h.matches("/opt/axottle-subscription/snapshot.cjs", snapshot, 0644) {
		return false
	}
	const lib = "/usr/local/lib/axottle-page-refresh"
	if !h.missing(lib) {
		refresh, _ := deliveryFiles.ReadFile("deliverykit/refresh.py")
		if !h.trusted(lib, os.ModeDir|0700) || !h.script(lib+"/refresh.py", refresh, 0644, pending) || !h.matches(lib+"/snapshot.cjs", snapshot, 0644) {
			return false
		}
	}
	raw, err := privateNativeFile(h.path(deliveryInventory))
	var inv struct {
		deliveryIdentity
		Role, Probe string
	}
	return err == nil && strictTask(raw, &inv) == nil && inv.Role == "target" &&
		inv.Probe == "/_axottle_probe_204" && inv.deliveryIdentity == c.deliveryIdentity
}

// Verify every component before running the local Python controller, including
// the controller it can exec after bootstrap. Never rewrite another installation.
func (h deliveryHost) matchesKit(c deliveryConfig, pending *[]deliveryScript) bool {
	if !h.trusted(deliveryKit, os.ModeDir|0700) || !h.trusted(deliverySettings, 0600) {
		return false
	}
	raw, err := privateNativeFile(h.path(deliverySettings))
	existing, ok := decodeDelivery(raw, true, "")
	if err != nil || !ok || existing.deliveryIdentity != c.deliveryIdentity || existing.HorizonSHA256 != c.HorizonSHA256 ||
		c.Token != "" && existing != c {
		return false
	}
	entries, _ := deliveryFiles.ReadDir("deliverykit")
	for _, entry := range entries {
		path, mode := deliveryKit+"/"+entry.Name(), os.FileMode(0600)
		if entry.Name() == deliveryUnit {
			path, mode = deliveryUnitFile, 0644
		}
		data, _ := deliveryFiles.ReadFile("deliverykit/" + entry.Name())
		if !h.script(path, data, mode, pending) {
			return false
		}
	}
	return h.checkController(c, pending)
}

// Publish completed files only, and fail if another owner wins the name.
func createDeliveryFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".axottle-stage-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}

func (h deliveryHost) stage(c deliveryConfig) (err error) {
	if err = os.Mkdir(h.path(deliveryKit), 0700); err != nil {
		return err
	}
	created := []string{h.path(deliveryKit)}
	defer func() {
		if err != nil {
			for i := len(created) - 1; i >= 0; i-- {
				_ = os.Remove(created[i])
			}
		}
	}()
	write := func(name string, data []byte, mode os.FileMode) error {
		if err := createDeliveryFile(h.path(name), data, mode); err != nil {
			return err
		}
		created = append(created, h.path(name))
		return nil
	}
	entries, _ := deliveryFiles.ReadDir("deliverykit")
	for _, entry := range entries {
		if entry.Name() == deliveryUnit {
			continue
		}
		data, _ := deliveryFiles.ReadFile("deliverykit/" + entry.Name())
		if err = write(deliveryKit+"/"+entry.Name(), data, 0600); err != nil {
			return err
		}
	}
	cfg, _ := json.Marshal(c)
	if err = write(deliverySettings, cfg, 0600); err != nil {
		return err
	}
	// The service becomes visible last, after both the scripts and private settings.
	unit, _ := deliveryFiles.ReadFile("deliverykit/" + deliveryUnit)
	return write(deliveryUnitFile, unit, 0644)
}

func (h deliveryHost) portsFree() bool {
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(h.path(name))
		if name == "/proc/net/tcp6" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			cols := strings.Fields(s.Text())
			if len(cols) > 3 && cols[3] == "0A" && (strings.HasSuffix(cols[1], ":0050") || strings.HasSuffix(cols[1], ":01BB")) {
				return false
			}
		}
		if s.Err() != nil {
			return false
		}
	}
	return true
}

func (h deliveryHost) vacant(ctx context.Context) bool {
	for _, path := range []string{deliverySettings, deliveryUnitFile, deliveryInventory, deliveryController,
		"/opt/axottle-subscription", "/usr/local/lib/axottle-page-refresh", "/var/lib/axottle-page-refresh",
		"/etc/systemd/system/axottle-page-refresh.service", "/etc/systemd/system/axottle-page-refresh.timer"} {
		if !h.missing(path) {
			return false
		}
	}
	for _, unit := range []string{deliveryUnit, "axottle-page-refresh.service", "axottle-page-refresh.timer"} {
		state, _ := h.run(ctx, "", "/usr/bin/systemctl", "show", "-p", "LoadState", "--value", unit)
		if state != "not-found" {
			return false
		}
	}
	return true
}

func (h deliveryHost) unitStatus(ctx context.Context) (ready, reload bool) {
	raw, err := h.run(ctx, "", "/usr/bin/systemctl", "show", "-p", "LoadState,FragmentPath,DropInPaths,NeedDaemonReload", deliveryUnit)
	values := map[string]string{}
	for line := range strings.SplitSeq(raw, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			values[k] = v
		}
	}
	if values["DropInPaths"] != "" {
		return false, false
	}
	if values["LoadState"] == "not-found" && values["FragmentPath"] == "" {
		return false, true
	}
	if err != nil || values["LoadState"] != "loaded" || values["FragmentPath"] != deliveryUnitFile {
		return false, false
	}
	return values["NeedDaemonReload"] == "no", values["NeedDaemonReload"] == "yes"
}

// A clean check is a read-only preflight. The role itself owns the asynchronous
// oneshot and validates Compose resources and any previously deployed files.
func (h deliveryHost) prepare(ctx context.Context, c deliveryConfig) (ready bool, problem string) {
	archive, _ := deliveryFiles.ReadFile("deliverykit/horizon.tar.gz")
	digest := sha256.Sum256(archive)
	c.HorizonSHA256 = hex.EncodeToString(digest[:])
	if h.missing(deliveryKit) {
		if !h.vacant(ctx) {
			return false, "conflict"
		}
		if !h.portsFree() {
			return false, "prerequisites"
		}
		if c.Token == "" {
			return false, ""
		}
		if ctx.Err() != nil || h.stage(c) != nil {
			return false, "conflict"
		}
	}
	var pending []deliveryScript
	if !h.matchesKit(c, &pending) {
		return false, "conflict"
	}
	if len(pending) > 0 {
		if c.Token == "" {
			return false, "kit_update"
		}
		for _, script := range pending {
			if ctx.Err() != nil || replaceNodeFile(h.path(script.path), script.data, script.mode) != nil {
				return false, "conflict"
			}
		}
		pending = nil
		if !h.matchesKit(c, &pending) || len(pending) > 0 {
			return false, "conflict"
		}
	}
	if loaded, reload := h.unitStatus(ctx); !loaded {
		// If daemon-reload previously failed, a retry can finish staging
		// without replacing any files or starting a different unit.
		if !reload || c.Token == "" {
			return false, "conflict"
		}
		if _, err := h.run(ctx, "", "/usr/bin/systemctl", "daemon-reload"); err != nil {
			return false, "conflict"
		}
		if loaded, _ := h.unitStatus(ctx); !loaded {
			return false, "conflict"
		}
	}
	return true, ""
}
