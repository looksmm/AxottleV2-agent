package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const haStateDir = "/var/lib/axottle-agent/haproxy"
const haUnit = "axottle-haproxy.service"
const haBase = "global\n  log stdout format raw local0\n  maxconn 100000\n  stats socket /var/lib/axottle-agent/haproxy/admin.sock mode 600 level admin\n  stats timeout 2s\n\ndefaults\n  mode tcp\n  log global\n  timeout connect 5s\n"
const haLegacyPreamble = haBase + "  timeout client 1m\n  timeout server 1m\n\n"
const haPreamble = haBase + "  option tcpka\n  timeout client 1h\n  timeout server 1h\n  timeout tunnel 1h\n\n"

// The previous exact renderer remains valid until the next managed apply.
// Never ignore differences in the listener or backend definitions.
func matchesHAConfig(got, want []byte) bool {
	return bytes.Equal(got, want) || bytes.HasPrefix(got, []byte(haLegacyPreamble)) && bytes.HasPrefix(want, []byte(haPreamble)) &&
		bytes.Equal(got[len(haLegacyPreamble):], want[len(haPreamble):])
}

type haStatus struct {
	Installed     bool   `json:"installed"`
	ServiceActive bool   `json:"service_active"`
	FlowCount     int    `json:"flow_count"`
	State         string `json:"configuration_state"`
	Error         string `json:"error,omitempty"`
}
type haFlow struct {
	Hash          string           `json:"hash"`
	Contributions []haContribution `json:"contributions"`
}
type haState struct {
	Last       *haCompletion        `json:"last_completed,omitempty"`
	Flows      map[string]haFlow    `json:"flows"`
	Drained    map[string]bool      `json:"drained,omitempty"`
	DrainUntil map[string]time.Time `json:"drain_until,omitempty"`
	Pending    json.RawMessage      `json:"pending,omitempty"`
}
type haBackend struct {
	Weight      int    `json:"weight,omitempty"`
	Backup      bool   `json:"backup,omitempty"`
	TargetBlock string `json:"target_block_id"`
	Type        string `json:"target_type"`
	Node        string `json:"target_node_id,omitempty"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
}
type haContribution struct {
	Additional []int  `json:"compatibility_ports,omitempty"`
	Upload     int64  `json:"upload_mbps,omitempty"`
	Download   int64  `json:"download_mbps,omitempty"`
	Block      string `json:"block_id"`
	Bind       string `json:"bind_address"`
	Advertise  string `json:"advertise_address"`
	Port       int    `json:"listen_port"`
	Source     string `json:"source_address,omitempty"`
	Balance    string `json:"balance"`
	Health     struct {
		Enabled  bool `json:"enabled"`
		Interval int  `json:"interval_ms"`
		Fall     int  `json:"fall"`
		Rise     int  `json:"rise"`
	} `json:"health_check"`
	MaxConnections int         `json:"max_connections,omitempty"`
	Backends       []haBackend `json:"backends"`
}

func haAddress(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

// Compare the effective directives without ever passing the on-disk configuration
// to a privileged HAProxy parser. Its config language can load code.
func (c haContribution) safeToCompare() bool {
	token := func(v string) bool { return len(v) <= 253 && !strings.ContainsAny(v, " \t\n\r,#\\\x00") }
	port := func(p int) bool { return p > 0 && p <= 65535 }
	if !token(c.Bind) || !token(c.Source) || c.Bind == "" || !port(c.Port) || !token(c.Balance) || c.Balance == "" || len(c.Backends) > 1024 || len(c.Additional) > 128 || len(c.Block) > 256 {
		return false
	}
	for _, p := range c.Additional {
		if !port(p) {
			return false
		}
	}
	for _, b := range c.Backends {
		if b.Address == "" || !token(b.Address) || !port(b.Port) {
			return false
		}
	}
	return true
}

func (c haContribution) render(b *bytes.Buffer, flow, hash string, drained bool) {
	id := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%t", flow, c.Block, hash, drained)))
	name := fmt.Sprintf("axo_%x", id[:8])
	fmt.Fprintf(b, "frontend %s\n  mode tcp\n  bind %s", name, haAddress(c.Bind, c.Port))
	for _, port := range c.Additional {
		fmt.Fprintf(b, ",%s", haAddress(c.Bind, port))
	}
	b.WriteString("\n  option tcplog\n")
	if drained {
		b.WriteString("  tcp-request connection reject\n")
	}
	if c.MaxConnections > 0 {
		fmt.Fprintf(b, "  maxconn %d\n", c.MaxConnections)
	}
	if c.Upload > 0 || c.Download > 0 {
		b.WriteString("  stick-table type integer size 1 expire 1h store bytes_in_rate(1s),bytes_out_rate(1s)\n")
		if c.Upload > 0 {
			fmt.Fprintf(b, "  filter bwlim-in upload limit %d key int(1) table %s\n  tcp-request content set-bandwidth-limit upload\n", c.Upload*125000, name)
		}
		if c.Download > 0 {
			fmt.Fprintf(b, "  filter bwlim-out download limit %d key int(1) table %s\n  tcp-request content set-bandwidth-limit download\n", c.Download*125000, name)
		}
	}

	fmt.Fprintf(b, "  default_backend %s_backend\n\nbackend %s_backend\n  mode tcp\n  balance %s\n", name, name, c.Balance)
	for i, s := range c.Backends {
		fmt.Fprintf(b, "  server next_%d %s", i+1, haAddress(s.Address, s.Port))
		if s.Weight > 0 {
			fmt.Fprintf(b, " weight %d", s.Weight)
		}
		if s.Backup {
			b.WriteString(" backup")
		}
		if c.Source != "" {
			fmt.Fprintf(b, " source %s", c.Source)
		}
		if c.Health.Enabled {
			fmt.Fprintf(b, " check inter %dms fall %d rise %d", c.Health.Interval, c.Health.Fall, c.Health.Rise)
		}
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
}
func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
		return nil, errors.New("invalid or oversized regular file")
	}
	b, e := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if int64(len(b)) > maxBytes {
		return nil, errors.New("oversized regular file")
	}
	return b, e
}
func haConfiguration(dir string, status haStatus) (haStatus, error) {
	// The native runtime replaces state and config under this lock.
	lock, e := os.OpenFile(filepath.Join(dir, "runtime.lock"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(e, os.ErrNotExist) {
		if _, se := os.Lstat(filepath.Join(dir, "state.json")); errors.Is(se, os.ErrNotExist) {
			return status, nil
		}
	}
	if e != nil {
		return status, errors.New("cannot establish HAProxy state lock")
	}
	defer lock.Close()
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); e != nil {
		return status, errors.New("HAProxy operation in progress; retry status")
	}
	raw, e := readBoundedRegularFile(filepath.Join(dir, "state.json"), 1<<20)
	if errors.Is(e, os.ErrNotExist) {
		return status, nil
	}
	if e != nil {
		return status, e
	}
	var state haState
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' || json.Unmarshal(raw, &state) != nil {
		return status, errors.New("invalid HAProxy state")
	}
	if len(state.Pending) > 0 && string(state.Pending) != "null" {
		return status, errors.New("HAProxy configuration transaction is pending")
	}
	status.FlowCount = len(state.Flows)
	if status.FlowCount == 0 {
		return status, nil
	}
	cfg, e := readBoundedRegularFile(filepath.Join(dir, "haproxy.cfg"), 4<<20)
	if e != nil {
		status.State = "invalid"
		status.Error = "HAProxy configuration could not be read"
		return status, nil
	}
	var expected bytes.Buffer
	expected.WriteString(haPreamble)
	for _, flow := range slices.Sorted(maps.Keys(state.Flows)) {
		f := state.Flows[flow]
		for _, c := range f.Contributions {
			if !c.safeToCompare() {
				status.State = "invalid"
				status.Error = "Invalid HAProxy contribution"
				return status, nil
			}
			c.render(&expected, flow, f.Hash, state.Drained[flow+":"+c.Block])
			if expected.Len() > len(cfg)+len(haPreamble)-len(haLegacyPreamble) {
				break
			}
		}
		if expected.Len() > len(cfg)+len(haPreamble)-len(haLegacyPreamble) {
			break
		}
	}
	if !matchesHAConfig(cfg, expected.Bytes()) {
		status.State = "invalid"
		status.Error = "HAProxy configuration differs from the applied Flow"
	} else {
		status.State = "valid"
	}
	return status, nil
}
func inspectHAProxy(ctx context.Context, raw json.RawMessage) (haStatus, error) {
	var r haStatus
	var args struct {
		Schema int `json:"schema_version"`
	}
	if strictTask(raw, &args) != nil || args.Schema != 1 {
		return r, errors.New("unsupported HAProxy task schema")
	}
	unit, e := readBoundedRegularFile("/etc/systemd/system/"+haUnit, 1<<18)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return r, e
	}
	marker, _, _ := strings.Cut(string(unit), "\n")
	for _, bin := range []string{"/usr/sbin/haproxy", "/usr/local/sbin/haproxy", "/usr/bin/haproxy"} {
		st, e := os.Stat(bin)
		if e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			r.Installed = marker == "# Managed by Axottle Agent: HAProxy runtime v1"
			break
		}
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return r, e
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	active, e := runSystemctl(ctx, "show", "--property=ActiveState", "--value", "--", haUnit)
	if e != nil {
		return r, e
	}
	switch strings.TrimSpace(active) {
	case "active", "reloading":
		r.ServiceActive = true
	case "inactive", "failed", "activating", "deactivating", "maintenance", "refreshing":
	default:
		return r, errors.New("HAProxy service state is unknown")
	}
	r.State = "not_applied"
	return haConfiguration(haStateDir, r)
}
