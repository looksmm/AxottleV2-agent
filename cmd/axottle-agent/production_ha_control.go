package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const haSystemUnit = "# Managed by Axottle Agent: HAProxy runtime v1\n[Unit]\nDescription=Axottle HAProxy\nAfter=network-online.target\nWants=network-online.target\nConditionPathExists=/var/lib/axottle-agent/haproxy/haproxy.cfg\n[Service]\nType=simple\nExecStart=/usr/sbin/haproxy -W -db -f /var/lib/axottle-agent/haproxy/haproxy.cfg\nExecReload=/bin/kill -USR2 $MAINPID\nRestart=on-failure\nRestartSec=2\nNoNewPrivileges=yes\n[Install]\nWantedBy=multi-user.target\n"

type haRequest struct {
	Schema        int              `json:"schema_version"`
	Flow          string           `json:"flow_id"`
	Revision      string           `json:"revision"`
	Desired       string           `json:"desired_hash"`
	Expected      string           `json:"expected_hash"`
	Block         string           `json:"block_id"`
	Drain         int              `json:"drain_seconds"`
	Rollback      int              `json:"rollback_after_seconds"`
	Token         string           `json:"transaction_token"`
	Contributions []haContribution `json:"contributions"`
}
type haTransaction struct {
	Token    string            `json:"token"`
	Flow     string            `json:"flow_id"`
	Hash     string            `json:"hash"`
	Deadline time.Time         `json:"deadline"`
	Previous map[string]haFlow `json:"previous"`
	Task     string            `json:"task,omitempty"`
}

type haCompletion struct {
	Flow      string `json:"flow"`
	Hash      string `json:"hash"`
	TokenHash string `json:"token_sha256"`
	Action    string `json:"action"`
}

func (tx haTransaction) completed(action string) *haCompletion {
	return &haCompletion{tx.Flow, tx.Hash, fmt.Sprintf("%x", sha256.Sum256([]byte(tx.Token))), action}
}
func (h *haCompletion) matches(q haRequest, action string) bool {
	return h != nil && h.Action == action && h.Flow == q.Flow && (h.Hash == q.Expected || h.Hash == q.Desired) && q.Token != "" && h.TokenHash == fmt.Sprintf("%x", sha256.Sum256([]byte(q.Token)))
}
func verifyHAFile(s haState) error {
	expected, names, e := haConfig(s)
	if e != nil {
		return e
	}
	actual, e := readBoundedRegularFile(filepath.Join(haStateDir, "haproxy.cfg"), 4<<20)
	if len(names) == 0 && errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if len(names) == 0 || !matchesHAConfig(actual, expected) {
		return errors.New("конфигурация HAProxy на диске изменилась вне этой транзакции")
	}
	return nil
}

var haHostLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func haHost(v string) bool {
	if ip, e := netip.ParseAddr(v); e == nil {
		return ip.Zone() == ""
	}
	if len(v) > 253 || v == "" {
		return false
	}
	for label := range strings.SplitSeq(v, ".") {
		if !haHostLabel.MatchString(label) {
			return false
		}
	}
	return true
}
func haConfig(s haState) ([]byte, []string, error) {
	var buf bytes.Buffer
	buf.WriteString(haPreamble)
	used := map[int][]netip.Addr{}
	names := []string{}
	for _, flow := range slices.Sorted(maps.Keys(s.Flows)) {
		f := s.Flows[flow]
		if !nativeTaskID.MatchString(flow) || len(f.Contributions) > 128 {
			return nil, nil, errors.New("неверный идентификатор Flow или число входов HAProxy")
		}
		seen := map[string]bool{}
		for _, c := range f.Contributions {
			bind, e := netip.ParseAddr(c.Bind)
			if e != nil || bind.Zone() != "" || !nativeTaskID.MatchString(c.Block) || seen[c.Block] || !c.safeToCompare() || !slices.Contains([]string{"roundrobin", "leastconn", "source", "first", "random", "static-rr"}, c.Balance) {
				return nil, nil, errors.New("недопустимые параметры входа HAProxy")
			}
			if c.Source != "" {
				if ip, e := netip.ParseAddr(c.Source); e != nil || ip.Zone() != "" {
					return nil, nil, errors.New("недопустимый исходящий адрес")
				}
			}
			if c.MaxConnections < 0 || c.Upload < 0 || c.Download < 0 || c.Upload > 100000 || c.Download > 100000 || len(c.Backends) == 0 {
				return nil, nil, errors.New("нет серверов или неверный лимит HAProxy")
			}
			if c.Health.Enabled && (c.Health.Interval < 1 || c.Health.Interval > 3600000 || c.Health.Fall < 1 || c.Health.Rise < 1) {
				return nil, nil, errors.New("недопустимая проверка состояния HAProxy")
			}
			for _, b := range c.Backends {
				if !haHost(b.Address) || b.Weight < 0 || b.Weight > 256 {
					return nil, nil, errors.New("недопустимый адрес или вес сервера")
				}
			}
			seen[c.Block] = true
			for _, port := range append([]int{c.Port}, c.Additional...) {
				for _, ip := range used[port] {
					if bind == ip || (bind.BitLen() == ip.BitLen() && (bind.IsUnspecified() || ip.IsUnspecified())) {
						return nil, nil, fmt.Errorf("адрес %s и порт %d пересекаются", bind, port)
					}
				}
				used[port] = append(used[port], bind)
			}
			drained := s.Drained[flow+":"+c.Block]
			c.render(&buf, flow, f.Hash, drained)
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%t", flow, c.Block, f.Hash, drained)))
			names = append(names, fmt.Sprintf("axo_%x", sum[:8]))
			if buf.Len() > 4<<20 {
				return nil, nil, errors.New("конфигурация HAProxy превышает 4 МиБ")
			}
		}
	}
	return buf.Bytes(), names, nil
}
func haLoad() (haState, error) {
	s := haState{}
	b, e := readBoundedRegularFile(filepath.Join(haStateDir, "state.json"), 1<<20)
	if e == nil {
		if e = json.Unmarshal(b, &s); e != nil {
			return s, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return s, e
	}
	if s.Flows == nil {
		s.Flows = map[string]haFlow{}
	}
	if s.Drained == nil {
		s.Drained = map[string]bool{}
	}
	if s.DrainUntil == nil {
		s.DrainUntil = map[string]time.Time{}
	}
	return s, nil
}
func haSave(s haState) error {
	return persistServiceReceipt(haStateDir, filepath.Join(haStateDir, "state.json"), s)
}
func haLock() (*os.File, error) {
	if e := ensureSiteDir(haStateDir, 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(haStateDir, "runtime.lock"), unix.O_NOFOLLOW|os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("другая операция HAProxy ещё выполняется")
	}
	return f, nil
}
func installHA(ctx context.Context) (any, error) {
	path := "/etc/systemd/system/" + haUnit
	if e := trustedSiteDir(filepath.Dir(path)); e != nil {
		return nil, e
	}
	b, e := readBoundedRegularFile(path, 32<<10)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	if e == nil && (!bytes.HasPrefix(b, []byte("# Managed by Axottle Agent: HAProxy runtime v1\n")) || !bytes.Contains(b, []byte("ExecStart=/usr/sbin/haproxy -W -db -f /var/lib/axottle-agent/haproxy/haproxy.cfg\n"))) {
		return nil, errors.New("служба с именем axottle-haproxy уже существует")
	}
	if _, _, e = systemPackages().ensure(ctx, "haproxy"); e != nil {
		return nil, e
	}
	if len(b) == 0 {
		if e = replaceNodeFile(path, []byte(haSystemUnit), 0644); e != nil {
			return nil, e
		}
	}
	if _, e = runSystemctl(ctx, "daemon-reload"); e != nil {
		return nil, e
	}
	if _, e = runSystemctl(ctx, "enable", "--", haUnit); e != nil {
		return nil, e
	}
	return map[string]any{"installed": true, "service": haUnit}, nil
}

func haVerifyActive(ctx context.Context, names []string) error {
	var d net.Dialer
	d.Timeout = time.Second
	conn, e := d.DialContext(ctx, "unix", filepath.Join(haStateDir, "admin.sock"))
	if e != nil {
		return e
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, e = io.WriteString(conn, "show stat\n"); e != nil {
		return e
	}
	if u, ok := conn.(*net.UnixConn); ok {
		_ = u.CloseWrite()
	}
	raw, e := io.ReadAll(io.LimitReader(conn, (4<<20)+1))
	if e != nil || len(raw) > 4<<20 {
		return errors.New("статистика HAProxy недоступна")
	}
	records := csv.NewReader(bytes.NewReader(raw))
	records.FieldsPerRecord = -1
	front := map[string]bool{}
	for {
		row, e := records.Read()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			return e
		}
		if len(row) > 17 && row[1] == "FRONTEND" && strings.HasPrefix(row[0], "axo_") && row[17] == "OPEN" {
			front[row[0]] = true
		}
	}
	if len(front) != len(names) {
		return errors.New("набор активных входов HAProxy ещё не обновился")
	}
	for _, name := range names {
		if !front[name] {
			return errors.New("вход HAProxy ещё не активен")
		}
	}
	return nil
}
func haPrepare(ctx context.Context, s haState) ([]byte, []string, error) {
	cfg, names, e := haConfig(s)
	if e != nil || len(names) == 0 {
		return cfg, names, e
	}
	f, e := os.CreateTemp(haStateDir, ".candidate-")
	if e != nil {
		return nil, nil, e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(cfg)
	e = errors.Join(e, f.Close())
	if e != nil {
		return nil, nil, e
	}
	if e = exec.CommandContext(ctx, "/usr/sbin/haproxy", "-c", "-f", f.Name()).Run(); e != nil {
		return nil, nil, fmt.Errorf("проверка конфигурации HAProxy: %w", e)
	}
	return cfg, names, nil
}
func haActivate(ctx context.Context, s haState) error {
	cfg, names, e := haPrepare(ctx, s)
	if e != nil {
		return e
	}
	path := filepath.Join(haStateDir, "haproxy.cfg")
	if len(names) == 0 {
		if _, e = runSystemctl(ctx, "stop", "--", haUnit); e != nil {
			return e
		}
		if e = os.Remove(path); errors.Is(e, os.ErrNotExist) {
			return nil
		}
		return e
	}
	if e = replaceNodeFile(path, cfg, 0600); e != nil {
		return e
	}
	if _, e = runSystemctl(ctx, "reload-or-restart", "--", haUnit); e != nil {
		return e
	}
	limit := time.Now().Add(8 * time.Second)
	for {
		e = haVerifyActive(ctx, names)
		if e == nil {
			return nil
		}
		if time.Now().After(limit) {
			return e
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func haResult(hash string, active bool) map[string]any {
	return map[string]any{"applied_hash": hash, "verified": true, "service_active": active}
}
func haRestore(ctx context.Context, s haState, tx haTransaction) error {
	s.Flows = tx.Previous
	if e := haActivate(ctx, s); e != nil {
		return e
	}
	s.Pending = nil
	s.Last = tx.completed("haproxy.rollback")
	return haSave(s)
}
func nativeHAControl(ctx context.Context, p nativePolicy, t productionTask) (any, error) {
	var q haRequest
	if e := strictTask(t.Payload, &q); e != nil || q.Schema != 1 {
		return nil, errors.New("неверные параметры HAProxy v1")
	}
	if !p.nodeServices || p.agentID == "" || !nativeTaskID.MatchString(t.ID) {
		return nil, errors.New("управление HAProxy требует регистрации ноды")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	lock, e := haLock()
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	if t.Kind == "haproxy.install" {
		if !p.manageNodePackages {
			if _, e := os.Stat("/usr/sbin/haproxy"); e != nil {
				return nil, errors.New("установка пакетов отключена в политике ноды")
			}
		}
		return installHA(ctx)
	}
	s, e := haLoad()
	if e != nil {
		return nil, e
	}
	var tx haTransaction
	if len(s.Pending) > 0 && string(s.Pending) != "null" {
		if e = json.Unmarshal(s.Pending, &tx); e != nil {
			return nil, e
		}
	}
	if tx.Token != "" && !time.Now().Before(tx.Deadline) {
		if e = haRestore(ctx, s, tx); e != nil {
			return nil, e
		}
		s, e = haLoad()
		if e != nil {
			return nil, e
		}
		tx = haTransaction{}
	}
	if !nativeTaskID.MatchString(q.Flow) {
		return nil, errors.New("требуется идентификатор Flow")
	}
	f := s.Flows[q.Flow]
	switch t.Kind {
	case "haproxy.inspect", "haproxy.apply":
		if q.Revision == "" || q.Contributions == nil {
			return nil, errors.New("неполный план HAProxy")
		}
		b, _ := json.Marshal(q.Contributions)
		hash := fmt.Sprintf("%x", sha256.Sum256(b))
		if q.Desired != hash {
			return nil, errors.New("контрольная сумма плана HAProxy не совпала")
		}
		if t.Kind == "haproxy.apply" && tx.Token != "" {
			if tx.Task == t.ID && tx.Flow == q.Flow && tx.Hash == hash {
				_, names, check := haConfig(s)
				if check != nil {
					return nil, check
				}
				if len(names) > 0 {
					if check = haVerifyActive(ctx, names); check != nil {
						return nil, check
					}
				}
				r := haResult(hash, len(names) > 0)
				r["transaction_token"] = tx.Token
				return r, nil
			}
			return nil, errors.New("ожидается подтверждение или откат другого плана HAProxy")
		}
		if q.Expected != "" && q.Expected != f.Hash {
			return nil, errors.New("версия Flow изменилась")
		}
		if e := verifyHAFile(s); e != nil {
			return nil, e
		}
		previous := maps.Clone(s.Flows)
		if len(q.Contributions) == 0 {
			delete(s.Flows, q.Flow)
		} else {
			s.Flows[q.Flow] = haFlow{hash, q.Contributions}
		}
		_, names, e := haPrepare(ctx, s)
		if e != nil {
			return nil, e
		}
		if t.Kind == "haproxy.inspect" {
			return map[string]any{"supported": true, "ready": true, "port_overlap": true, "weighted_backends": true, "bandwidth_limits": true, "error": ""}, nil
		}
		seconds := q.Rollback
		if seconds == 0 {
			seconds = 120
		}
		if seconds < 10 || seconds > 3600 {
			return nil, errors.New("недопустимое время отката HAProxy")
		}
		var random [24]byte
		if _, e = rand.Read(random[:]); e != nil {
			return nil, e
		}
		tx = haTransaction{hex.EncodeToString(random[:]), q.Flow, hash, time.Now().UTC().Add(time.Duration(seconds) * time.Second), previous, t.ID}
		s.Pending, _ = json.Marshal(tx)
		if e = haSave(s); e != nil {
			return nil, e
		}
		if e = haActivate(ctx, s); e != nil {
			return nil, errors.Join(e, haRestore(ctx, s, tx))
		}
		r := haResult(hash, len(names) > 0)
		r["transaction_token"] = tx.Token
		return r, nil
	case "haproxy.commit", "haproxy.rollback":
		if tx.Token == "" && s.Last.matches(q, t.Kind) {
			if t.Kind == "haproxy.commit" {
				return map[string]bool{"committed": true}, nil
			}
			return map[string]bool{"rolled_back": true}, nil
		}
		if tx.Token == "" || q.Token != tx.Token || q.Flow != tx.Flow || (q.Expected != tx.Hash && q.Desired != tx.Hash) {
			return nil, errors.New("токен или версия транзакции HAProxy не совпали")
		}
		if t.Kind == "haproxy.rollback" {
			if e = haRestore(ctx, s, tx); e != nil {
				return nil, e
			}
			return map[string]bool{"rolled_back": true}, nil
		}
		_, names, e := haConfig(s)
		if e != nil {
			return nil, e
		}
		if len(names) > 0 {
			if e = haVerifyActive(ctx, names); e != nil {
				return nil, e
			}
		}
		s.Pending = nil
		s.Last = tx.completed(t.Kind)
		if e = haSave(s); e != nil {
			return nil, e
		}
		return map[string]bool{"committed": true}, nil
	case "haproxy.drain", "haproxy.resume":
		draining := t.Kind == "haproxy.drain"
		if tx.Token != "" || f.Hash == "" || f.Hash != q.Expected || !slices.ContainsFunc(f.Contributions, func(c haContribution) bool { return c.Block == q.Block }) {
			return nil, errors.New("вход или активная версия HAProxy изменились")
		}
		key := q.Flow + ":" + q.Block
		if e := verifyHAFile(s); e != nil {
			return nil, e
		}
		before := s
		before.Drained = maps.Clone(s.Drained)
		before.DrainUntil = maps.Clone(s.DrainUntil)
		if draining {
			if q.Drain < 1 || q.Drain > 86400 {
				return nil, errors.New("неверный срок дренирования")
			}
			s.Drained[key] = true
			s.DrainUntil[key] = time.Now().UTC().Add(time.Duration(q.Drain) * time.Second)
		} else {
			delete(s.Drained, key)
			delete(s.DrainUntil, key)
		}
		if e = haActivate(ctx, s); e != nil {
			return nil, errors.Join(e, haActivate(ctx, before))
		}
		if e = haSave(s); e != nil {
			return nil, errors.Join(e, haActivate(ctx, before))
		}
		r := haResult(f.Hash, true)
		r["draining"] = draining
		r["overdue"] = false
		r["snapshot"] = map[string]any{"complete": false, "observed_at": time.Now().UTC()}
		if draining {
			r["drain"] = map[string]any{"deadline": s.DrainUntil[key]}
		}
		return r, nil
	}
	return nil, errors.New("неизвестное действие HAProxy")
}
func watchHA(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if _, e := os.Stat(filepath.Join(haStateDir, "state.json")); e != nil {
			continue
		}
		lock, e := haLock()
		if e != nil {
			continue
		}
		s, e := haLoad()
		if e == nil && len(s.Pending) > 0 {
			var tx haTransaction
			if json.Unmarshal(s.Pending, &tx) == nil && tx.Token != "" && !time.Now().Before(tx.Deadline) {
				op, done := context.WithTimeout(ctx, 25*time.Second)
				_ = haRestore(op, s, tx)
				done()
			}
		}
		lock.Close()
	}
}
