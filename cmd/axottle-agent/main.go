// This unprivileged agent registers one node and reports its liveness.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/looksmm/AxottleV2-sdk/version"
)

type state struct {
	Invitation string `json:"invitation_sha256"`
	Panel      string `json:"panel"`
	Key        string `json:"key"`
}

func panelOrigin(value string) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("panel must be an HTTPS origin")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return "", errors.New("HTTPS required outside the loopback interface")
	}
	return u.Scheme + "://" + u.Host, nil
}
func loadState(path string) (state, error) {
	var s state
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return s, err
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return s, err
	}
	if !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 || i.Size() > 4096 {
		return s, errors.New("invalid or unprotected agent state file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(b, &s); err != nil {
		return s, errors.New("invalid agent state")
	}
	if _, err = panelOrigin(s.Panel); err != nil {
		return s, err
	}
	if !strings.HasPrefix(s.Key, "agent_") || len(s.Key) < 45 {
		return s, errors.New("invalid agent state key")
	}
	return s, nil
}

// Write the new credential before exchanging the invitation. A lost enrollment
// response is recovered by proving possession of this same key on retry.
func prepareState(path, panel, invitation string) (state, error) {
	existing, err := loadState(path)
	if err == nil {
		if existing.Panel != panel || existing.Invitation != invitation {
			return state{}, errors.New("state belongs to another registration; choose its original invitation or a new state file")
		}
		return existing, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return state{}, err
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return state{}, err
	}
	f, err := os.CreateTemp(dir, ".agent-*")
	if err != nil {
		return state{}, err
	}
	defer os.Remove(f.Name())
	s := state{Panel: panel, Invitation: invitation, Key: "agent_" + rand.Text() + rand.Text()}
	err = json.NewEncoder(f).Encode(s)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return state{}, err
	}
	if closeErr != nil {
		return state{}, closeErr
	}
	if err = os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
		return prepareState(path, panel, invitation)
	} else if err != nil {
		return state{}, err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return state{}, err
	}
	defer directory.Close()
	return s, directory.Sync()
}

var client = &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func send(ctx context.Context, panel, path, key string, body any, checks bool) (*http.Response, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", panel+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Content-Type", "application/json")
	if checks {
		r.Header.Set("X-Axottle-Check", "xray-local-v1")
	}
	return client.Do(r)
}

func post(ctx context.Context, panel, path, key string, body any, expected int) (int, error) {
	res, err := send(ctx, panel, path, key, body, false)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if err != nil {
		return res.StatusCode, err
	}
	if res.StatusCode != expected {
		return res.StatusCode, fmt.Errorf("panel returned HTTP %d", res.StatusCode)
	}
	return res.StatusCode, nil
}
func versionBody() map[string]string { return map[string]string{"version": version.Current()} }

func heartbeat(ctx context.Context, s state) (int, error) {
	return post(ctx, s.Panel, "/agent/v1/heartbeat", s.Key, versionBody(), http.StatusNoContent)
}

func verifyIdentity(ctx context.Context, s state) error {
	status, err := post(ctx, s.Panel, "/agent/v1/identity", s.Key, struct{}{}, http.StatusNoContent)
	// Older independent Engines only implement authenticated heartbeats.
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		_, err = heartbeat(ctx, s)
	}
	return err
}

func run(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "serve-relay-site" {
		return serveRelaySite(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "enroll-native" {
		return enrollNative(ctx, args[1:], os.Stdin)
	}
	if len(args) > 0 && args[0] == "run" {
		return runEnrolledNative(ctx, args[1:])
	}
	if len(args) == 1 && (args[0] == "check-native-queue" || args[0] == "serve-native-canary") {
		return checkNativeQueue(ctx, os.Stdin, args[0] == "serve-native-canary")
	}
	if len(args) == 1 && args[0] == "serve-listener-inspection" {
		return runListenerWorker(ctx)
	}
	if len(args) == 1 && args[0] == "inspect-production-task" {
		return replayProductionTask(ctx, os.Stdin, os.Stdout)
	}
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(version.Current())
		return nil
	}
	if len(args) == 1 && args[0] == "collect-network" {
		return writeNetworkReport(ctx)
	}
	if len(args) == 1 && args[0] == "collect-services" {
		return writeServiceReport(ctx, serviceFile)
	}
	if len(args) == 0 || (args[0] != "enroll" && args[0] != "serve" && args[0] != "ping") {
		return errors.New("usage: axottle-agent enroll --panel URL --state FILE < enrollment-token | serve --state FILE")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("state", "", "private agent state file")
	panel := flags.String("panel", "", "panel HTTPS origin")
	var checkFile string
	if args[0] == "serve" {
		flags.StringVar(&checkFile, "xray-config", "", "absolute path of the node-local JSON to validate on request")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("a --state file is required")
	}
	if args[0] == "enroll" {
		origin, err := panelOrigin(*panel)
		if err != nil {
			return err
		}
		token, err := io.ReadAll(io.LimitReader(os.Stdin, 130))
		if err != nil {
			return err
		}
		invite := strings.TrimSpace(string(token))
		if len(token) >= 130 || len(invite) < 45 || !strings.HasPrefix(invite, "enroll_") {
			return errors.New("supply the enrollment token on standard input")
		}
		inviteHash := sha256.Sum256([]byte(invite))
		s, err := prepareState(*path, origin, hex.EncodeToString(inviteHash[:]))
		if err != nil {
			return err
		}
		keyHash := sha256.Sum256([]byte(s.Key))
		status, err := post(ctx, s.Panel, "/agent/v1/enroll", invite, map[string]string{"agent_key_sha256": hex.EncodeToString(keyHash[:])}, http.StatusOK)
		if err != nil && status != http.StatusUnauthorized {
			return err
		}
		err = verifyIdentity(ctx, s)
		if err == nil {
			fmt.Println("Agent registered")
		}
		return err
	}
	if args[0] == "ping" {
		origin, err := panelOrigin(*panel)
		if err != nil {
			return err
		}
		s, err := loadState(*path)
		if err != nil {
			return err
		}
		if s.Panel != origin {
			return errors.New("agent state belongs to another panel")
		}
		err = verifyIdentity(ctx, s)
		return err
	}
	if *panel != "" {
		return errors.New("serve reads the panel address from the registered state")
	}
	s, err := loadState(*path)
	if err != nil {
		return err
	}
	var checkBinary string
	if checkFile != "" {
		if !filepath.IsAbs(checkFile) {
			return errors.New("--xray-config requires an absolute path")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		checkBinary = filepath.Join(filepath.Dir(exe), "xray")
	}
	var lastServices, lastNetwork time.Time
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		var code int
		if checkFile != "" {
			code, err = checkHeartbeat(ctx, s, checkFile, checkBinary)
		} else {
			code, err = heartbeat(ctx, s)
		}
		if err == nil {
			if os.Getenv("RUNTIME_DIRECTORY") == "/run/axottle-source-agent" {
				// The systemd installer verifies the heartbeat of this exact MainPID.
				stamp := fmt.Sprintf("%d %s\n", os.Getpid(), version.Current())
				if e := os.WriteFile("/run/axottle-source-agent/heartbeat", []byte(stamp), 0600); e != nil {
					log.Printf("heartbeat receipt: %v", e)
				}
			}
			lastServices = sendServiceReport(ctx, s, lastServices)
			lastNetwork = sendNetworkReport(ctx, s, lastNetwork)
		}
		if err != nil && ctx.Err() == nil {
			if code == 401 {
				return errors.New("agent credential revoked or not enrolled")
			}
			log.Printf("heartbeat failed: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
