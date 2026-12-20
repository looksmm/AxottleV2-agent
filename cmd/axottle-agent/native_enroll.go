package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/version"
	"golang.org/x/sys/unix"
)

var stableInvitation = regexp.MustCompile("^axe_[A-Za-z0-9_-]{24,192}$")

// Publish a complete private file without replacing an earlier enrollment.
func publishEnrollmentFile(path string, value any) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".enroll-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(value)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil {
		return err
	}
	if ce != nil {
		return ce
	}
	if err = os.Link(f.Name(), path); err != nil {
		return err
	}
	return syncSiteDir(dir)
}

func enrollNative(ctx context.Context, args []string, invitation io.Reader) error {
	fl := flag.NewFlagSet("enroll-native", flag.ContinueOnError)
	panel := fl.String("panel", "", "stable panel HTTPS origin")
	node := fl.String("node", "", "node ID selected in the panel")
	statePath := fl.String("state", "/var/lib/axottle-agent/state.json", "private enrollment file")
	policyPath := fl.String("policy", "/etc/axottle-agent/source-policy.json", "private policy file")
	receipt := fl.String("receipts", "/var/lib/axottle-agent/receipts", "owned receipt directory")
	siteFile := fl.String("sites", "", "optional local JSON site bindings for this node")
	if err := fl.Parse(args); err != nil {
		return err
	}
	origin, err := panelOrigin(*panel)
	if err != nil || fl.NArg() != 0 || !nativeTaskID.MatchString(*node) || !filepath.IsAbs(*statePath) || !filepath.IsAbs(*policyPath) || !filepath.IsAbs(*receipt) {
		return errors.New("select a valid panel, node and absolute registration paths")
	}
	for _, p := range []string{filepath.Dir(*statePath), filepath.Dir(*policyPath), *receipt} {
		if err := ensureSiteDir(p, 0700); err != nil {
			return err
		}
	}
	lock, err := os.Open(filepath.Dir(*statePath))
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("another node enrollment is in progress")
	}
	defaults := nativeRunPolicy{NodeID: *node, ReportNodeHealth: true, nativePolicy: nativePolicy{
		ManagedEgressNode: *node, ReceiptDir: *receipt, RestartServices: []string{"nginx.service", "docker:remnanode", "warp-svc.service", "axottle-psiphon.service"},
		WarpControl: &warpControl{Backend: "auto", AllowInstall: true, AcceptTerms: true},
	}}
	if *siteFile != "" {
		raw, e := privateNativeFile(*siteFile)
		if e != nil {
			return e
		}
		if e = strictTask(raw, &defaults.Sites); e != nil {
			return errors.New("invalid site registration document")
		}
	}
	if err = defaults.Sites.validate(); err != nil {
		return err
	}
	if err = defaults.validateRestarts(); err != nil {
		return err
	}
	raw, err := privateNativeFile(*statePath)
	var s nativeEnrollment
	switch {
	case err == nil:
		if json.Unmarshal(raw, &s) != nil || s.SourcePanel != origin || s.NodeID != *node || s.Role != "node" || s.ConnectionID != "" || !nativeTaskID.MatchString(s.AgentID) || !validNativeToken(s.Token) {
			return errors.New("existing enrollment belongs to another panel or node")
		}
	case errors.Is(err, os.ErrNotExist):
		if _, e := os.Lstat(*policyPath); !errors.Is(e, os.ErrNotExist) {
			return errors.New("policy exists without its enrollment; restore the matching state first")
		}
		raw, e := io.ReadAll(io.LimitReader(invitation, 258))
		if e != nil || len(raw) > 257 || !stableInvitation.MatchString(strings.TrimSpace(string(raw))) {
			return errors.New("supply the panel's node invitation on standard input")
		}
		s, err = requestNativeEnrollment(ctx, origin, *node, strings.TrimSpace(string(raw)))
		if err != nil {
			return err
		}
		if err = publishEnrollmentFile(*statePath, s); err != nil {
			return fmt.Errorf("could not save issued identity; a new invitation may be needed: %w", err)
		}
	default:
		return err
	}
	if _, err = os.Lstat(*policyPath); errors.Is(err, os.ErrNotExist) {
		defaults.AgentID = s.AgentID
		if err = publishEnrollmentFile(*policyPath, defaults); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	_, _, err = parseNativeRegistration(*statePath, *policyPath)
	return err
}
func requestNativeEnrollment(ctx context.Context, origin, node, token string) (nativeEnrollment, error) {
	var s nativeEnrollment
	host, err := os.Hostname()
	if err != nil {
		return s, err
	}
	reqBody := map[string]any{"enrollment_token": token, "hostname": host, "arch": runtime.GOARCH, "os_family": runtime.GOOS, "agent_version": version.Current(), "capabilities": map[string]bool{"can_collect_logs": true, "can_collect_metrics": true, "can_restart_services": true}}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return s, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", origin+"/agent/v1/enroll", bytes.NewReader(b))
	if err != nil {
		return s, err
	}
	req.Header.Set("Content-Type", "application/json")
	cli, err := nativePanelClient(20 * time.Second)
	if err != nil {
		return s, err
	}
	defer cli.CloseIdleConnections()
	res, err := cli.Do(req)
	if err != nil {
		return s, errors.New("node enrollment response unavailable; verify the invitation in the panel")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return s, fmt.Errorf("panel rejected enrollment (HTTP %d); check the selected node and invitation", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16385))
	if err != nil || len(raw) > 16384 || json.Unmarshal(raw, &s) != nil || (node != "" && s.NodeID != node) || !nativeTaskID.MatchString(s.NodeID) || s.Role != "node" || s.ConnectionID != "" || !nativeTaskID.MatchString(s.AgentID) || !validNativeToken(s.Token) {
		return nativeEnrollment{}, errors.New("panel did not confirm the requested node identity")
	}
	s.SourcePanel = origin
	return s, nil
}

// autoEnrollFromEnv supports first-boot enrollment when axottle-agent is started
// via /install/axottle-agent.sh (which supplies AXE_URL, AXE_TOKEN, and AXE_ROLE=node
// in /etc/axottle-agent/agent.env without a pre-existing state.json).
func autoEnrollFromEnv(ctx context.Context, origin, statePath, policyPath string) error {
	if _, err := os.Lstat(statePath); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	role := strings.TrimSpace(os.Getenv("AXE_ROLE"))
	if role != "" && role != "node" {
		return nil
	}
	token := strings.TrimSpace(os.Getenv("AXE_TOKEN"))
	if !stableInvitation.MatchString(token) {
		return nil
	}
	receipts := filepath.Join(filepath.Dir(statePath), "receipts")
	for _, p := range []string{filepath.Dir(statePath), filepath.Dir(policyPath), receipts} {
		if err := ensureSiteDir(p, 0700); err != nil {
			return err
		}
	}
	s, err := requestNativeEnrollment(ctx, origin, "", token)
	if err != nil {
		return err
	}
	if err := publishEnrollmentFile(statePath, s); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("save auto-enrolled state: %w", err)
	}
	if _, err := os.Lstat(policyPath); errors.Is(err, os.ErrNotExist) {
		defaults := nativeRunPolicy{
			NodeID:           s.NodeID,
			AgentID:          s.AgentID,
			ReportNodeHealth: true,
			nativePolicy: nativePolicy{
				ManagedEgressNode: s.NodeID,
				ReceiptDir:        receipts,
				RestartServices:   []string{"nginx.service", "docker:remnanode", "warp-svc.service", "axottle-psiphon.service"},
				WarpControl:       &warpControl{Backend: "auto", AllowInstall: true, AcceptTerms: true},
			},
		}
		if err := publishEnrollmentFile(policyPath, defaults); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("save auto-enrolled policy: %w", err)
		}
	}
	return nil
}
