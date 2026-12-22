package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"runtime"

	"time"

	"github.com/looksmm/AxottleV2-agent/internal/remnabackup"
	"github.com/looksmm/AxottleV2-sdk/version"
)

var nativeTaskID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

// Only capabilities explicitly assigned at registration can change local state.
type nativePolicy struct {
	warpRecovery       *warpRecovery
	AllowNodePackages  *bool `json:"allow_node_packages,omitempty"`
	nodeServices       bool
	manageNodePackages bool
	CascadeFirewall    *cascadeFirewall `json:"ufw_cascade,omitempty"`
	Sites              sitePolicy       `json:"sites,omitempty"`
	Geo                *geoPolicy       `json:"geodata,omitempty"`
	agentID            string
	sourcePanel        string
	Remnawave          *remnabackup.Policy `json:"remnawave,omitempty"`
	WarpControl        *warpControl        `json:"warp_control,omitempty"`
	publishMetrics     func(context.Context) error
	ManagedEgressNode  string              `json:"managed_egress_node"`
	SystemdActions     map[string][]string `json:"systemd_actions,omitempty"`
	RestartServices    []string            `json:"restart_services"`
	ReceiptDir         string              `json:"receipt_directory"`
}

// A dedicated canary identity exercises the stable Engine's native queue.
// The production agent state cannot be supplied here: it has no canary marker.
func checkNativeQueue(ctx context.Context, input io.Reader, continuous bool) error {
	var reg struct {
		Purpose          string `json:"purpose"`
		AgentID          string `json:"agent_id,omitempty"`
		ReportNodeHealth bool   `json:"report_node_health"`
		nativePolicy
		Panel string `json:"panel"`
		Token string `json:"token"`
	}
	raw, err := io.ReadAll(io.LimitReader(input, 4097))
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &reg) != nil || reg.Purpose != "isolated-queue-check" ||
		!validNativeToken(reg.Token) {
		return errors.New("expected a dedicated native queue check registration on stdin")
	}
	if reg.AgentID != "" && !nativeTaskID.MatchString(reg.AgentID) {
		return errors.New("invalid canary agent ID")
	}
	reg.agentID = reg.AgentID
	if reg.ManagedEgressNode != "" && !nativeTaskID.MatchString(reg.ManagedEgressNode) {
		return errors.New("invalid egress node identity")
	}
	if err := reg.WarpControl.validate(); err != nil {
		return err
	}
	if err := reg.Remnawave.Validate(); err != nil {
		return err
	}
	if err := reg.Sites.validate(); err != nil {
		return err
	}
	if err := reg.Geo.validate(); err != nil {
		return err
	}
	if err := reg.validateRestarts(); err != nil {
		return err
	}
	origin, err := panelOrigin(reg.Panel)
	if err != nil {
		return err
	}
	httpClient, err := nativePanelClient(32 * time.Second)
	if err != nil {
		return err
	}
	defer httpClient.CloseIdleConnections()
	if reg.ReportNodeHealth {
		reg.publishMetrics = func(ctx context.Context) error {
			return sampleNativeMetrics(ctx, httpClient, origin, reg.Token)
		}
	}
	if !continuous {
		return nativeQueueOnce(ctx, httpClient, origin, reg.Token, reg.nativePolicy)
	}
	if reg.ReportNodeHealth {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); streamNativeHealth(ctx, httpClient, origin, reg.Token, 20*time.Second) }()
		defer func() { cancel(); <-done }()
	}
	return serveNativeQueue(ctx, httpClient, origin, reg.Token, reg.nativePolicy)
}

func nativeRequest(ctx context.Context, c *http.Client, origin, key, method, path string, body any) (*http.Response, error) {
	var input io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		input = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+path, input)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.Do(req)
}

type nativeHeartbeatHTTPError int

func (e nativeHeartbeatHTTPError) Error() string {
	return fmt.Sprintf("native heartbeat returned HTTP %d", int(e))
}
func nativeHeartbeat(ctx context.Context, c *http.Client, origin, key string, policy nativePolicy) error {
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	heartbeat := map[string]any{"agent_version": version.Current(), "arch": runtime.GOARCH, "os_family": runtime.GOOS, "hostname": host, "health_hint": "ok"}
	caps := nativeCapabilities(policy)
	heartbeat["capabilities"] = caps
	for name, enabled := range caps {
		heartbeat[name] = enabled
	}
	res, err := nativeRequest(ctx, c, origin, key, "POST", "/agent/v1/heartbeat", heartbeat)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		return nativeHeartbeatHTTPError(res.StatusCode)
	}
	return nil
}

func pollNativeTask(ctx context.Context, c *http.Client, origin, key, pollID string) (*productionTask, error) {
	res, err := nativeRequest(ctx, c, origin, key, "GET", "/agent/v1/tasks/poll?wait=25&poll_id="+pollID, nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == 204 {
		return nil, nil
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("native poll returned HTTP %d", res.StatusCode)
	}
	task, err := readTaskEnvelope(res.Body)
	if err != nil {
		return nil, err
	}
	return &task, nil
}

var errNativeTaskGone = errors.New("Engine closed this task before accepting the result")

func submitNativeResult(ctx context.Context, c *http.Client, origin, key, id string, result productionResult) error {
	res, err := nativeRequest(ctx, c, origin, key, "POST", "/agent/v1/tasks/"+id+"/result", result)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusGone {
		return errNativeTaskGone
	}
	if res.StatusCode != 200 && res.StatusCode != 204 {
		return fmt.Errorf("native task result returned HTTP %d", res.StatusCode)
	}
	return nil
}

func nativeQueueOnce(ctx context.Context, c *http.Client, origin, key string, policy nativePolicy) error {
	if err := nativeHeartbeat(ctx, c, origin, key, policy); err != nil {
		return err
	}
	task, err := pollNativeTask(ctx, c, origin, key, rand.Text())
	if err != nil {
		return err
	}
	if task == nil {
		return errors.New("no native task was available for verification")
	}
	result := executeProductionTask(ctx, *task, policy)
	if err := submitNativeResult(ctx, c, origin, key, task.ID, result); err != nil {
		return err
	}
	if result.Status != "succeeded" {
		return fmt.Errorf("native task failed: %s", result.Error)
	}
	return nil
}

// During a network outage retain the result until the Engine acknowledges it.
// A lease redelivered after a restart reconciles the desired firewall policy.
func serveNativeQueue(ctx context.Context, c *http.Client, origin, key string, policy nativePolicy) error {
	return runNativeTasks(ctx, c, origin, key, policy, true)
}

func runNativeTasks(ctx context.Context, c *http.Client, origin, key string, policy nativePolicy, heartbeatInLoop bool) error {
	pollID := rand.Text()
	lastHeartbeat := time.Time{}
	var task *productionTask
	var result productionResult
	backoff := time.Second
	for ctx.Err() == nil {
		var err error
		if heartbeatInLoop && time.Since(lastHeartbeat) >= 25*time.Second {
			err = nativeHeartbeat(ctx, c, origin, key, policy)
			if err == nil {
				lastHeartbeat = time.Now()
			}
		}
		if err == nil && task == nil {
			task, err = pollNativeTask(ctx, c, origin, key, pollID)
			// Keep the nonce only across transport or decoding failures. Rotate it
			// before execution, even if sending the result subsequently fails.
			if err == nil {
				pollID = rand.Text()
			}
			if err == nil && task != nil {
				result = executeProductionTask(ctx, *task, policy)
			}
		}
		if err == nil && task != nil {
			err = submitNativeResult(ctx, c, origin, key, task.ID, result)
			if errors.Is(err, errNativeTaskGone) {
				log.Print("native agent: expired result discarded by Engine")
				err = nil
			}
			if err == nil {
				task = nil
			}
		}
		delay := time.Second
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("native agent: %v", err)
			delay = backoff
			backoff = min(2*backoff, 30*time.Second)
		} else {
			backoff = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}
