package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/networkstatus"
)

var errListenerIdentity = errors.New("listener enrollment rejected")

func runListenerWorker(ctx context.Context) error {
	origin, err := panelOrigin(os.Getenv("AXE_URL"))
	if err != nil {
		return err
	}
	raw, err := privateNativeFile("/var/lib/axottle-agent/state.json")
	if err != nil {
		return err
	}
	var s nativeEnrollment
	if json.Unmarshal(raw, &s) != nil {
		return errors.New("invalid enrolled node")
	}
	if s.AgentID == "" {
		var old struct{ ID string }
		if json.Unmarshal(raw, &old) == nil {
			s.AgentID = old.ID
		}
	}
	if !nativeTaskID.MatchString(s.AgentID) || !nativeTaskID.MatchString(s.NodeID) || (len(s.Token) < 12 || len(s.Token) > 256 || strings.ContainsAny(s.Token, " \r\n\t")) || s.SourcePanel != "" && s.SourcePanel != origin {
		return errors.New("invalid enrolled node")
	}
	client, err := nativePanelClient(30 * time.Second)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	for ctx.Err() == nil {
		err = listenerWorkerOnce(ctx, client, origin, s)
		if errors.Is(err, errListenerIdentity) {
			return err
		}
		if err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
		}
	}
	return ctx.Err()
}
func listenerWorkerOnce(ctx context.Context, c *http.Client, origin string, s nativeEnrollment) error {
	path := "/agent-policy/v1/listener-worker/" + s.AgentID
	res, e := nativeRequest(ctx, c, origin, s.Token, "GET", path, nil)
	if e != nil {
		return e
	}
	if res.StatusCode == 204 {
		res.Body.Close()
		return nil
	}
	if res.StatusCode == 401 || res.StatusCode == 403 {
		res.Body.Close()
		return errListenerIdentity
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return errors.New("listener poll unavailable")
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	res.Body.Close()
	var lease struct {
		ID  string
		Job productionTask
	}
	if e != nil || len(raw) > 65536 || json.Unmarshal(raw, &lease) != nil || len(lease.ID) != 32 || lease.Job.Kind != "listener.inspect" || !nativeTaskID.MatchString(lease.Job.ID) {
		return errors.New("invalid listener lease")
	}
	var p map[string]json.RawMessage
	if json.Unmarshal(lease.Job.Payload, &p) != nil {
		return errors.New("invalid listener payload")
	}
	if v, ok := p["axottle_expected_agent_id"]; ok {
		var wanted string
		if json.Unmarshal(v, &wanted) != nil || wanted != s.AgentID {
			return errors.New("different listener enrollment")
		}
		delete(p, "axottle_expected_agent_id")
	}
	payload, _ := json.Marshal(p)
	result := productionResult{StartedAt: time.Now().UTC()}
	result.Result, e = networkstatus.InspectNativeListeners(ctx, payload)
	// Let the original Agent handle unsupported requests or a failed inventory.
	submitted := false
	if e == nil {
		result.Status = "succeeded"
		result.FinishedAt = time.Now().UTC()
		submitted = submitNativeResult(ctx, c, origin, s.Token, lease.Job.ID, result) == nil
	}
	ack, e := nativeRequest(ctx, c, origin, s.Token, "POST", path, map[string]any{"id": lease.ID, "submitted": submitted})
	if e != nil {
		return e
	}
	defer ack.Body.Close()
	if ack.StatusCode != 204 {
		return errors.New("listener receipt not acknowledged")
	}
	return nil
}
