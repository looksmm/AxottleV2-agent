package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/looksmm/AxottleV2-sdk/agenttasks"
	"github.com/looksmm/AxottleV2-sdk/availability"
	"github.com/looksmm/AxottleV2-sdk/networkstatus"
	"github.com/looksmm/AxottleV2-sdk/servicestatus"
)

// A task read from a saved plan can be checked locally without leasing from
// the production queue. Only the live node supplies the observed state.
type productionTask struct {
	ResumeInstall bool            `json:"resume_install,omitempty"`
	ID            string          `json:"id"`
	Kind          string          `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
}

type productionResult struct {
	Status     string    `json:"status"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Result     any       `json:"result,omitempty"`
	Error      string    `json:"error_message,omitempty"`
}

func replayProductionTask(ctx context.Context, input io.Reader, out io.Writer) error {
	t, err := readTaskEnvelope(input)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(executeProductionTask(ctx, t, nativePolicy{}))
}

func executeProductionTask(ctx context.Context, t productionTask, policy nativePolicy) productionResult {
	var err error
	result := productionResult{StartedAt: time.Now().UTC()}
	data := bytes.TrimSpace(t.Payload)
	if len(data) == 0 || data[0] != '{' {
		result.Status = "failed"
		result.Error = "task payload must be an object"
		result.FinishedAt = time.Now().UTC()
		return result
	}
	// Native connection-scoped tasks carry a routing envelope key. Match it
	// against the local enrollment before handing the typed payload to a worker.
	var header struct {
		Expected json.RawMessage `json:"axottle_expected_agent_id"`
	}
	if err = json.Unmarshal(data, &header); err == nil && header.Expected != nil {
		var expected string
		if json.Unmarshal(header.Expected, &expected) != nil || expected == "" || policy.agentID != expected {
			err = errors.New("task targets a different agent registration")
		} else {
			var fields map[string]json.RawMessage
			if err = json.Unmarshal(data, &fields); err == nil {
				delete(fields, "axottle_expected_agent_id")
				t.Payload, err = json.Marshal(fields)
			}
		}
	}

	if err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		result.FinishedAt = time.Now().UTC()
		return result
	}
	var releaseDetail any
	switch t.Kind {
	case "subscription.gateway.check", "subscription.gateway.install":
		result.Result, err = subscriptionGateway(ctx, policy, t.Kind, data)
	case "subscription.install", "subscription.check":
		// Check the original object too. Re-encoding the routing envelope as
		// a map above would otherwise hide duplicate fields in an install.
		result.Result, err = subscriptionDelivery(ctx, policy, t.Kind, data)
	case "security_services.detect", "capabilities.recheck", "netaddr.inventory":
		var q struct{ Reason string }
		if err = strictTask(t.Payload, &q); err == nil {
			switch t.Kind {
			case "security_services.detect":
				result.Result, err = detectSecurityServices(ctx, policy)
			case "capabilities.recheck":
				result.Result = capabilityReport(policy)
			case "netaddr.inventory":
				result.Result, err = nodeIPInventory(ctx)
			}
		}
	case "scanner_guard.status", "capabilities.provision", "abuse.log_excerpt":
		// This build cannot observe or execute these operations. Never turn
		// unsupported work into an empty or disabled success report.
		err = fmt.Errorf("operation %s is not supported by this agent", t.Kind)
	case "cert.inspect":
		result.Result, err = inspectNodeCert(ctx, policy, t.Payload)
	case "cert.renewal":
		result.Result, err = checkRenewal(ctx, policy, t.Payload)
	case "cert.issue":
		result.Result, err = issueNodeCert(ctx, policy, t.Payload)
	case "conntrack.snapshot":
		result.Result, err = nativeConntrack(ctx, t.Payload)
	case "remnanode.tls_mount":
		result.Result, err = ensureRemnaTLSMount(ctx, policy, t.Payload)
	case "remnanode.update":
		result.Result, err = updateRemnaNode(ctx, policy, t)
		releaseDetail = result.Result
	case "relay.apply", "relay.remove", "relay.inspect", "relay.site":
		if header.Expected == nil {
			err = errors.New("required relay registration missing")
		} else {
			result.Result, err = manageTCPRelay(ctx, policy, t)
		}
	case "remnanode.install":
		result.Result, err = installRemnaNode(ctx, policy, t)
	case "performance.check":
		result.Result, err = nativePerformanceCheck(ctx, t.Payload)
	case "performance.plan", "performance.apply", "performance.rollback":
		result.Result, err = kernelTuning().run(ctx, policy, t)
	case "security.apply":
		result.Result, err = nativeSecurityProfile(ctx, policy, t)
	case "security.check":
		result.Result, err = nativeSecurityCheck(ctx, policy, t.Payload)
	case "security.recover":
		if header.Expected == nil {
			err = errors.New("security recovery requires an enrollment binding")
		} else {
			result.Result, err = recoverSecurityService(ctx, policy, t, runSystemctl)
		}
	case "webserver.config":
		result.Result, err = inspectWebConfig(ctx, policy, t.Payload)
	case "smtp_policy.apply":
		result.Result, err = applySMTPPolicy(ctx, policy, t.Payload)
	case "security_services.install":
		result.Result, err = installSecurityService(ctx, policy, t.Payload)
	case "crowdsec.status":
		var args struct {
			Reason string `json:"reason"`
		}
		if err = strictTask(t.Payload, &args); err == nil {
			result.Result, err = networkstatus.InspectCrowdSec(ctx)
		}
	case "fail2ban.status":
		var args struct {
			Reason string `json:"reason"`
		}
		if err = strictTask(t.Payload, &args); err == nil {
			result.Result, err = networkstatus.InspectFail2Ban(ctx)
		}
	case "decoy.install", "decoy.remove", "decoy.verify":
		result.Result, err = nodeSiteTask(ctx, policy, t)
		if v, ok := result.Result.(verifiedSite); ok && v.Version != "" {
			releaseDetail = v
		}
	case agenttasks.GeoSync, "geo.verify":
		result.Result, err = nativeGeo(ctx, t, policy.Geo, geoHTTPClient())
	case "qos.apply", "qos.revoke":
		result.Result, err = nativeQoSAction(ctx, policy, t)
	case "qos.status":
		var args struct {
			Reason string `json:"reason"`
		}
		if err = strictTask(t.Payload, &args); err == nil {
			result.Result, err = networkstatus.InspectNativeQoS(ctx)
		}
	case "haproxy.install", "haproxy.inspect", "haproxy.apply", "haproxy.commit", "haproxy.rollback", "haproxy.drain", "haproxy.resume":
		result.Result, err = nativeHAControl(ctx, policy, t)
	case "haproxy.status":
		result.Result, err = inspectHAProxy(ctx, t.Payload)
	case "systemd.inspect":
		result.Result, err = inspectSystemd(ctx, t.Payload, policy)
	case "systemd.journal":
		result.Result, err = readSystemJournal(ctx, t.Payload, policy)
	case "systemd.action":
		result.Result, err = changeSystemd(ctx, policy, t)
	case "service.status":
		result.Result, err = productionServices(ctx, t.Payload)
	case "logs.tail":
		result.Result, err = productionLogs(ctx, t.Payload)
	case "remnawave.update", "remnawave.revert":
		result.Result, err = policy.Remnawave.Release(ctx, t.ID, t.Kind, t.Payload)
		releaseDetail = result.Result
	case "remnawave.discover", "remnawave.backup", "remnawave.verify", "remnawave.restore":
		result.Result, err = policy.Remnawave.Run(ctx, t.ID, t.Kind, t.Payload)
	case "metrics.collect_now":
		var args struct{ Reason string }
		d := json.NewDecoder(bytes.NewReader(t.Payload))
		d.DisallowUnknownFields()
		if d.Decode(&args) != nil || len(args.Reason) > 256 {
			err = errors.New("invalid metrics collection request")
		} else if policy.publishMetrics == nil {
			err = errors.New("metrics reporting is disabled for this registration")
		} else if err = policy.publishMetrics(ctx); err == nil {
			result.Result = map[string]string{"hint": "metrics sent"}
		}
	case "service.restart":
		var request struct {
			Service string
			Reason  string
		}
		if policy.nodeServices && strictTask(t.Payload, &request) == nil && request.Service == "ufw.service" {
			result.Result, err = reloadActiveUFW(ctx, policy, t)
		} else {
			result.Result, err = restartNativeService(ctx, policy, t, serviceInstance, issueRestart)
		}
	case "availability.check":
		var q availability.Request
		if !policy.nodeServices {
			err = errors.New("managed node required")
		} else if err = strictTask(t.Payload, &q); err == nil {
			result.Result, err = q.Execute(ctx)
		}
	case "listener.inspect":
		result.Result, err = networkstatus.InspectNativeListeners(ctx, t.Payload)
	case "warp.recovery.set":
		result.Result, err = policy.warpRecovery.configure(ctx, t.Payload)
	case "warp.install", "warp.connect", "warp.disconnect":
		if w := policy.warpRecovery; w != nil {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.failed = ""
			w.verifiedPID = 0
		}
		if t.Kind == "warp.install" {
			result.Result, err = installNativeWarp(ctx, policy.WarpControl, t.Payload)
		} else {
			result.Result, err = controlNativeWarp(ctx, policy.WarpControl, t)
		}
	case "warp.status":
		var report warpReport
		report, err = productionWarp(ctx, t.Payload)
		if err == nil {
			policy.warpRecovery.report(ctx, &report)
		}
		result.Result = report
	case "fail2ban.preview", "fail2ban.ban_ip", "fail2ban.unban_ip", "fail2ban.set_jail_param", "fail2ban.service_action", "crowdsec.preview", "crowdsec.service_action", "ufw.delete_rule", "ufw.set_policy", "ufw.service_action":
		result.Result, err = nodeSecurityAction(ctx, policy, t)
	case "ufw.preview", "ufw.apply_rule":
		if policy.nodeServices && !policy.CascadeFirewall.matches(t.Payload) {
			result.Result, err = nodeSecurityAction(ctx, policy, t)
		} else {
			result.Result, err = nativeCascadeRule(ctx, t, policy)
		}
	case "ufw.management.inspect", "ufw.management.apply":
		result.Result, err = managePorts(ctx, policy, t, header.Expected != nil)
	case "ufw.bootstrap":
		result.Result, err = bootstrapUFW(ctx, policy, t)
	case "ufw.status":
		var p struct{ Reason string }
		dec := json.NewDecoder(bytes.NewReader(t.Payload))
		dec.DisallowUnknownFields()
		if dec.Decode(&p) != nil {
			err = errors.New("invalid ufw.status payload")
		} else {
			result.Result, err = networkstatus.InspectNativeUFW(ctx)
		}
	case "egress_guard.status":
		result.Result, err = networkstatus.NativeGuardStatus(ctx, t.Payload)
	case "egress_guard.apply":
		if policy.ManagedEgressNode == "" {
			err = errors.New("egress changes are disabled for this registration")
		} else {
			result.Result, err = networkstatus.ApplyNativeGuard(ctx, policy.ManagedEgressNode, t.Payload)
			// Only a validated, node-bound policy reaches the missing-binary error.
			if errors.Is(err, networkstatus.ErrNftMissing) && policy.manageNodePackages {
				if err = nodePackageSupport(); err == nil {
					_, _, err = systemPackages().ensure(ctx, "nftables")
				}
				if err == nil {
					result.Result, err = networkstatus.ApplyNativeGuard(ctx, policy.ManagedEgressNode, t.Payload)
				}
			}
		}
	default:
		err = fmt.Errorf("задание %q не поддерживается этой версией агента", t.Kind)
	}
	result.FinishedAt = time.Now().UTC()
	if err != nil {
		result.Result = releaseDetail
		result.Status = "failed"
		result.Error = err.Error()
	} else {
		result.Status = "succeeded"
	}
	return result
}

type productionService struct {
	servicestatus.Service
	Detail string `json:"detail,omitempty"`
}

var defaultProductionServices = []string{"axottle-agent.service", "docker.service", "docker:remnanode", "remnanode.service", "caddy.service", "nginx.service", "axottle-haproxy.service", "docker:caddy", "docker:nginx", "warp-svc.service", "wg-quick@warp.service", "axottle-psiphon.service", "docker:warp", "fail2ban.service", "crowdsec.service", "ufw.service", "firewalld.service"}

type productionServiceList struct {
	Services []productionService `json:"services"`
}

func productionServices(ctx context.Context, raw json.RawMessage) (productionServiceList, error) {
	var p struct {
		Services []string
		Reason   string
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || len(p.Services) > 64 {
		return productionServiceList{}, errors.New("invalid service.status payload")
	}
	if len(p.Services) == 0 {
		p.Services = defaultProductionServices
	}
	units := []string{}
	for _, name := range p.Services {
		if container, ok := strings.CutPrefix(name, "docker:"); ok {
			if !slices.Contains(units, "docker.service") {
				units = append(units, "docker.service")
			}
			if !slices.Contains(servicestatus.Containers, container) {
				return productionServiceList{}, errors.New("unsupported container name")
			}
			continue
		}
		unit := name
		if name == "remnanode" || name == "xray" {
			unit += ".service"
		}
		if !slices.Contains(servicestatus.Units, unit) && unit != "axottle-psiphon.service" {
			return productionServiceList{}, errors.New("unsupported service name")
		}
		if !slices.Contains(units, unit) {
			units = append(units, unit)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	states := map[string]productionService{}
	if len(units) > 0 {
		args := append([]string{"show", "--no-pager", "--property=Id,ActiveState,SubState,LoadState,UnitFileState", "--"}, units...)
		cmd := exec.CommandContext(ctx, "systemctl", args...)
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
		raw, _ := cmd.Output() // systemctl may still supply records for missing units on non-zero exit.
		states = systemdStatuses(raw)
	}
	r := make([]productionService, 0, len(p.Services))
	for _, name := range p.Services {
		if ctx.Err() != nil {
			return productionServiceList{}, errors.New("service inspection timed out")
		}
		if strings.HasPrefix(name, "docker:") {
			if states["docker.service"].State == "absent" {
				_, sockErr := os.Stat("/var/run/docker.sock")
				_, binErr := exec.LookPath("dockerd")
				if errors.Is(sockErr, os.ErrNotExist) && errors.Is(binErr, exec.ErrNotFound) {
					r = append(r, productionService{Service: servicestatus.Service{Name: name, State: "absent"}, Detail: "local Docker is not installed"})
					continue
				}
			}
			r = append(r, productionContainer(ctx, client, name))
			continue
		}
		r = append(r, productionUnit(ctx, name, states))
	}
	return productionServiceList{r}, nil
}

func productionUnit(ctx context.Context, name string, states map[string]productionService) productionService {
	unit := name
	if !strings.HasSuffix(unit, ".service") {
		unit += ".service"
	}
	s, ok := states[unit]
	if !ok {
		return productionService{Service: servicestatus.Service{Name: name, State: "unknown"}, Detail: "systemctl unavailable"}
	}
	s.Name = name
	if unit == "ufw.service" && s.State != "absent" {
		raw, ok := nodeStatusCommand(ctx, "/usr/sbin/ufw", "status")
		line, _, _ := strings.Cut(strings.TrimSpace(raw), "\n")
		s.State, s.SubState = "unknown", ""
		if ok && (line == "Status: active" || line == "Status: inactive") {
			s.State = strings.TrimPrefix(line, "Status: ")
		}
	}
	if name == "warp-svc.service" && s.State == "active" {
		wctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(wctx, "warp-cli", "status")
		cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
		s.Detail = strings.TrimSpace(s.Detail + " warp=unknown")
		if raw, err := cmd.Output(); err == nil {
			for _, l := range strings.Split(string(raw), "\n") {
				v, ok := strings.CutPrefix(strings.TrimSpace(l), "Status update: ")
				if ok && slices.Contains([]string{"Connected", "Disconnected", "Connecting", "Disconnecting"}, v) {
					s.SubState = v
					s.Detail = strings.TrimSuffix(s.Detail, "warp=unknown") + "warp=" + v
					break
				}
			}
		}
	}
	return s
}

func productionContainer(ctx context.Context, client *http.Client, name string) productionService {
	s := productionService{Service: servicestatus.Service{Name: name, State: "unknown"}}
	// The caller matched the name against the local service allowlist. Do not
	// return the container's environment, labels, mounts or command line.
	req, err := http.NewRequestWithContext(ctx, "GET", "http://docker/containers/"+strings.TrimPrefix(name, "docker:")+"/json", nil)
	if err != nil {
		return s
	}
	resp, err := client.Do(req)
	if err != nil {
		s.Detail = "docker unavailable"
		return s
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		s.State = "absent"
		s.Detail = "container not present"
		return s
	}
	if resp.StatusCode != 200 {
		return s
	}
	var c struct {
		State      struct{ Status string }
		HostConfig struct {
			CapAdd     []string
			Privileged bool
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(raw) > 2<<20 || json.Unmarshal(raw, &c) != nil {
		return s
	}
	switch c.State.Status {
	case "running":
		s.State = "active"
	case "restarting":
		s.State = "activating"
	case "dead":
		s.State = "failed"
	case "created", "paused", "exited":
		s.State = "inactive"
	default:
		return s
	}
	s.SubState = c.State.Status
	if name == "docker:remnanode" {
		for i, name := range c.HostConfig.CapAdd {
			c.HostConfig.CapAdd[i] = strings.TrimPrefix(name, "CAP_")
		}
		netAdmin := c.HostConfig.Privileged || slices.Contains(c.HostConfig.CapAdd, "ALL") || slices.Contains(c.HostConfig.CapAdd, "NET_ADMIN")
		s.Detail = "cap_net_admin=false"
		if netAdmin {
			s.Detail = "cap_net_admin=true"
		}
		if len(c.HostConfig.CapAdd) > 0 {
			s.Detail += " cap_add=" + strings.Join(c.HostConfig.CapAdd, ",")
		}
	}
	return s
}
