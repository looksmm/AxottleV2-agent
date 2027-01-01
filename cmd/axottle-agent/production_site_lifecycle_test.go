package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/looksmm/AxottleV2-sdk/selfsteal"
)

// Requires an isolated Ubuntu container, Nginx with HTTP/2, Python, ACL
// tools and a trusted test certificate for site.example.org. No external ports.
func TestInkdownHTTPSLifecycle(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_INKDOWN_SANDBOX") != "1" {
		t.Skip("requires disposable Nginx + TLS container")
	}
	if raw, err := os.ReadFile("/run/axottle-site-sandbox"); err != nil || string(raw) != "isolated\n" {
		t.Fatal("missing sandbox marker")
	}
	ctx := t.Context()
	r := productionSiteRuntime()
	r.tlsIP = "127.0.0.1"
	r.reload = func(ctx context.Context) error { return nginxCall(ctx, "nginx", "-s", "reload") }
	a := sampleSite("v1", "")
	a.Slug = "inkdown"
	a.Files = selfsteal.Files(a.Slug)
	policy := nativePolicy{ReceiptDir: t.TempDir()}
	stored := sitePolicy{a.Deployment: {Slug: a.Slug, Domain: a.Domain}}
	if err := persistServiceReceipt(policy.ReceiptDir, filepath.Join(policy.ReceiptDir, "published-sites.json"), stored); err != nil {
		t.Fatal(err)
	}
	bindings, err := activeSiteBindings(policy)
	if err != nil {
		t.Fatal(err)
	}
	install := func(task string) {
		res, err := r.install(ctx, siteTask(task, a), bindings)
		if err != nil || !res.LocalTLS || res.Active != a.Version {
			t.Fatal(task, res, err)
		}
		t.Log(task, "HTTPS + index SHA-256 confirmed")
	}
	install("initial")
	install("rebuild")
	// Watch sends one strict, read-only task through the normal agent
	// dispatcher. Exercise real ss, Nginx workers, SNI and system trust.
	policy.nodeServices, policy.agentID = true, "local-agent"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(a.Files["index.html"])))
	inspect := func(version, expected, want string) {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"axottle_expected_agent_id": policy.agentID,
			"targets":                   []map[string]any{{"port": 8443, "protocol": "tcp"}},
			"selfsteal":                 originCheck{Deployment: a.Deployment, Domain: a.Domain, Version: version, SHA: expected},
		})
		if err != nil {
			t.Fatal(err)
		}
		task := executeProductionTask(ctx, productionTask{ID: "read_site", Kind: "listener.inspect", Payload: payload}, policy)
		var report struct {
			ReadOnly bool   `json:"read_only"`
			Origin   string `json:"selfsteal"`
			Targets  []struct {
				Free *bool `json:"free"`
			} `json:"targets"`
		}
		raw, err := json.Marshal(task.Result)
		if task.Status != "succeeded" || err != nil || json.Unmarshal(raw, &report) != nil || !report.ReadOnly || len(report.Targets) != 1 || report.Targets[0].Free == nil || *report.Targets[0].Free || report.Origin != want {
			t.Fatalf("listener.inspect wanted %s, got %s (%s/%s)", want, report.Origin, task.Status, task.Error)
		}
		t.Log("listener.inspect", report.Origin)
	}
	inspect(a.Version, hash, "ok")
	inspect(a.Version, fmt.Sprintf("%064x", 0), "drift")
	inspect("old_version", hash, "binding")
	conf := siteConfigPath(r.conf, a.Domain)
	before, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	remove := func(task string) (removedSite, error) {
		q := productionTask{ID: task, Kind: "decoy.remove", Payload: []byte(fmt.Sprintf(`{"slug":"%s","deployment_id":"%s"}`, a.Slug, a.Deployment))}
		return productionSiteRuntime().remove(ctx, q, bindings)
	}
	if _, err = remove("denied"); err == nil || err.Error() != "site removal is not enabled for this deployment on this node" {
		t.Fatal("missing denial", err)
	}
	policy.Sites = sitePolicy{a.Deployment: {Slug: a.Slug, Domain: a.Domain, AllowRemove: true}}
	bindings, err = activeSiteBindings(policy)
	if err != nil {
		t.Fatal(err)
	}
	got, err := remove("remove")
	if err != nil || !got.Removed {
		t.Fatal(got, err)
	}
	for _, name := range []string{"current", "versions"} {
		if _, err = os.Lstat(filepath.Join(r.base, a.Slug, name)); !os.IsNotExist(err) {
			t.Fatal(name, err)
		}
	}
	if after, err := os.ReadFile(conf); err != nil || string(before) != string(after) {
		t.Fatal("TLS vhost changed", err)
	}
	t.Log("removal confirmed, TLS vhost preserved")
	inspect(a.Version, hash, "binding")
	a.Deployment = "new_id"
	bindings = sitePolicy{a.Deployment: {Slug: a.Slug, Domain: a.Domain, AllowRemove: true}}
	install("reinstall")
}
