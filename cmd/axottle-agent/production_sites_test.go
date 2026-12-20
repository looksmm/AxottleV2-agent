package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/looksmm/AxottleV2-sdk/agenttasks"
)

const exampleSiteDomain = "site.example.org"

func sampleSite(version, body string) siteInstall {
	return siteInstall{Deployment: "decoy_dep_fixture", Slug: "fixture-site", Version: version, Domain: exampleSiteDomain, Web: "nginx", Keep: 2, Files: map[string]string{"index.html": body, "assets/demo.txt": "hello"}}
}
func siteTask(id string, a siteInstall) productionTask {
	b, _ := json.Marshal(a)
	return productionTask{ID: id, Kind: "decoy.install", Payload: b}
}
func testSitePolicy() sitePolicy {
	return sitePolicy{"decoy_dep_fixture": {Slug: "fixture-site", Domain: exampleSiteDomain}}
}
func TestSitePublishRollbackAndReplay(t *testing.T) {
	base, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	conf := filepath.Join(base, "conf")
	if e = os.Mkdir(conf, 0750); e != nil {
		t.Fatal(e)
	}
	no := func(context.Context) error { return nil }
	r := siteRuntime{base: filepath.Join(base, "sites"), conf: conf, check: no, reload: no, repair: func(context.Context, string) error { return nil }, probe: func(context.Context, string, string) error { return nil }}
	a := sampleSite("release1", "hi")
	p := testSitePolicy()
	if _, e = r.install(t.Context(), siteTask("id1", a), p); e != nil {
		t.Fatal(e)
	}
	raw, err := json.Marshal(agenttasks.SiteVerification{Deployment: a.Deployment, Slug: a.Slug, Version: a.Version})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := r.verify(t.Context(), raw, p)
	if err != nil || verified.Deployment != a.Deployment || verified.Version != a.Version || verified.Drift || len(verified.SHA) != 64 {
		t.Fatalf("panel verification: %+v %v", verified, err)
	}
	a.Version = "release2"
	a.Files["index.html"] = "new"
	fp := filepath.Join(conf, "axottle-decoy-domain-site-example-org.conf")
	cfg, e := os.ReadFile(fp)
	if e != nil {
		t.Fatal(e)
	}
	cfg = append(cfg, []byte("# extra managed TLS configuration\n")...)
	if e = os.WriteFile(fp, cfg, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = r.install(t.Context(), siteTask("id2", a), p); e != nil {
		t.Fatal(e)
	}
	if raw, _ := os.ReadFile(fp); string(raw) != string(cfg) {
		t.Fatal("existing TLS vhost was rewritten")
	}
	if _, e = r.install(t.Context(), siteTask("id1", sampleSite("release1", "hi")), p); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(r.base, a.Slug)
	if v, _ := loadActive(dir, "current"); v != "release2" {
		t.Fatal("stale delivery promoted", v)
	}
	r.probe = func(context.Context, string, string) error { return fmt.Errorf("wrong project served") }
	a.Version = "release3"
	if _, e = r.install(t.Context(), siteTask("id3", a), p); e == nil {
		t.Fatal("failed origin accepted")
	}
	if v, _ := loadActive(dir, "current"); v != "release2" {
		t.Fatal(v)
	}
	if v, _ := loadActive(dir, "previous"); v != "release1" {
		t.Fatal(v)
	}
	if _, err := os.Lstat(filepath.Join(dir, "versions", "release3")); !os.IsNotExist(err) {
		t.Fatalf("uncommitted release survived rollback: %v", err)
	}
	unknown := filepath.Join(dir, "versions", "manually-staged")
	if err := os.Mkdir(unknown, 0755); err != nil {
		t.Fatal(err)
	}
	r.probe = func(context.Context, string, string) error { return nil }
	if _, err := r.install(t.Context(), siteTask("id6", sampleSite("release4", "published")), p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Fatal("unrelated directory removed", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "versions", "release1")); !os.IsNotExist(err) {
		t.Fatalf("obsolete release retained: %v", err)
	}
	a.Files["../other.txt"] = "x"
	if _, e = r.install(t.Context(), siteTask("id4", a), p); e == nil {
		t.Fatal("invalid asset path accepted")
	}
	if _, e = r.install(t.Context(), siteTask("id5", sampleSite("r", "hi")), nil); e == nil {
		t.Fatal("unregistered deployment")
	}
}
func TestSiteEnvelopeSize(t *testing.T) {
	a := siteTask("id", sampleSite("release", strings.Repeat("x", 220000)))
	b, _ := json.Marshal(a)
	if _, e := readTaskEnvelope(strings.NewReader(string(b))); e != nil {
		t.Fatal(e)
	}
	a.Kind = "systemd.inspect"
	b, _ = json.Marshal(a)
	if _, e := readTaskEnvelope(strings.NewReader(string(b))); e == nil {
		t.Fatal("ordinary task size exceeded")
	}
}
func TestSiteWithLinuxNginx(t *testing.T) {
	if os.Getenv("AXOTTLE_TEST_NGINX_SANDBOX") != "1" {
		t.Skip("requires a disposable Linux filesystem and network namespace")
	}
	if raw, e := os.ReadFile("/run/axottle-site-sandbox"); e != nil || string(raw) != "isolated\n" {
		t.Fatal("sandbox marker required")
	}
	jobs := make(chan productionTask, 1)
	out := make(chan productionResult, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v1/heartbeat":
		case "/agent/v1/tasks/poll":
			json.NewEncoder(w).Encode(<-jobs)
		default:
			var result productionResult
			if e := json.NewDecoder(r.Body).Decode(&result); e != nil {
				t.Error(e)
			}
			out <- result
		}
	}))
	defer server.Close()
	run := func(task productionTask) productionResult {
		t.Helper()
		jobs <- task
		e := nativeQueueOnce(t.Context(), server.Client(), server.URL, "sample", nativePolicy{Sites: testSitePolicy()})
		if len(out) != 1 {
			t.Fatalf("missing result: %v", e)
		}
		return <-out
	}
	a := sampleSite("release1", strings.Repeat("0123456789", 22000))
	for _, pair := range []struct {
		id string
		a  siteInstall
	}{{"id1", a}, {"id2", sampleSite("release2", "second version")}, {"id1", a}} {
		if result := run(siteTask(pair.id, pair.a)); result.Status != "succeeded" {
			t.Fatal(result.Error)
		}
	}
	v := run(productionTask{ID: "verify", Kind: "decoy.verify", Payload: []byte(`{"slug":"fixture-site","deployment_id":"decoy_dep_fixture","expected_version":"release2"}`)})
	if v.Status != "succeeded" {
		t.Fatal(v.Error)
	}
	b, _ := json.Marshal(v.Result)
	var verified verifiedSite
	json.Unmarshal(b, &verified)
	if verified.Version != "release2" || verified.Drift || len(verified.Files) != 2 {
		t.Fatal(verified)
	}
	if e := siteLocalProbe(t.Context(), exampleSiteDomain, verified.SHA); e != nil {
		t.Fatal(e)
	}
}

func TestRemoveSiteReplayAndRepublish(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(base, "conf")
	if err = os.Mkdir(conf, 0750); err != nil {
		t.Fatal(err)
	}
	no := func(context.Context) error { return nil }
	r := siteRuntime{base: filepath.Join(base, "sites"), conf: conf, check: no, reload: no, probe: func(context.Context, string, string) error { return nil }, repair: func(context.Context, string) error { return nil }}
	p := testSitePolicy()
	a := sampleSite("v1", "first")
	install := siteTask("id1", a)
	if _, err = r.install(t.Context(), install, p); err != nil {
		t.Fatal(err)
	}
	rem := productionTask{ID: "revoke", Kind: "decoy.remove", Payload: []byte(`{"slug":"fixture-site","deployment_id":"decoy_dep_fixture"}`)}
	if _, err = r.remove(t.Context(), rem, p); err == nil {
		t.Fatal("unapproved removal succeeded")
	}
	binding := p[a.Deployment]
	binding.AllowRemove = true
	p[a.Deployment] = binding
	dir := filepath.Join(r.base, a.Slug)
	records := filepath.Join(dir, ".source-receipts")
	// Reconstruct the boundary after the atomic directory rename and before acknowledgements.
	result := removedSite{Slug: a.Slug, Deployment: a.Deployment, Path: filepath.Join(dir, "current"), Removed: true}
	op := removalIntent{Task: rem.ID, Version: a.Version, Result: result}
	if err = persistServiceReceipt(records, filepath.Join(records, "pending-removal"), op); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(dir, "versions"), filepath.Join(records, "detached-"+rem.ID)); err != nil {
		t.Fatal(err)
	}
	if got, err := r.remove(t.Context(), rem, p); err != nil || got != result {
		t.Fatal(got, err)
	}
	if _, err = r.install(t.Context(), install, p); err != nil {
		t.Fatal(err)
	}
	if v, err := readOptionalLink(dir, "current"); v != "" || err != nil {
		t.Fatal("stale install reactivated removed site", v, err)
	}
	a = sampleSite("v2", "second")
	if _, err = r.install(t.Context(), siteTask("id2", a), p); err != nil {
		t.Fatal(err)
	}
	if got, err := r.remove(t.Context(), rem, p); err != nil || got != result {
		t.Fatal(got, err)
	}
	if v, err := loadActive(dir, "current"); v != a.Version || err != nil {
		t.Fatal("stale removal affected new release", v, err)
	}
	rem.ID = "again"
	rem.Payload = []byte(`{"slug":"fixture-site"}`)
	if got, err := r.remove(t.Context(), rem, p); err != nil || !got.Removed || got.Deployment != "" {
		t.Fatal(got, err)
	}
	rem.ID = "absent"
	if got, err := r.remove(t.Context(), rem, p); err != nil || got.Removed {
		t.Fatal("already removed", got, err)
	}
	if _, err = os.Stat(filepath.Join(conf, "axottle-decoy-domain-site-example-org.conf")); err != nil {
		t.Fatal("existing virtual host changed", err)
	}
}

func TestTemplateSwitchPreservesTLSAndRollsBackOnProbeFailure(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := siteRuntime{base: filepath.Join(base, "sites"), conf: filepath.Join(base, "conf")}
	if err = os.Mkdir(r.conf, 0755); err != nil {
		t.Fatal(err)
	}
	r.check = func(context.Context) error { return nil }
	r.reload = r.check
	r.repair = func(context.Context, string) error { return nil }
	r.probe = func(context.Context, string, string) error { return nil }
	before := sampleSite("v1", "first")
	if _, err = r.install(t.Context(), siteTask("id1", before), testSitePolicy()); err != nil {
		t.Fatal(err)
	}
	conf := siteConfigPath(r.conf, before.Domain)
	b, _ := os.ReadFile(conf)
	b = []byte(strings.Replace(string(b), "server_name", "listen 443 ssl;\n    server_name", 1))
	if err = os.WriteFile(conf, b, 0644); err != nil {
		t.Fatal(err)
	}
	after := sampleSite("v2", "second")
	after.Slug = "devbox"
	after.Deployment = "new"
	binding := sitePolicy{"new": {Slug: after.Slug, Domain: after.Domain}}
	r.previousSlug = before.Slug
	r.probe = func(context.Context, string, string) error { return fmt.Errorf("wrong origin") }
	if _, err = r.install(t.Context(), siteTask("id2", after), binding); err == nil {
		t.Fatal("failed origin accepted")
	}
	cfg, _ := os.ReadFile(conf)
	if string(cfg) != string(b) {
		t.Fatal("original TLS vhost was not restored")
	}
	r.probe = func(context.Context, string, string) error { return nil }
	if _, err = r.install(t.Context(), siteTask("id3", after), binding); err != nil {
		t.Fatal(err)
	}
	cfg, _ = os.ReadFile(conf)
	if string(cfg) != strings.Replace(string(b), "/fixture-site/current", "/devbox/current", 1) {
		t.Fatal("unexpected template switch", string(cfg))
	}
}

func TestGuardedLocalSite(t *testing.T) {
	const guard = `table inet axottle_site_local {
 chain input {
  type filter hook input priority filter - 5; policy accept;
  iifname != "lo" tcp dport 8443 counter drop
 }
 }`
	for _, bad := range []string{"", strings.Replace(guard, "8443", "443", 1), strings.Replace(guard, "iifname", "accept iifname", 1)} {
		if _, err := guardedSiteIP("5.6.7.8", bad); err == nil {
			t.Fatal(bad)
		}
	}
	if _, err := guardedSiteIP("5.6.7.8; listen 443", guard); err == nil {
		t.Fatal("accepted non-IP")
	}
	ip, err := guardedSiteIP("5.6.7.8\n", guard)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := siteRuntime{conf: conf, tlsIP: ip, chooseIP: func() (string, error) { return "127.0.0.2", nil }}
	a := sampleSite("v1", "content")
	name, body, create, err := r.vhost(a, "/srv/app")
	if err != nil || !create || !strings.Contains(body, "listen 127.0.0.2:8080;") || !strings.Contains(body, "listen 5.6.7.8:8443 ssl;") || !strings.Contains(body, "/etc/letsencrypt/live/site.example.org/privkey.pem") || strings.Contains(body, "listen 443") {
		t.Fatal(err, body)
	}
	if err = os.WriteFile(name, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, create, err = r.vhost(a, "/srv/app"); err != nil || create {
		t.Fatal(err, create)
	}
	r.tlsIP = "1.2.3.4"
	if _, _, _, err = r.vhost(a, "/srv/app"); err == nil {
		t.Fatal("unexpected listener accepted")
	}
}
