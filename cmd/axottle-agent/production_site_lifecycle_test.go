package main

import (
	"context"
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
	a.Deployment = "new_id"
	bindings = sitePolicy{a.Deployment: {Slug: a.Slug, Domain: a.Domain, AllowRemove: true}}
	install("reinstall")
}
