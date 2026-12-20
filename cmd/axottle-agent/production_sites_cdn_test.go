package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/looksmm/AxottleV2-sdk/cdnsite"
	"github.com/looksmm/AxottleV2-sdk/flowconfig"
	"github.com/looksmm/AxottleV2-sdk/selfsteal"
)

func TestCDNSiteInstallSwitchAndRollback(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	noop := func(context.Context) error { return nil }
	reject := false
	r := siteRuntime{base: filepath.Join(base, "sites"), conf: base, check: noop, reload: noop, repair: func(context.Context, string) error { return nil }, probe: func(context.Context, string, string) error {
		if reject {
			return errors.New("page differs")
		}
		return nil
	}}
	y := flowconfig.NewYandexOrigin("node", exampleSiteDomain, "edge.example.org")
	conf := r.cdnPath(y.Origin)
	read := func() string {
		b, e := os.ReadFile(conf)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	write := func(body string) {
		if err := os.WriteFile(conf, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(slug, version string) error {
		q := sampleSite(version, "")
		q.Slug, q.Files, q.CDN, q.CDNNode = slug, selfsteal.Files(slug), &y, "node"
		result, err := r.install(t.Context(), siteTask("id"+version, q), sitePolicy{q.Deployment: {Slug: slug, Domain: q.Domain}})
		if err == nil && !result.CDNSite {
			t.Fatal("missing CDN receipt")
		}
		return err
	}
	// Expand exactly the heredoc used by the SSH installer.
	cmd := exec.Command("bash", "-eu", "-c", "cat <<NGINX\n"+cdnsite.ShellTemplate()+"NGINX\n")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "origin=" + y.Origin, "edge=" + y.Address, "endpoint=" + y.Path, "cert=/etc/letsencrypt/live/" + y.Origin, "listen=listen 443 ssl; http2 on;"}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	empty := string(raw)
	legacy := strings.Replace(empty, "    location = ", "    location = / {\n        default_type text/html;\n        return 200 '<!doctype html><meta charset=\"utf-8\"><title>CDN</title><p>CDN origin is ready.</p>';\n    }\n    location = ", 1)
	if err := run("huelab", "missing"); err == nil {
		t.Fatal("created a second host")
	}
	write(legacy + "# custom\n")
	if err := run("huelab", "foreign"); err == nil || read() != legacy+"# custom\n" {
		t.Fatal("changed custom configuration")
	}
	write(empty)
	reject = true
	if err := run("huelab", "fresh"); err == nil || !strings.Contains(err.Error(), "page differs") || read() != empty {
		t.Fatal("fresh rollback", err)
	}
	write(legacy)
	reject = false
	if err := run("huelab", "first"); err != nil {
		t.Fatal(err)
	}
	first := read()
	if !strings.HasPrefix(first, strings.TrimSuffix(empty, "    location / { return 404; }\n}\n")) || !strings.Contains(first, "/huelab/current;") {
		t.Fatal("changed unrelated configuration")
	}
	if info, err := os.Stat(conf); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	r.previousSlug = "huelab"
	reject = true
	if err := run("textbench", "rollback"); err == nil || read() != first {
		t.Fatal("switch rollback", err)
	}
	reject = false
	if err := run("textbench", "success"); err != nil || read() != strings.Replace(first, "/huelab/", "/textbench/", 1) {
		t.Fatal("switch", err)
	}
	r.previousSlug = "textbench"
	if err := run("huelab", "back"); err != nil || read() != first {
		t.Fatal("switch back", err)
	}
}
