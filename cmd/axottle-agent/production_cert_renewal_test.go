package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRenewalSafeguards(t *testing.T) {
	const name = "se.example.org"
	const config = `version = 2.9.0
fullchain = /etc/letsencrypt/live/se.example.org/fullchain.pem
privkey = /etc/letsencrypt/live/se.example.org/privkey.pem
[renewalparams]
authenticator = standalone
server = https://acme-v02.api.letsencrypt.org/directory
`
	for _, method := range []string{"nginx", "standalone"} {
		v, e := parseRenewal([]byte(strings.Replace(config, "standalone", method, 1)), name)
		if e != nil || v.Method != method || v.custom {
			t.Fatal(v, e)
		}
	}
	for _, raw := range []string{strings.Replace(config, name, "other.example.org", 1), config + "authenticator = nginx\n", strings.Replace(config, "[renewalparams]", "[other]", 1), "", strings.Replace(config, "privkey.pem", "fullchain.pem", 1)} {
		if _, e := parseRenewal([]byte(raw), name); e == nil {
			t.Fatal("unsafe config accepted")
		}
	}
	for _, key := range []string{"pre_hook", "renew_hook", "post_hook", "installer", "http01_port"} {
		v, e := parseRenewal([]byte(config+key+" = manual\n"), name)
		if e != nil || !v.custom {
			t.Fatal(key)
		}
	}
	for _, m := range []bool{false, true} {
		args := strings.Join(renewalArgs(name, m), " ")
		if !strings.Contains(args, "--cert-name "+name+" ") || strings.Contains(args, "--force") || strings.Contains(args, "--installer") || m != strings.Contains(args, "reconfigure --authenticator nginx") || m == strings.Contains(args, "renew --dry-run") {
			t.Fatal(args)
		}
	}
	// Avoid a delayed renewal job exceeding the task lease. This option
	// belongs only on dry runs, never on a saved reconfiguration.
	if got := strings.Join(renewalArgs(name, false), " "); got != "renew --dry-run --no-random-sleep-on-renew --non-interactive --cert-name "+name+" --no-directory-hooks" {
		t.Fatal(got)
	}
	if strings.Contains(strings.Join(renewalArgs(name, true), " "), "--no-random-sleep-on-renew") {
		t.Fatal("scheduled renewal options must be preserved")
	}
	for _, raw := range []string{`{}`, `{"domain":"se.example.org","args":"--force"}`, `{"domain":"../example.org"}`} {
		if _, e := checkRenewal(t.Context(), nativePolicy{agentID: "test", nodeServices: true, ReceiptDir: t.TempDir()}, json.RawMessage(raw)); e == nil {
			t.Fatal("unbound task accepted")
		}
	}
}

func TestCertbotCanceledBeforeStart(t *testing.T) {
	for _, expired := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), -time.Second)
		want := context.DeadlineExceeded
		if !expired {
			cancel()
			ctx, cancel = context.WithCancel(t.Context())
			cancel()
			want = context.Canceled
		}
		err := runCertbot(ctx, renewalArgs("se.example.org", false))
		cancel()
		if !errors.Is(err, want) || strings.Contains(err.Error(), "HTTP-01") {
			t.Errorf("want %v, got %v", want, err)
		}
	}
}
