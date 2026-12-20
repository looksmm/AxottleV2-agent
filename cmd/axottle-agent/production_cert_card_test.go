package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPanelDomainCertificateRequests(t *testing.T) {
	const request = `{"path":"/etc/letsencrypt/live/card-fixture.example/fullchain.pem","domain":"card-fixture.example","expected_server_name":"card-fixture.example","key_path":"/etc/letsencrypt/live/card-fixture.example/privkey.pem","node_domain_id":"domain_fixture_123"}`
	var issue certRequest
	if e := strictTask([]byte(request), &issue); e != nil {
		t.Fatal(e)
	}
	if e := issue.checkBinding(); e != nil {
		t.Fatal(e)
	}
	report, e := inspectNodeCert(t.Context(), nativePolicy{nodeServices: true}, []byte(request))
	if e != nil || report.(map[string]any)["present"] != false {
		t.Fatal(report, e)
	}
	for _, bad := range []string{strings.Replace(request, "/privkey.pem", "/else.pem", 1), strings.Replace(request, "/fullchain.pem", "/../fullchain.pem", 1), strings.Replace(request, `"domain":"card-fixture.example"`, `"domain":"else.example"`, 1)} {
		var q certRequest
		if e := json.Unmarshal([]byte(bad), &q); e != nil || q.checkBinding() == nil {
			t.Fatal("accepted inconsistent domain binding")
		}
	}
}

func TestCertbotMessageUsesOnlyFailureClass(t *testing.T) {
	for _, s := range []string{"Invalid response from http://secret.example/private", "DNS problem: NXDOMAIN secret", "unrecognized secret"} {
		message := certbotFailure([]byte(s))
		if strings.Contains(message, "secret") || message == "" {
			t.Fatal(message)
		}
	}
}
