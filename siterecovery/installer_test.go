package siterecovery

import (
	"strings"
	"testing"
)

func TestSiteRecoveryIsIndependentOfAgentInstallation(t *testing.T) {
	script := Script()
	if !strings.Contains(script, "axottle-site-recovery.timer") || strings.Contains(script, "axottle-agent-releases") || strings.Contains(script, "axottle-agent.service") {
		t.Fatal("unexpected installation dependency")
	}
}
