package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestManagedWGOnlyControlsOwnedPolicy(t *testing.T) {
	good := "# axottle-managed-warp-native-v1\n[Interface]\nPrivateKey = synthetic\nTable = off\n[Peer]\n"
	if !managedWGConfig(good) {
		t.Fatal("managed configuration refused")
	}
	for _, other := range []string{strings.Replace(good, "Table = off", "Table = auto", 1), good + "PostUp = another-program\n", strings.Replace(good, "# axottle-managed-warp-native-v1", "", 1), strings.Replace(good, "[Interface]", "[Peer]", 1)} {
		if managedWGConfig(other) {
			t.Fatal("adopted unmanaged configuration")
		}
	}
}
func TestNativeWarpControlRequiresLocalPolicy(t *testing.T) {
	for _, p := range []nativePolicy{{}, {WarpControl: &warpControl{Backend: "cloudflare_proxy"}}} {
		for _, s := range []string{`{"accept_cli_terms":true}`, `{"backend":"native_wireguard","interface":"other"}`, `{"backend":"cloudflare_proxy","proxy_port":123}`} {
			r := executeProductionTask(t.Context(), productionTask{Kind: "warp.connect", Payload: json.RawMessage(s)}, p)
			if r.Status != "failed" {
				t.Fatal(s, r)
			}
		}
	}
}
