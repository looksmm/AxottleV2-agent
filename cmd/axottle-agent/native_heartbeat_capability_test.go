package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNativeHeartbeatReflectsLocalCapabilities(t *testing.T) {
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/v1/heartbeat" {
			t.Error(r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	for _, p := range []nativePolicy{{}, {WarpControl: &warpControl{Backend: "cloudflare_proxy", AllowInstall: true}, SystemdActions: map[string][]string{"nginx.service": {"reload"}}, Geo: &geoPolicy{Sources: map[string]string{"geoip.dat": "https://assets.example.org/geoip.dat"}}}} {
		if err := nativeHeartbeat(t.Context(), server.Client(), server.URL, "sample", p); err != nil {
			t.Fatal(err)
		}
		if body["can_manage_systemd"] != (p.SystemdActions != nil) || body["can_sync_geo_assets"] != (p.Geo != nil) || body["can_manage_haproxy"] != false || body["can_manage_psiphon"] != (p.WarpControl != nil && p.WarpControl.AllowInstall) {
			t.Fatal(body)
		}
	}
}
