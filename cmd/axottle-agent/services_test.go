package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/looksmm/AxottleV2-sdk/servicestatus"
)

func TestServiceInventorySeparatesUnavailableAndAbsent(t *testing.T) {
	units := systemdStatuses([]byte("Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\nId=xray.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"))
	if units["nginx.service"].SubState != "running" || units["xray.service"].State != "absent" {
		t.Fatal(units)
	}
	// Use a short socket pathname also on macOS, where the normal test path can exceed sun_path.
	dir, err := os.MkdirTemp("/tmp", "axo-services-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	if _, err := containerStates(t.Context(), socket); err == nil {
		t.Fatal("Docker loss reported as empty inventory")
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/containers/json?all=1" {
			t.Error("unexpected Docker request")
		}
		_, _ = w.Write([]byte(`[{"Names":["/remnanode"],"State":"running","Labels":{"private":"unused"}}]`))
	})}
	go server.Serve(l)
	defer server.Shutdown(context.Background())
	states, err := containerStates(t.Context(), socket)
	if err != nil || states["remnanode"] != "running" {
		t.Fatal(states, err)
	}
	now := time.Now()
	r := servicestatus.Report{CheckedAt: now, Services: []servicestatus.Service{{Name: "arbitrary.service", State: "active"}}}
	if r.Valid(now) {
		t.Fatal("unknown unit accepted")
	}
}
