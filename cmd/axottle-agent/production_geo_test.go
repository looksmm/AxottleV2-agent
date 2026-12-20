package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/looksmm/AxottleV2-sdk/agenttasks"
)

func TestNativeGeoSyncAndVerification(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); fmt.Fprint(w, "fixture") }))
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "geo")
	url := server.URL + "/asset"
	p := &geoPolicy{Directory: dir, Sources: map[string]string{"geoip.dat": url}}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture")))
	file := geoFile{Name: "geoip.dat", URL: url, SHA: digest, Size: 7}
	task := func(kind string, f geoFile) any {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"files": []geoFile{f}})
		out, e := nativeGeo(t.Context(), productionTask{Kind: kind, Payload: raw}, p, server.Client())
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	sync := func(f geoFile) geoWrite { return task("geo.sync", f).(geoResult[geoWrite]).Files[0] }
	if r := task("geo.verify", file).(geoResult[geoCheck]); r.Files[0].Present {
		t.Fatal(r)
	}
	if r := sync(file); r.Status != "ok" || r.Bytes != 7 || r.SHA != digest || r.Time == "" {
		t.Fatal(r)
	}
	if r := sync(file); r.Status != "skipped_same_hash" || requests.Load() != 1 {
		t.Fatal(r)
	}
	if r := task("geo.verify", file).(geoResult[geoCheck]); !r.Files[0].Match {
		t.Fatal(r)
	}
	raw, err := json.Marshal(agenttasks.GeoRequest{Files: []agenttasks.GeoFile{file}})
	if err != nil {
		t.Fatal(err)
	}
	report := executeProductionTask(t.Context(), productionTask{ID: "geo-contract", Kind: agenttasks.GeoSync, Payload: raw}, nativePolicy{Geo: p})
	if report.Status != "succeeded" || report.Result.(geoResult[geoWrite]).Files[0].Status != "skipped_same_hash" {
		t.Fatalf("panel sync: %+v", report)
	}
	file.SHA = strings.Repeat("a", 64)
	if r := sync(file); r.Status != "failed" || r.Error == "" {
		t.Fatal(r)
	}
	content, e := os.ReadFile(filepath.Join(dir, file.Name))
	if e != nil || string(content) != "fixture" {
		t.Fatal(e)
	}
	file.URL = server.URL + "/other"
	if r := sync(file); r.Status != "failed" || requests.Load() != 2 {
		t.Fatal(r)
	}
	if e = os.Remove(filepath.Join(dir, file.Name)); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("../secret", filepath.Join(dir, file.Name)); e != nil {
		t.Fatal(e)
	}
	file.URL = url
	if r := sync(file); r.Status != "failed" || requests.Load() != 2 {
		t.Fatal(r)
	}
	if r := executeProductionTask(t.Context(), productionTask{Kind: "geo.verify", Payload: []byte(`{"dir":"/etc","files":[]}`)}, nativePolicy{}); r.Status != "failed" {
		t.Fatal(r)
	}
}
