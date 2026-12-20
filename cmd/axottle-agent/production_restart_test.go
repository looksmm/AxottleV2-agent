package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeRestartSurvivesRedeliveryAndLostAck(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	pol := nativePolicy{RestartServices: []string{"warp-svc.service", "nginx.service"}, ReceiptDir: dir}
	job := productionTask{ID: "tk_test", Kind: "service.restart", Payload: json.RawMessage(`{"service":"warp-svc.service"}`)}
	id := "before"
	called := 0
	read := func(context.Context, string) (serviceIdentity, error) { return serviceIdentity{id, true}, nil }
	restart := func(context.Context, string) error { called++; id = "new"; return nil }
	for range 2 {
		r, e := restartNativeService(t.Context(), pol, job, read, restart)
		if e != nil || r.Service != "warp-svc.service" {
			t.Fatal(r, e)
		}
	}
	if called != 1 {
		t.Fatal("duplicate restart", called)
	}
	// A crash between supervisor acknowledgement and the receipt write.
	if e := persistServiceReceipt(dir, filepath.Join(dir, "task-tk_test.json"), restartRecord{Service: "warp-svc.service", Before: "before"}); e != nil {
		t.Fatal(e)
	}
	if _, e := restartNativeService(t.Context(), pol, job, read, restart); e != nil || called != 1 {
		t.Fatal(e, called)
	}
	job.Payload = json.RawMessage(`{"service":"nginx.service"}`)
	if _, e := restartNativeService(t.Context(), pol, job, read, restart); e == nil {
		t.Fatal("reused task ID for another unit")
	}
	job.ID = "another"
	if _, e := restartNativeService(t.Context(), nativePolicy{}, job, read, restart); e == nil {
		t.Fatal("unbound service restart")
	}
}
