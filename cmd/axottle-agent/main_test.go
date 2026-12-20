package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestStateRetryAndPanelBinding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := prepareState(path, "https://panel.example", "first")
	if err != nil {
		t.Fatal(err)
	}
	again, err := prepareState(path, s.Panel, "first")
	if err != nil || again != s {
		t.Fatal("retry must retain its agent key")
	}
	if _, err := prepareState(path, "https://other.example", "first"); err == nil {
		t.Fatal("rebound to another panel")
	}
	if _, err := prepareState(path, s.Panel, "second"); err == nil {
		t.Fatal("rebound to another invitation")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(path); err == nil {
		t.Fatal("accepted readable state")
	}
}

func TestAgentOrigin(t *testing.T) {
	for _, value := range []string{"http://example.org", "https://user@panel.example", "https://panel.example/path", "https://panel.example/?key=s", "https://panel.example/#x"} {
		if _, err := panelOrigin(value); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
	for _, value := range []string{"https://panel.example", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if _, err := panelOrigin(value); err != nil {
			t.Error(err)
		}
	}
}

func TestHeartbeatRequiresAgentResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("login page")) }))
	defer srv.Close()
	if code, err := heartbeat(t.Context(), state{Panel: srv.URL, Key: "agent_fixture"}); code != 200 || err == nil {
		t.Fatal("a generic web page was treated as a heartbeat")
	}
}
