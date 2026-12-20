package main

import (
	"strings"
	"testing"
)

func TestNativeLogsBoundAndFilter(t *testing.T) {
	var w logWindow
	w.Write([]byte(strings.Repeat("x", logTailBytes+80)))
	w.Write([]byte("\nhealthy\nAuthorization: Bearer private-token\n"))
	if !w.clipped || len(w.b) > logTailBytes || w.text() != "healthy\n[redacted]\n" {
		t.Fatal("did not preserve bounded and filtered tail")
	}
	for _, p := range []string{`{"source":"file:/etc/shadow","lines":10}`, `{"source":"docker:nginx","lines":1000}`, `{"source":"systemd:nginx.service","command":"other"}`} {
		if _, e := productionLogs(t.Context(), []byte(p)); e == nil {
			t.Fatal(p)
		}
	}
}

func TestNativeLogsHideMultilineKeyMaterial(t *testing.T) {
	var w logWindow
	w.Write([]byte("-----BEGIN PRIVATE KEY-----\nsecret-line\n-----END PRIVATE KEY-----\nhealthy"))
	if text := w.text(); strings.Contains(text, "secret") || !strings.HasSuffix(text, "healthy") {
		t.Fatal("multi-line credential was emitted")
	}
}
