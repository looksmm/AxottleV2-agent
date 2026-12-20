package remnabackup

import (
	"bytes"
	"strings"
	"testing"
)

func TestNodeCertificateVolume(t *testing.T) {
	for _, extra := range []string{"", "    volumes:\n      - ./geo:/geo:ro\n", "    volumes:\n      - type: bind\n        source: /geo\n        target: /data\n", "    volumes:\n      - type: bind\n        source: /etc/letsencrypt\n        target: /etc/letsencrypt\n        read_only: true\n"} {
		data := []byte("# comment\nservices:\n  remnanode:\n    image: remnawave/node:2\n" + extra + "  keep:\n    image: test:latest\n")
		next, e := nodeTLSVolume(data)
		if e != nil {
			t.Fatal(extra, e)
		}
		again, e := nodeTLSVolume(next)
		if e != nil || !bytes.Equal(again, next) || !bytes.HasSuffix(next, []byte("  keep:\n    image: test:latest\n")) {
			t.Fatal(extra, e, string(next))
		}
	}
	src := "services:\n  remnanode:\n    image: remnawave/node:2\n    volumes:\n      - /etc/letsencrypt:/etc/letsencrypt:rw\n"
	if _, e := nodeTLSVolume([]byte(src)); e == nil {
		t.Fatal("accepted writable certificate store")
	}
	bad := strings.ReplaceAll(src, "/etc/letsencrypt:/etc/letsencrypt:rw", "/foreign:/etc/letsencrypt:ro")
	if _, e := nodeTLSVolume([]byte(bad)); e == nil {
		t.Fatal("accepted conflicting mount")
	}
}
