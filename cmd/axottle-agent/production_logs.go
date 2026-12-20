package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const logTailBytes = 64 << 10

type nativeLogTail struct {
	Source    string `json:"source"`
	Lines     int    `json:"lines"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated"`
}

var logSources = []string{"systemd:ufw.service", "systemd:fail2ban.service", "systemd:crowdsec.service", "systemd:axottle-agent.service", "systemd:docker.service", "systemd:remnanode.service", "systemd:xray.service", "systemd:caddy.service", "systemd:nginx.service", "systemd:axottle-haproxy.service", "systemd:warp-svc.service", "docker:remnanode", "docker:warp", "docker:caddy", "docker:nginx"}

type logWindow struct {
	b       []byte
	clipped bool
}

func (w *logWindow) Write(p []byte) (int, error) {
	n := len(p)
	if len(w.b)+n > logTailBytes {
		w.clipped = true
		if n >= logTailBytes {
			w.b = append(w.b[:0], p[n-logTailBytes:]...)
			return n, nil
		}
		skip := len(w.b) + n - logTailBytes
		w.b = w.b[:copy(w.b, w.b[skip:])]
	}
	w.b = append(w.b, p...)
	return n, nil
}
func (w logWindow) text() string {
	raw := w.b
	if w.clipped {
		_, rest, found := bytes.Cut(raw, []byte{'\n'})
		if !found {
			return ""
		}
		raw = rest
	}
	lines := strings.Split(strings.ToValidUTF8(string(raw), "�"), "\n")
	insidePEM := false
	for i, line := range lines {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "-----begin ") {
			insidePEM = true
		}
		if insidePEM || strings.Contains(lower, "-----end ") {
			lines[i] = "[redacted]"
			if strings.Contains(lower, "-----end ") {
				insidePEM = false
			}
			continue
		}
		// A stored tail can start inside a multi-line credential. Drop opaque
		// standalone base64 lines even when the opening PEM marker was clipped.
		token := strings.TrimSpace(line)
		if len(token) >= 40 && strings.Trim(token, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-") == "" {
			lines[i] = "[redacted]"
			continue
		}
		for _, needle := range []string{"authorization:", "bearer ", "cookie:", "auth_token", "access_token", "privatekey", "private_key", "secret_key", "password=", "password:", "postgresql://", "vless://", "vmess://", "axa_", "axe_", "axm_", "-----begin "} {
			if strings.Contains(lower, needle) {
				lines[i] = "[redacted]"
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}
func productionLogs(ctx context.Context, raw json.RawMessage) (nativeLogTail, error) {
	var p struct {
		Source string
		Lines  int
	}
	p.Lines = 100
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !json.Valid(raw) || d.Decode(&p) != nil || !slices.Contains(logSources, p.Source) || p.Lines < 1 || p.Lines > 300 {
		return nativeLogTail{}, errors.New("invalid log source or line limit")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	prefix, name, _ := strings.Cut(p.Source, ":")
	var cmd *exec.Cmd
	if prefix == "systemd" {
		cmd = exec.CommandContext(ctx, "journalctl", "--no-pager", "--quiet", "--output=short-iso", "-n", strconv.Itoa(p.Lines), "-u", name)
	} else {
		cmd = exec.CommandContext(ctx, "docker", "logs", "--tail", strconv.Itoa(p.Lines), name)
	}
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	cmd.WaitDelay = time.Second
	var window logWindow
	cmd.Stdout = &window
	cmd.Stderr = &window
	if e := cmd.Run(); e != nil {
		return nativeLogTail{}, errors.New("could not read the selected log source")
	}
	return nativeLogTail{p.Source, p.Lines, window.text(), window.clipped}, nil
}
