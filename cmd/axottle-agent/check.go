package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

type checkJob struct {
	ID    string `json:"id"`
	Lease string `json:"lease"`
}

type checkResult struct {
	checkJob
	Code   string `json:"code"`
	Digest string `json:"sha256,omitempty"`
}

// Only the node operator supplies this path. Check exactly the bytes identified
// by the digest, even if a publisher replaces the source file during the test.
func checkLocal(ctx context.Context, config, binary string) (string, string) {
	f, err := os.OpenFile(config, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "config_unavailable", ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "config_unavailable", ""
	}
	const limit = 8 << 20
	if info.Size() > limit {
		return "config_too_large", ""
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "config_unavailable", ""
	}
	if len(data) > limit {
		return "config_too_large", ""
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-test", "-format", "json", "-config", "stdin:")
	cmd.Dir = filepath.Dir(config)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Env = []string{"LANG=C"}
	if assets := os.Getenv("XRAY_LOCATION_ASSET"); assets != "" {
		cmd.Env = append(cmd.Env, "XRAY_LOCATION_ASSET="+assets)
	}
	// Xray's error output may contain client credentials.
	err = cmd.Run()
	if err == nil {
		return "valid", digest
	}
	if ctx.Err() != nil {
		return "timeout", digest
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return "binary_unavailable", digest
	}
	var exited *exec.ExitError
	if errors.As(err, &exited) && exited.ExitCode() == 23 {
		return "invalid", digest
	}
	return "runner_error", digest
}

func checkHeartbeat(ctx context.Context, s state, config, binary string) (int, error) {
	resp, err := send(ctx, s.Panel, "/agent/v1/heartbeat", s.Key, versionBody(), true)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 {
		return 204, nil
	}
	if resp.StatusCode != 200 {
		return resp.StatusCode, errors.New("check heartbeat rejected")
	}
	var job checkJob
	// Limit fields so responses cannot select a path, command or arguments.
	d := json.NewDecoder(io.LimitReader(resp.Body, 2048))
	d.DisallowUnknownFields()
	if err = d.Decode(&job); err != nil || len(job.ID) < 24 || len(job.ID) > 96 || len(job.Lease) < 24 || len(job.Lease) > 96 || d.Decode(new(any)) != io.EOF {
		return 200, errors.New("invalid Xray check assignment")
	}
	code, digest := checkLocal(ctx, config, binary)
	return post(ctx, s.Panel, "/agent/v1/xray-check/result", s.Key, checkResult{job, code, digest}, 204)
}
