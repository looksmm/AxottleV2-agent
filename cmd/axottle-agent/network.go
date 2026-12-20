package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/looksmm/AxottleV2-sdk/networkstatus"
)

const networkFile = "/run/axottle-source-network/status.json"

func writeNetworkReport(ctx context.Context) error {
	r := networkstatus.Collect(ctx)
	if !r.Valid(time.Now()) {
		return errors.New("invalid network inventory")
	}
	f, err := os.CreateTemp(filepath.Dir(networkFile), ".status-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(r); err != nil {
		return err
	}
	if err = f.Chmod(0640); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), networkFile)
}

func sendNetworkReport(ctx context.Context, s state, last time.Time) time.Time {
	f, err := os.Open(networkFile)
	if err != nil {
		return last
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > networkstatus.MaxBytes {
		return last
	}
	var r networkstatus.Report
	d := json.NewDecoder(io.LimitReader(f, networkstatus.MaxBytes+1))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || !r.CheckedAt.After(last) || !r.Valid(time.Now()) {
		return last
	}
	if _, err = post(ctx, s.Panel, "/agent/v1/network-status", s.Key, r, http.StatusNoContent); err != nil {
		return last
	}
	return r.CheckedAt
}
