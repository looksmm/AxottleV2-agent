package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/looksmm/AxottleV2-sdk/botpoll"
)

// Fetch fresh leases before each long poll. No bot keys in tasks, agent files or logs.
func runFranchises(ctx context.Context, c *http.Client, origin, key string) {
	var b [20]byte
	rand.Read(b[:])
	session := hex.EncodeToString(b[:])
	rpc := func(ctx context.Context, path string, v botpoll.Request, dst any) error {
		res, e := nativeRequest(ctx, c, origin, key, "POST", "/agent/v1/franchises/"+path, v)
		if e != nil {
			return e
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nativeHeartbeatHTTPError(res.StatusCode)
		}
		if dst == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 512))
			return nil
		}
		return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(dst)
	}
	pollAssignments(ctx, func(ctx context.Context) ([]botpoll.Assignment, error) {
		var list []botpoll.Assignment
		err := rpc(ctx, "lease", botpoll.Request{Session: session}, &list)
		return list, err
	}, func(ctx context.Context, a botpoll.Assignment) error {
		return botpoll.Poll(ctx, a, session, func(ctx context.Context, r botpoll.Request) error { return rpc(ctx, "event", r, nil) })
	})
}

// Re-read the committed cursor on completion, including after an empty long
// poll. The periodic refresh discovers new bots. A single coordinator handles
// both paths so a lease fetched during a poll cannot start a second reader.
func pollAssignments(ctx context.Context, lease func(context.Context) ([]botpoll.Assignment, error), poll func(context.Context, botpoll.Assignment) error) {
	type result struct {
		id  string
		err error
	}
	finished := make(chan result)
	active := map[string]bool{}
	retry := map[string]time.Time{}
	var workers sync.WaitGroup
	defer workers.Wait()
	clock := time.NewTimer(0)
	defer clock.Stop()
	var next time.Time
	reset := func(wait time.Duration) { next = time.Now().Add(wait); clock.Reset(wait) }
	deferUntil := time.Time{}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case r := <-finished:
			delete(active, r.id)
			if r.err != nil {
				delay := 2 * time.Second
				var limit *botpoll.RetryAfter
				if errors.As(r.err, &limit) && limit.Seconds > 2 {
					delay = time.Duration(limit.Seconds) * time.Second
				}
				retry[r.id] = time.Now().Add(delay)
				continue
			}
			// Coalesce bursts across bots without waiting for the discovery timer.
			if time.Until(next) > 40*time.Millisecond && time.Now().After(deferUntil) {
				reset(40 * time.Millisecond)
			}
		case <-clock.C:
			list, err := lease(ctx)
			if err != nil {
				deferUntil = time.Now().Add(2 * time.Second)
				reset(2 * time.Second)
				continue
			}
			for id, until := range retry {
				if time.Now().After(until) {
					delete(retry, id)
				}
			}
			for _, a := range list {
				if active[a.ID] || time.Now().Before(retry[a.ID]) {
					continue
				}
				active[a.ID] = true
				workers.Go(func() {
					child, cancel := context.WithTimeout(ctx, 22*time.Second)
					err := poll(child, a)
					cancel()
					select {
					case finished <- result{a.ID, err}:
					case <-ctx.Done():
					}
				})
			}
			if len(list) == 0 {
				reset(25 * time.Second)
			} else {
				reset(2 * time.Second)
			}
		}
	}
}
