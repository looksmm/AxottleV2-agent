package main

import (
	"context"
	"github.com/looksmm/AxottleV2-sdk/botpoll"
	"sync/atomic"
	"testing"
	"time"
)

func TestFranchisePollWake(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var cursor, reads, other atomic.Int64
	started := time.Now()
	pollAssignments(ctx, func(context.Context) ([]botpoll.Assignment, error) {
		return []botpoll.Assignment{{ID: "immediate", Cursor: cursor.Load()}, {ID: "second"}}, nil
	}, func(ctx context.Context, a botpoll.Assignment) error {
		if a.ID == "second" {
			other.Add(1)
			<-ctx.Done()
			return ctx.Err()
		}
		if !cursor.CompareAndSwap(a.Cursor, a.Cursor+1) {
			t.Error("polled with stale offset")
		}
		if reads.Add(1) == 3 {
			cancel()
		}
		return nil
	})
	if reads.Load() != 3 || other.Load() != 1 {
		t.Fatalf("reads %d, concurrent reader starts %d", reads.Load(), other.Load())
	}
	t.Logf("3 consecutive polls including lease renewal in %s", time.Since(started))
}
func TestFranchiseRetryIndependent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var limited, success atomic.Int64
	pollAssignments(ctx, func(context.Context) ([]botpoll.Assignment, error) {
		return []botpoll.Assignment{{ID: "limited"}, {ID: "fast"}}, nil
	}, func(ctx context.Context, a botpoll.Assignment) error {
		if a.ID == "limited" {
			limited.Add(1)
			return &botpoll.RetryAfter{Seconds: 10}
		}
		if success.Add(1) == 5 {
			cancel()
		}
		return nil
	})
	if limited.Load() != 1 || success.Load() != 5 {
		t.Fatal("rate limit interfered with another bot")
	}
}
