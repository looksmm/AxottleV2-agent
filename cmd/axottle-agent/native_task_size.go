package main

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/looksmm/AxottleV2-sdk/agenttasks"
)

// Static sites carry their bundle inline. Other stable tasks keep the smaller bound.
func readTaskEnvelope(in io.Reader) (productionTask, error) {
	var t productionTask
	raw, err := io.ReadAll(io.LimitReader(in, agenttasks.MaxEnvelope+1))
	if err != nil || len(raw) > agenttasks.MaxEnvelope {
		return t, errors.New("oversized or incomplete task")
	}
	if json.Unmarshal(raw, &t) != nil || !nativeTaskID.MatchString(t.ID) || len(t.Payload) == 0 {
		return productionTask{}, errors.New("invalid task envelope")
	}
	if len(raw) > agenttasks.EnvelopeLimit(t.Kind) {
		return productionTask{}, errors.New("task exceeds agent envelope limit")
	}
	return t, nil
}
