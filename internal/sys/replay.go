package sys

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// ReplayExec is an Exec that returns recorded output for known command lines and
// fails loudly for anything it was not given. It is the backbone of the
// collector replay tests: no live `ip`/`getent`/`nft` is ever run.
//
// It is in the non-test package (not _test.go) so every collector's tests, and
// future lab-capture tooling, can share one implementation.
type ReplayExec struct {
	// Responses maps a Key(name, args...) to the recorded Result.
	Responses map[string]Result
	// Calls records, in order, every Key seen (for assertions).
	Calls []string
}

// NewReplay builds a ReplayExec from a key→Result map.
func NewReplay(responses map[string]Result) *ReplayExec {
	return &ReplayExec{Responses: responses}
}

// Run returns the recorded Result for the command, or an error naming the
// missing key and the keys that were available (so test failures are obvious).
func (r *ReplayExec) Run(_ context.Context, name string, args ...string) (Result, error) {
	k := Key(name, args...)
	r.Calls = append(r.Calls, k)
	res, ok := r.Responses[k]
	if !ok {
		return Result{}, fmt.Errorf("replay: no recorded output for %q; have: [%s]", k, strings.Join(r.knownKeys(), "; "))
	}
	return res, nil
}

func (r *ReplayExec) knownKeys() []string {
	keys := make([]string, 0, len(r.Responses))
	for k := range r.Responses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
