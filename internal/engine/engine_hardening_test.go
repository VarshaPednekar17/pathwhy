package engine_test

import (
	"context"
	"syscall"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/engine"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// runBare runs the engine with NO downstream collectors and an Exec that has no
// recorded commands, so every external call fails — the unprivileged / missing-
// tool case. It must never crash.
func runBare(t *testing.T, dial socket.Outcome) *graph.Report {
	t.Helper()
	u := uid
	rep, err := engine.Run(context.Background(), engine.Options{
		Target:   graph.Target{Host: addr, Port: port},
		Context:  graph.Context{UID: uid},
		ProbeUID: &u,
		Exec:     sys.NewReplay(map[string]sys.Result{}), // nothing recorded: ip fails
		Dialer:   fakeDialer{dial},
		Resolver: fakeResolver{[]string{addr}},
		// WGDump / NFT / MTU deliberately nil.
		Now: fakeClock(),
	})
	if err != nil {
		t.Fatalf("engine.Run returned an error (should be a verdict, not a crash): %v", err)
	}
	return rep
}

// A route we could not read is `unknown`, never a false `ok`, and a probe that
// does not reach the server leaves the verdict inconclusive — never a guess.
func TestMissingIPRouteIsUnknownNotOK(t *testing.T) {
	rep := runBare(t, socket.Outcome{Timeout: true, DurationMs: 5000})
	if got := stageStatus(rep, graph.StageRoute); got != graph.StatusUnknown {
		t.Errorf("route with no `ip` should be unknown, got %s", got)
	}
	if rep.Verdict != graph.VerdictInconclusive {
		t.Errorf("verdict = %q, want inconclusive", rep.Verdict)
	}
	if rep.RootCause != nil {
		t.Errorf("inconclusive must name no root cause, got %+v", rep.RootCause)
	}
}

// Even with the route unreadable, a refusal is self-proving: the SYN reached the
// server, so TCP_REFUSED stays confirmed AND carries evidence.
func TestRefusalConfirmedDespiteUnknownRoute(t *testing.T) {
	rep := runBare(t, socket.Outcome{Errno: syscall.ECONNREFUSED})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageTCP, "TCP_REFUSED")
	if rep.RootCause.Confidence != graph.ConfidenceConfirmed {
		t.Errorf("confidence = %q, want confirmed", rep.RootCause.Confidence)
	}
	assertConfirmedHaveEvidence(t, rep)
}

// A successful connect means the path works even when nothing else is readable.
func TestBareSuccessfulConnectIsOK(t *testing.T) {
	rep := runBare(t, socket.Outcome{OK: true, DurationMs: 7})
	if rep.Verdict != graph.VerdictOK {
		t.Errorf("verdict = %q, want ok (the probe succeeded)", rep.Verdict)
	}
}

// The core invariant: no `confirmed` finding may lack evidence (spec §3).
func assertConfirmedHaveEvidence(t *testing.T, rep *graph.Report) {
	t.Helper()
	check := func(f *graph.Finding) {
		if f == nil {
			return
		}
		if f.Confidence == graph.ConfidenceConfirmed && len(f.Evidence) == 0 {
			t.Errorf("confirmed finding %s/%s has no evidence", f.Stage, f.Code)
		}
	}
	check(rep.RootCause)
	for i := range rep.Secondary {
		check(&rep.Secondary[i])
	}
}

// Sweep the representative broken outcomes and assert the invariant holds.
func TestNoConfirmedFindingLacksEvidence(t *testing.T) {
	reports := []*graph.Report{
		runEngine(t, sys.Result{Stdout: []byte(`[{"type":"blackhole","dst":"10.8.0.20","dev":"lo","table":"100"}]`)}, socket.Outcome{Errno: syscall.ENETUNREACH}),
		runEngine(t, sys.Result{Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)}, socket.Outcome{Errno: syscall.ECONNREFUSED}),
		runBare(t, socket.Outcome{Errno: syscall.ECONNREFUSED}),
	}
	for i, rep := range reports {
		t.Run(string(rune('a'+i)), func(t *testing.T) { assertConfirmedHaveEvidence(t, rep) })
	}
}
