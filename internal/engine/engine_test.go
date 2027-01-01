package engine_test

import (
	"context"
	"syscall"
	"testing"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/mtu"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/nft"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/wireguard"
	"github.com/VarshaPednekar17/pathwhy/internal/engine"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// --- test doubles ------------------------------------------------------------

type fakeResolver struct{ addrs []string }

func (f fakeResolver) Lookup(context.Context, string) ([]string, error) { return f.addrs, nil }

type fakeDialer struct{ out socket.Outcome }

func (f fakeDialer) Dial(context.Context, string, time.Duration) socket.Outcome { return f.out }

// Healthy downstream collectors: a wg peer that covers the target and has
// handshook, a clean ruleset, and a clear path MTU.
type okWG struct{}

func (okWG) Dump(_ context.Context, dev string) (wireguard.State, bool, error) {
	return wireguard.State{Device: dev, Peers: []wireguard.Peer{{
		PubFingerprint: "aB3fXXX…", AllowedIPs: []string{"10.8.0.0/16"},
		LatestHandshake: 1700000000, RxBytes: 100, TxBytes: 100,
	}}}, true, nil
}

type okNFT struct{}

func (okNFT) Check(context.Context, int) nft.Result {
	return nft.Result{Stage: graph.StageResult{ID: graph.StageNFTables, Status: graph.StatusOK, Summary: "no matching drop/reject"}}
}

type okMTU struct{}

func (okMTU) Check(context.Context, string) mtu.Result {
	return mtu.Result{Stage: graph.StageResult{ID: graph.StageMTU, Status: graph.StatusOK, Summary: "large packets pass"}}
}

const (
	addr = "10.8.0.20"
	port = 5432
	uid  = 1000
)

func routeGetKey() string {
	return "ip -j route get " + addr + " ipproto tcp dport 5432 uid 1000"
}

func runEngine(t *testing.T, routeOut sys.Result, dial socket.Outcome) *graph.Report {
	t.Helper()
	u := uid
	rep, err := engine.Run(context.Background(), engine.Options{
		Target:   graph.Target{Host: addr, Port: port},
		Context:  graph.Context{UID: uid, Privileged: true},
		ProbeUID: &u,
		Exec:     sys.NewReplay(map[string]sys.Result{routeGetKey(): routeOut}),
		Dialer:   fakeDialer{dial},
		Resolver: fakeResolver{[]string{addr}},
		WGDump:   okWG{},
		NFT:      okNFT{},
		MTU:      okMTU{},
		Now:      fakeClock(),
	})
	if err != nil {
		t.Fatalf("engine.Run: %v", err)
	}
	return rep
}

// fakeClock advances 1ms per call so duration_ms is deterministic (0 or small).
func fakeClock() func() time.Time {
	base := time.Unix(1700000000, 0)
	var n int
	return func() time.Time {
		n++
		return base.Add(time.Duration(n) * time.Millisecond)
	}
}

// scoreLike mirrors lab/score: verdict+stage+code match and confidence is
// confirmed or likely. This is the exact check the lab scorer applies.
func scoreLike(t *testing.T, rep *graph.Report, verdict graph.Verdict, stage graph.Stage, code string) {
	t.Helper()
	if rep.Verdict != verdict {
		t.Errorf("verdict = %q, want %q", rep.Verdict, verdict)
	}
	if verdict == graph.VerdictOK {
		if rep.RootCause != nil {
			t.Errorf("ok verdict should have no root cause, got %+v", rep.RootCause)
		}
		return
	}
	rc := rep.RootCause
	if rc == nil {
		t.Fatalf("expected a root cause for verdict %q", verdict)
	}
	if rc.Stage != stage {
		t.Errorf("root stage = %q, want %q", rc.Stage, stage)
	}
	if rc.Code != code {
		t.Errorf("root code = %q, want %q", rc.Code, code)
	}
	if rc.Confidence != graph.ConfidenceConfirmed && rc.Confidence != graph.ConfidenceLikely {
		t.Errorf("confidence = %q, want confirmed or likely", rc.Confidence)
	}
}

// --- the Task 3 lab cases ----------------------------------------------------

// F05: ip rule sends the target to a blackhole table -> route / ROUTE_BLACKHOLE.
func TestF05_RouteBlackhole(t *testing.T) {
	rep := runEngine(t,
		sys.Result{Stdout: []byte(`[{"type":"blackhole","dst":"10.8.0.20","dev":"lo","table":"100"}]`)},
		socket.Outcome{Errno: syscall.ENETUNREACH}, // no route -> connect fails
	)
	scoreLike(t, rep, graph.VerdictBroken, graph.StageRoute, "ROUTE_BLACKHOLE")

	if stageStatus(rep, graph.StageRoute) != graph.StatusBroken {
		t.Error("route stage should be broken")
	}
	// A broken route is the root cause; every later stage is a demoted symptom we
	// do not even probe (spec §3 clean demotion).
	for _, s := range []graph.Stage{graph.StageWireGuard, graph.StageNFTables, graph.StageMTU, graph.StageTCP} {
		if stageStatus(rep, s) != graph.StatusSkipped {
			t.Errorf("%s should be skipped when route is broken, got %s", s, stageStatus(rep, s))
		}
	}
}

// F10: nothing listens -> the server RSTs -> tcp / TCP_REFUSED.
func TestF10_TCPRefused(t *testing.T) {
	rep := runEngine(t,
		sys.Result{Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)},
		socket.Outcome{Errno: syscall.ECONNREFUSED},
	)
	scoreLike(t, rep, graph.VerdictBroken, graph.StageTCP, "TCP_REFUSED")

	// The RST proves routing/tunnel/firewall/MTU all passed.
	for _, s := range []graph.Stage{graph.StageRoute, graph.StageWireGuard, graph.StageNFTables, graph.StageMTU} {
		if stageStatus(rep, s) != graph.StatusOK {
			t.Errorf("%s should be ok when the probe reached the server, got %s", s, stageStatus(rep, s))
		}
	}
}

// C05: blackhole route for an UNRELATED subnet; the target still works -> ok.
func TestC05_UnrelatedBlackhole(t *testing.T) {
	// The route lookup for the TARGET is healthy (the unrelated blackhole does
	// not match it), and the connect succeeds.
	rep := runEngine(t,
		sys.Result{Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)},
		socket.Outcome{OK: true, DurationMs: 12},
	)
	scoreLike(t, rep, graph.VerdictOK, "", "")
	for _, s := range graph.CanonicalStages {
		if st := stageStatus(rep, s); st != graph.StatusOK {
			t.Errorf("%s = %s, want ok on a clean path", s, st)
		}
	}
}

// Route ok but the probe fails without reaching the server, and the stages that
// could explain it have no collector yet -> inconclusive, never a guess.
func TestInconclusiveWhenUninspectable(t *testing.T) {
	rep := runEngine(t,
		sys.Result{Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)},
		socket.Outcome{Timeout: true, DurationMs: 5000},
	)
	if rep.Verdict != graph.VerdictInconclusive {
		t.Errorf("verdict = %q, want inconclusive", rep.Verdict)
	}
	if rep.RootCause != nil {
		t.Errorf("inconclusive must not name a root cause, got %+v", rep.RootCause)
	}
	// Every stage we CAN inspect passed; the timeout is beyond them, so the last
	// ok stage is the last one inspected (mtu).
	if rep.LastOKStage == nil || *rep.LastOKStage != graph.StageMTU {
		t.Errorf("last_ok_stage = %v, want mtu", rep.LastOKStage)
	}
}

func stageStatus(rep *graph.Report, id graph.Stage) graph.Status {
	for _, s := range rep.Stages {
		if s.ID == id {
			return s.Status
		}
	}
	return "MISSING"
}
