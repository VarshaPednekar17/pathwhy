package engine_test

import (
	"context"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/mtu"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/nft"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/wireguard"
	"github.com/VarshaPednekar17/pathwhy/internal/engine"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// --- stubs that return a chosen state/result -------------------------------

type stubWG struct{ st wireguard.State }

func (s stubWG) Dump(_ context.Context, _ string) (wireguard.State, bool, error) {
	return s.st, true, nil
}

type stubNFT struct{ res nft.Result }

func (s stubNFT) Check(context.Context, int) nft.Result { return s.res }

type stubMTU struct{ res mtu.Result }

func (s stubMTU) Check(context.Context, string) mtu.Result { return s.res }

// stubTrace is a fake nft TraceConfirmer: it returns a fixed verdict so the
// confidence upgrade is tested without root or a live nft trace.
type stubTrace struct {
	verdict  string
	captured bool
	sawFlow  *nft.Flow
}

func (s *stubTrace) Confirm(_ context.Context, flow nft.Flow) (string, bool) {
	s.sawFlow = &flow
	return s.verdict, s.captured
}

func runPath(t *testing.T, wg wireguard.Dumper, n nft.Checker, m mtu.Checker, dial socket.Outcome) *graph.Report {
	t.Helper()
	u := uid
	rep, err := engine.Run(context.Background(), engine.Options{
		Target:   graph.Target{Host: addr, Port: port},
		Context:  graph.Context{UID: uid, Privileged: true},
		ProbeUID: &u,
		Exec: sys.NewReplay(map[string]sys.Result{
			routeGetKey(): {Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)},
		}),
		Dialer:   fakeDialer{dial},
		Resolver: fakeResolver{[]string{addr}},
		WGDump:   wg,
		NFT:      n,
		MTU:      m,
		Now:      fakeClock(),
	})
	if err != nil {
		t.Fatalf("engine.Run: %v", err)
	}
	return rep
}

func assertSkipped(t *testing.T, rep *graph.Report, stages ...graph.Stage) {
	t.Helper()
	for _, s := range stages {
		if stageStatus(rep, s) != graph.StatusSkipped {
			t.Errorf("%s should be skipped, got %s", s, stageStatus(rep, s))
		}
	}
}

func nftDrop() nft.Result {
	return nft.Result{
		Stage:   graph.StageResult{ID: graph.StageNFTables, Status: graph.StatusBroken, Summary: "drop rule matches"},
		Finding: &graph.Finding{Stage: graph.StageNFTables, Code: "NFT_DROP", Confidence: graph.ConfidenceLikely, Summary: "drop rule matches"},
	}
}

func mtuBlackhole() mtu.Result {
	return mtu.Result{
		Stage:   graph.StageResult{ID: graph.StageMTU, Status: graph.StatusBroken, Summary: "pmtu blackhole"},
		Finding: &graph.Finding{Stage: graph.StageMTU, Code: "PMTU_BLACKHOLE", Confidence: graph.ConfidenceConfirmed, Summary: "pmtu blackhole"},
	}
}

// F06: the wg peer does not cover the target -> wireguard root cause, downstream
// demoted (and not even probed).
func TestF06_Engine(t *testing.T) {
	wg := stubWG{wireguard.State{Device: "wg0", Peers: []wireguard.Peer{
		{PubFingerprint: "aB3f…", AllowedIPs: []string{"10.9.0.0/24"}, LatestHandshake: 1700000000}, // not 10.8.x
	}}}
	rep := runPath(t, wg, okNFT{}, okMTU{}, socket.Outcome{Timeout: true})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageWireGuard, "WG_NO_ALLOWED_IP")
	assertSkipped(t, rep, graph.StageNFTables, graph.StageMTU, graph.StageTCP)
}

// F08: wg is healthy, a firewall rule drops the port -> nftables root cause,
// mtu and tcp demoted.
func TestF08_Engine(t *testing.T) {
	rep := runPath(t, okWG{}, stubNFT{nftDrop()}, okMTU{}, socket.Outcome{Timeout: true})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageNFTables, "NFT_DROP")
	if stageStatus(rep, graph.StageWireGuard) != graph.StatusOK {
		t.Errorf("wireguard should be ok, got %s", stageStatus(rep, graph.StageWireGuard))
	}
	assertSkipped(t, rep, graph.StageMTU, graph.StageTCP)
}

// F09: the connect SUCCEEDS (handshakes are small) but large packets blackhole.
// mtu must still run and become the root cause, demoting tcp.
func TestF09_Engine(t *testing.T) {
	rep := runPath(t, okWG{}, okNFT{}, stubMTU{mtuBlackhole()}, socket.Outcome{OK: true, DurationMs: 9})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageMTU, "PMTU_BLACKHOLE")
	for _, s := range []graph.Stage{graph.StageWireGuard, graph.StageNFTables} {
		if stageStatus(rep, s) != graph.StatusOK {
			t.Errorf("%s should be ok, got %s", s, stageStatus(rep, s))
		}
	}
	assertSkipped(t, rep, graph.StageTCP)
}

// With --trace, a live trace that shows the packet dropped upgrades the static
// nftables match from `likely` to `confirmed`, and records trace evidence.
func TestF08_TraceConfirms(t *testing.T) {
	tr := &stubTrace{verdict: "drop", captured: true}
	u := uid
	rep, err := engine.Run(context.Background(), engine.Options{
		Target:   graph.Target{Host: addr, Port: port},
		Context:  graph.Context{UID: uid, Privileged: true, Trace: true},
		ProbeUID: &u,
		Exec: sys.NewReplay(map[string]sys.Result{
			routeGetKey(): {Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)},
		}),
		Dialer:   fakeDialer{socket.Outcome{Timeout: true}},
		Resolver: fakeResolver{[]string{addr}},
		WGDump:   okWG{}, NFT: stubNFT{nftDrop()}, MTU: okMTU{}, Trace: tr,
		Now: fakeClock(),
	})
	if err != nil {
		t.Fatalf("engine.Run: %v", err)
	}
	scoreLike(t, rep, graph.VerdictBroken, graph.StageNFTables, "NFT_DROP")
	if rep.RootCause.Confidence != graph.ConfidenceConfirmed {
		t.Errorf("confidence = %q, want confirmed (trace drop)", rep.RootCause.Confidence)
	}
	if tr.sawFlow == nil || tr.sawFlow.DPort != port || tr.sawFlow.DstIP != addr {
		t.Errorf("tracer saw flow %+v, want dst %s dport %d", tr.sawFlow, addr, port)
	}
	var traced bool
	for _, e := range rep.Evidence {
		if e.Source == "nft-trace" {
			traced = true
		}
	}
	if !traced {
		t.Error("expected nft-trace evidence in the report")
	}
}

// If the trace captures nothing (or not a drop), the match stays `likely`.
func TestF08_TraceInconclusiveStaysLikely(t *testing.T) {
	tr := &stubTrace{verdict: "", captured: false}
	u := uid
	rep, _ := engine.Run(context.Background(), engine.Options{
		Target:   graph.Target{Host: addr, Port: port},
		Context:  graph.Context{UID: uid, Privileged: true, Trace: true},
		ProbeUID: &u,
		Exec: sys.NewReplay(map[string]sys.Result{
			routeGetKey(): {Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)},
		}),
		Dialer:   fakeDialer{socket.Outcome{Timeout: true}},
		Resolver: fakeResolver{[]string{addr}},
		WGDump:   okWG{}, NFT: stubNFT{nftDrop()}, MTU: okMTU{}, Trace: tr,
		Now: fakeClock(),
	})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageNFTables, "NFT_DROP")
	if rep.RootCause.Confidence != graph.ConfidenceLikely {
		t.Errorf("confidence = %q, want likely (trace captured nothing)", rep.RootCause.Confidence)
	}
}

// Earliest wins: wg is broken AND a firewall drop exists downstream. The wg
// fault is the root cause and nftables is never even consulted (demoted).
func TestEarliestBrokenWins(t *testing.T) {
	wg := stubWG{wireguard.State{Device: "wg0", Peers: []wireguard.Peer{
		{PubFingerprint: "aB3f…", AllowedIPs: []string{"10.9.0.0/24"}},
	}}}
	rep := runPath(t, wg, stubNFT{nftDrop()}, stubMTU{mtuBlackhole()}, socket.Outcome{Timeout: true})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageWireGuard, "WG_NO_ALLOWED_IP")
	assertSkipped(t, rep, graph.StageNFTables, graph.StageMTU, graph.StageTCP)
}
