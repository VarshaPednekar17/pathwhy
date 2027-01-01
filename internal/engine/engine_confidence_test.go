package engine_test

import (
	"context"
	"syscall"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/mtu"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/nft"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/wireguard"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// unknownNFT stands for an nftables stage we could not read (unprivileged).
type unknownNFT struct{}

func (unknownNFT) Check(context.Context, int) nft.Result {
	return nft.Result{Stage: graph.StageResult{ID: graph.StageNFTables, Status: graph.StatusUnknown, Summary: "nftables not readable"}}
}

func warningCodes(rep *graph.Report) map[string]bool {
	m := map[string]bool{}
	for _, w := range rep.Warnings {
		m[w.Code] = true
	}
	return m
}

func findingConfidence(rep *graph.Report) graph.Confidence {
	if rep.RootCause == nil {
		return ""
	}
	return rep.RootCause.Confidence
}

// --- rule 3: confidence levels the collectors assign ------------------------

func TestRule3_ConfidenceLevels(t *testing.T) {
	cases := []struct {
		name     string
		wg       wireguard.Dumper
		n        nft.Checker
		m        mtu.Checker
		dial     socket.Outcome
		wantCode string
		wantConf graph.Confidence
	}{
		{
			name: "tcp refusal is confirmed (RST proves the server was reached)",
			wg:   okWG{}, n: okNFT{}, m: okMTU{},
			dial: socket.Outcome{Errno: syscall.ECONNREFUSED}, wantCode: "TCP_REFUSED", wantConf: graph.ConfidenceConfirmed,
		},
		{
			name: "wireguard no-allowed-ip is confirmed from state alone",
			wg: stubWG{wireguard.State{Device: "wg0", Peers: []wireguard.Peer{
				{PubFingerprint: "aB3f…", AllowedIPs: []string{"10.9.0.0/24"}, LatestHandshake: 1700000000},
			}}}, n: okNFT{}, m: okMTU{},
			dial: socket.Outcome{Timeout: true}, wantCode: "WG_NO_ALLOWED_IP", wantConf: graph.ConfidenceConfirmed,
		},
		{
			name: "static nft drop is at most likely without --trace",
			wg:   okWG{}, n: stubNFT{nftDrop()}, m: okMTU{},
			dial: socket.Outcome{Timeout: true}, wantCode: "NFT_DROP", wantConf: graph.ConfidenceLikely,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep := runPath(t, c.wg, c.n, c.m, c.dial)
			if rep.RootCause == nil || rep.RootCause.Code != c.wantCode {
				t.Fatalf("root code = %v, want %s", rep.RootCause, c.wantCode)
			}
			if got := findingConfidence(rep); got != c.wantConf {
				t.Errorf("confidence = %q, want %q", got, c.wantConf)
			}
		})
	}
}

// --- rule 4: earliest broken is root; later failure is a secondary symptom --

func TestRule4_SecondarySymptom(t *testing.T) {
	// WireGuard is the root cause; the connect also times out as a consequence.
	wg := stubWG{wireguard.State{Device: "wg0", Peers: []wireguard.Peer{
		{PubFingerprint: "aB3f…", AllowedIPs: []string{"10.9.0.0/24"}, LatestHandshake: 1700000000},
	}}}
	rep := runPath(t, wg, okNFT{}, okMTU{}, socket.Outcome{Timeout: true, DurationMs: 5000})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageWireGuard, "WG_NO_ALLOWED_IP")
	if len(rep.Secondary) != 1 || rep.Secondary[0].Stage != graph.StageTCP {
		t.Fatalf("want one tcp secondary symptom, got %+v", rep.Secondary)
	}
	if rep.Secondary[0].Confidence != graph.ConfidenceLikely {
		t.Errorf("secondary confidence = %q, want likely", rep.Secondary[0].Confidence)
	}
}

// --- rule 5: an unknown earlier stage caps a confirmed finding at likely -----

func TestRule5_UnknownUpstreamCapsConfidence(t *testing.T) {
	// MTU blackhole is confirmed in isolation, but nftables could not be read, so
	// an unreadable drop rule might explain the vanished packets: cap at likely.
	rep := runPath(t, okWG{}, unknownNFT{}, stubMTU{mtuBlackhole()}, socket.Outcome{OK: true, DurationMs: 9})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageMTU, "PMTU_BLACKHOLE")
	if got := findingConfidence(rep); got != graph.ConfidenceLikely {
		t.Errorf("confidence = %q, want likely (nftables unknown upstream)", got)
	}
	if !warningCodes(rep)["UPSTREAM_UNKNOWN"] {
		t.Errorf("want an UPSTREAM_UNKNOWN warning, warnings = %+v", rep.Warnings)
	}
}

func TestRule5_RefusalNotCappedByUnknownUpstream(t *testing.T) {
	// A refusal is self-proving: the SYN reached the server regardless of whether
	// we could read nftables, so confidence must stay confirmed.
	rep := runPath(t, okWG{}, unknownNFT{}, okMTU{}, socket.Outcome{Errno: syscall.ECONNREFUSED})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageTCP, "TCP_REFUSED")
	if got := findingConfidence(rep); got != graph.ConfidenceConfirmed {
		t.Errorf("confidence = %q, want confirmed (refusal is self-proving)", got)
	}
}

// --- rule 6: a successful probe overrides suspicious upstream state ----------

func TestRule6_SuccessfulProbeWins(t *testing.T) {
	// Even with nftables unreadable, a successful connect means the path works:
	// no broken verdict, no guessing.
	rep := runPath(t, okWG{}, unknownNFT{}, okMTU{}, socket.Outcome{OK: true, DurationMs: 11})
	if rep.Verdict != graph.VerdictOK {
		t.Errorf("verdict = %q, want ok (the probe succeeded)", rep.Verdict)
	}
	if rep.RootCause != nil {
		t.Errorf("ok verdict must have no root cause, got %+v", rep.RootCause)
	}
}

// --- compound cases: the EARLIEST injected fault is the root cause -----------

// F05+F10: a blackhole route AND nothing listening. Route is earliest.
func TestCompound_RouteBeatsTCP(t *testing.T) {
	rep := runEngine(t,
		sys.Result{Stdout: []byte(`[{"type":"blackhole","dst":"10.8.0.20","dev":"lo","table":"100"}]`)},
		socket.Outcome{Errno: syscall.ECONNREFUSED}, // a refusal downstream, but route is broken first
	)
	scoreLike(t, rep, graph.VerdictBroken, graph.StageRoute, "ROUTE_BLACKHOLE")
	assertSkipped(t, rep, graph.StageWireGuard, graph.StageNFTables, graph.StageMTU, graph.StageTCP)
}

// F06(wireguard)+F08(nftables): WireGuard is earliest; nftables is never probed.
func TestCompound_WireGuardBeatsNFT(t *testing.T) {
	wg := stubWG{wireguard.State{Device: "wg0", Peers: []wireguard.Peer{
		{PubFingerprint: "aB3f…", AllowedIPs: []string{"10.9.0.0/24"}, LatestHandshake: 1700000000},
	}}}
	rep := runPath(t, wg, stubNFT{nftDrop()}, stubMTU{mtuBlackhole()}, socket.Outcome{Timeout: true})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageWireGuard, "WG_NO_ALLOWED_IP")
	assertSkipped(t, rep, graph.StageNFTables, graph.StageMTU, graph.StageTCP)
}
