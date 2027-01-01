package engine_test

import (
	"context"
	"syscall"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/resolve"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/engine"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// stubDNS returns a prepared DNSResult, so these tests exercise the engine's
// handling of a DNS verdict. The collector's own detection (F02/F03/F04) is
// covered by the resolve package's replay tests.
type stubDNS struct{ res resolve.DNSResult }

func (s stubDNS) Check(context.Context, graph.Target) resolve.DNSResult { return s.res }

func runEngineDNS(t *testing.T, dns resolve.DNSResult, dial socket.Outcome) *graph.Report {
	t.Helper()
	u := uid
	rep, err := engine.Run(context.Background(), engine.Options{
		Target:   graph.Target{Host: addr, Port: port},
		Context:  graph.Context{UID: uid, Privileged: true},
		ProbeUID: &u,
		Exec:     sys.NewReplay(map[string]sys.Result{routeGetKey(): {Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)}}),
		Dialer:   fakeDialer{dial},
		DNS:      stubDNS{dns},
		Now:      fakeClock(),
	})
	if err != nil {
		t.Fatalf("engine.Run: %v", err)
	}
	return rep
}

func dnsBroken(code string) resolve.DNSResult {
	return resolve.DNSResult{
		Stage:   graph.StageResult{ID: graph.StageDNS, Status: graph.StatusBroken, Summary: code},
		Finding: &graph.Finding{Stage: graph.StageDNS, Code: code, Confidence: graph.ConfidenceConfirmed, Summary: code},
		Evidence: []resolve.EvItem{
			{Kind: graph.EvidenceState, Source: "hosts", Detail: "detail for " + code},
		},
	}
}

// F02/F03/F04 all surface as a DNS root cause that skips route→tcp.
func TestDNSFindingIsRootCause(t *testing.T) {
	for _, code := range []string{"DNS_HOSTS_OVERRIDE", "DNS_SERVER_UNREACHABLE", "DNS_SPLIT_MISROUTE"} {
		t.Run(code, func(t *testing.T) {
			rep := runEngineDNS(t, dnsBroken(code), socket.Outcome{})
			scoreLike(t, rep, graph.VerdictBroken, graph.StageDNS, code)
			if stageStatus(rep, graph.StageDNS) != graph.StatusBroken {
				t.Errorf("dns stage = %s, want broken", stageStatus(rep, graph.StageDNS))
			}
			for _, s := range []graph.Stage{graph.StageRoute, graph.StageWireGuard, graph.StageNFTables, graph.StageMTU, graph.StageTCP} {
				if stageStatus(rep, s) != graph.StatusSkipped {
					t.Errorf("%s should be skipped after a DNS root cause, got %s", s, stageStatus(rep, s))
				}
			}
			if rep.RootCause == nil || len(rep.RootCause.Evidence) == 0 {
				t.Errorf("DNS root cause should carry its evidence id")
			}
		})
	}
}

// A name that simply will not resolve (no confident fault) stays inconclusive.
func TestDNSUnresolvedInconclusive(t *testing.T) {
	rep := runEngineDNS(t, resolve.DNSResult{
		Stage:      graph.StageResult{ID: graph.StageDNS, Status: graph.StatusUnknown, Summary: "no resolver"},
		Unresolved: true,
	}, socket.Outcome{})
	if rep.Verdict != graph.VerdictInconclusive {
		t.Fatalf("verdict = %q, want inconclusive", rep.Verdict)
	}
	if rep.LastOKStage == nil || *rep.LastOKStage != graph.StageProxy {
		t.Errorf("last_ok_stage should be proxy, got %v", rep.LastOKStage)
	}
	if rep.RootCause != nil {
		t.Errorf("inconclusive must not assert a root cause, got %+v", rep.RootCause)
	}
}

// When DNS resolves cleanly, the engine proceeds to route/socket and a healthy
// connect yields ok — the DNS stage must not short-circuit a good path.
func TestDNSOKProceedsToProbe(t *testing.T) {
	rep := runEngineDNS(t, resolve.DNSResult{
		Stage:   graph.StageResult{ID: graph.StageDNS, Status: graph.StatusOK, Summary: addr},
		Primary: addr,
	}, socket.Outcome{OK: true}) // successful connect
	scoreLike(t, rep, graph.VerdictOK, "", "")
	if stageStatus(rep, graph.StageDNS) != graph.StatusOK {
		t.Errorf("dns stage = %s, want ok", stageStatus(rep, graph.StageDNS))
	}
}

// Sanity: a DNS-ok path that then hits a TCP refusal still reports the TCP root
// cause (DNS correctly deferred downstream).
func TestDNSOKThenTCPRefused(t *testing.T) {
	rep := runEngineDNS(t, resolve.DNSResult{
		Stage:   graph.StageResult{ID: graph.StageDNS, Status: graph.StatusOK, Summary: addr},
		Primary: addr,
	}, socket.Outcome{Errno: syscall.ECONNREFUSED})
	scoreLike(t, rep, graph.VerdictBroken, graph.StageTCP, "TCP_REFUSED")
}
