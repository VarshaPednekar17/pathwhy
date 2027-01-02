package mtu

import (
	"context"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// fakePinger scripts replies by packet size: payloads <= threshold are "small".
type fakePinger struct {
	threshold int
	small     PingResult
	large     PingResult
}

func (f fakePinger) Ping(_ context.Context, _ string, payload int, _ bool) PingResult {
	if payload <= f.threshold {
		return f.small
	}
	return f.large
}

func run(p Pinger) Result {
	return Collector{Pinger: p, Small: 120, Large: 1400, Repeats: 3}.Check(context.Background(), "10.8.0.20")
}

// F09: small packets pass, large ones vanish with no frag-needed reply.
func TestF09_PMTUBlackhole(t *testing.T) {
	res := run(fakePinger{
		threshold: 120,
		small:     PingResult{Replied: true},
		large:     PingResult{Replied: false}, // vanish, no frag-needed
	})
	if res.Finding == nil || res.Finding.Code != "PMTU_BLACKHOLE" {
		t.Fatalf("expected PMTU_BLACKHOLE, got %+v", res.Finding)
	}
	if res.Finding.Confidence != graph.ConfidenceConfirmed {
		t.Errorf("confidence = %q, want confirmed", res.Finding.Confidence)
	}
}

// ICMP filtered altogether (even small draws nothing) -> unknown, not a guess.
func TestICMPFiltered(t *testing.T) {
	res := run(fakePinger{
		threshold: 120,
		small:     PingResult{Replied: false},
		large:     PingResult{Replied: false},
	})
	if res.Finding != nil {
		t.Fatalf("filtered ICMP must not assert a finding: %+v", res.Finding)
	}
	if res.Stage.Status != graph.StatusUnknown {
		t.Fatalf("stage = %s, want unknown", res.Stage.Status)
	}
}

// A frag-needed reply means PMTUD works: not a black hole.
func TestFragNeededIsOK(t *testing.T) {
	res := run(fakePinger{
		threshold: 120,
		small:     PingResult{Replied: true},
		large:     PingResult{FragNeeded: true},
	})
	if res.Finding != nil || res.Stage.Status != graph.StatusOK {
		t.Fatalf("frag-needed should be ok, got %+v / %s", res.Finding, res.Stage.Status)
	}
}

// Large packets pass: healthy.
func TestLargePasses(t *testing.T) {
	res := run(fakePinger{
		threshold: 120,
		small:     PingResult{Replied: true},
		large:     PingResult{Replied: true},
	})
	if res.Finding != nil || res.Stage.Status != graph.StatusOK {
		t.Fatalf("large passing should be ok, got %+v / %s", res.Finding, res.Stage.Status)
	}
}

// The large probe exceeds this host's egress interface MTU (e.g. a WireGuard
// wg0 at 1420): the kernel refuses to send it (EMSGSIZE) and small packets
// pass. That is a local size cap, not a path black hole -> ok, no finding.
func TestLargeExceedsLocalMTU(t *testing.T) {
	res := run(fakePinger{
		threshold: 120,
		small:     PingResult{Replied: true},
		large:     PingResult{LocalLimit: true}, // "message too long"
	})
	if res.Finding != nil {
		t.Fatalf("a local egress-MTU cap must not be reported as a black hole: %+v", res.Finding)
	}
	if res.Stage.Status != graph.StatusOK {
		t.Fatalf("stage = %s, want ok", res.Stage.Status)
	}
}
