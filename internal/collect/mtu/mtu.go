// Package mtu detects a path-MTU black hole: small packets get through but
// larger ones vanish with no "fragmentation needed" reply (spec §3 mtu row).
// ICMP probing is behind the Pinger interface so tests replay results without a
// raw socket. Per spec it runs even when TCP connect succeeds (handshakes are
// small), and reports `unknown` when ICMP is filtered altogether.
package mtu

import (
	"context"
	"fmt"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// PingResult is one ICMP echo attempt with the don't-fragment bit set.
type PingResult struct {
	Replied    bool
	FragNeeded bool // an ICMP "fragmentation needed" (type 3 code 4) came back
	LocalLimit bool // the probe exceeds this host's egress interface MTU (EMSGSIZE)
	Err        string
}

// Pinger sends one DF echo of the given payload size to addr.
type Pinger interface {
	Ping(ctx context.Context, addr string, payload int, df bool) PingResult
}

// Collector probes a small and a large DF packet (the large one repeated).
type Collector struct {
	Pinger  Pinger
	Small   int // small payload bytes (default 120)
	Large   int // large payload bytes (default 1400)
	Repeats int // large-packet attempts (default 3)
}

// Result is the collector's contribution for the mtu stage.
type Result struct {
	Stage    graph.StageResult
	Finding  *graph.Finding
	Evidence []graph.EvItem
}

func (c Collector) withDefaults() Collector {
	if c.Small == 0 {
		c.Small = 120
	}
	if c.Large == 0 {
		c.Large = 1400
	}
	if c.Repeats == 0 {
		c.Repeats = 3
	}
	return c
}

// Check probes path MTU to addr.
func (c Collector) Check(ctx context.Context, addr string) Result {
	c = c.withDefaults()
	small := c.Pinger.Ping(ctx, addr, c.Small, true)

	// If even a small DF packet draws no reply and no error, ICMP is filtered
	// end-to-end: we cannot assess path MTU. Report unknown, never a guess.
	if !small.Replied && !small.FragNeeded {
		return Result{
			Stage:    graph.StageResult{ID: graph.StageMTU, Status: graph.StatusUnknown, Summary: "ICMP filtered; path MTU not assessable"},
			Evidence: []graph.EvItem{{Kind: graph.EvidenceProbe, Source: "mtu", Detail: fmt.Sprintf("%d-byte DF echo to %s: no reply (ICMP filtered)", c.Small, addr)}},
		}
	}

	anyLargeReply, anyFragNeeded, anyLocalLimit := false, false, false
	for i := 0; i < c.Repeats; i++ {
		r := c.Pinger.Ping(ctx, addr, c.Large, true)
		if r.Replied {
			anyLargeReply = true
		}
		if r.FragNeeded {
			anyFragNeeded = true
		}
		if r.LocalLimit {
			anyLocalLimit = true
		}
	}

	ev := []graph.EvItem{{Kind: graph.EvidenceProbe, Source: "mtu",
		Detail: fmt.Sprintf("DF echo to %s: %d-byte ok; %d-byte x%d reply=%v frag-needed=%v local-limit=%v", addr, c.Small, c.Large, c.Repeats, anyLargeReply, anyFragNeeded, anyLocalLimit)}}

	switch {
	case anyFragNeeded:
		// ICMP path-MTU signalling works: not a black hole (PMTUD can adapt).
		return Result{Stage: graph.StageResult{ID: graph.StageMTU, Status: graph.StatusOK, Summary: "path MTU signalled (frag-needed received)"}, Evidence: ev}
	case anyLargeReply:
		return Result{Stage: graph.StageResult{ID: graph.StageMTU, Status: graph.StatusOK, Summary: "large packets pass"}, Evidence: ev}
	case anyLocalLimit && !anyLargeReply:
		// The large probe exceeds this host's egress interface MTU, so the kernel
		// refuses to emit it (EMSGSIZE) rather than it vanishing on the path —
		// common on a WireGuard/tunnel egress. The egress MTU caps the packet
		// size and the host knows it, so TCP/PMTUD adapt: not a black hole.
		return Result{Stage: graph.StageResult{ID: graph.StageMTU, Status: graph.StatusOK, Summary: "large packets exceed the local egress MTU; no path black hole"}, Evidence: ev}
	default:
		// Small gets through, large vanishes every time, no frag-needed reply.
		summary := fmt.Sprintf("%d-byte packets reach %s but %d-byte ones vanish with no frag-needed reply", c.Small, addr, c.Large)
		return Result{
			Stage: graph.StageResult{ID: graph.StageMTU, Status: graph.StatusBroken, Summary: summary},
			Finding: &graph.Finding{Stage: graph.StageMTU, Code: "PMTU_BLACKHOLE", Confidence: graph.ConfidenceConfirmed, Summary: summary,
				Suggestion: "lower the path MTU / clamp TCP MSS, or fix the link that drops frag-needed ICMP"},
			Evidence: ev,
		}
	}
}

// Checker is the mtu stage interface the engine depends on (Collector implements
// it; tests inject a fake).
type Checker interface {
	Check(ctx context.Context, addr string) Result
}
