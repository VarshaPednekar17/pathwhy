package main

import (
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

func TestExitForReport(t *testing.T) {
	mk := func(v graph.Verdict, conf graph.Confidence, hasRC bool) *graph.Report {
		r := &graph.Report{Verdict: v}
		if hasRC {
			r.RootCause = &graph.Finding{Confidence: conf}
		}
		return r
	}
	cases := []struct {
		name string
		r    *graph.Report
		want int
	}{
		{"ok", mk(graph.VerdictOK, "", false), exitOK},
		{"broken confirmed", mk(graph.VerdictBroken, graph.ConfidenceConfirmed, true), exitBroken},
		{"broken likely", mk(graph.VerdictBroken, graph.ConfidenceLikely, true), exitBroken},
		{"broken suspected -> inconclusive", mk(graph.VerdictBroken, graph.ConfidenceSuspected, true), exitInconclusive},
		{"broken without root cause -> inconclusive", mk(graph.VerdictBroken, "", false), exitInconclusive},
		{"inconclusive", mk(graph.VerdictInconclusive, "", false), exitInconclusive},
	}
	for _, c := range cases {
		if got := exitForReport(c.r); got != c.want {
			t.Errorf("%s: exitForReport = %d, want %d", c.name, got, c.want)
		}
	}
}
