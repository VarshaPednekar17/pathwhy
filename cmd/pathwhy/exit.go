package main

import "github.com/VarshaPednekar17/pathwhy/internal/graph"

// exitForReport maps a completed check Report to a process exit code (spec §2).
//
//	0  path works (warnings allowed)
//	1  broken, confidence confirmed or likely
//	2  inconclusive (or broken without sufficient confidence — never claim 1)
//
// Usage (3) and internal (4) are decided before a Report exists, so they are
// not produced here.
func exitForReport(r *graph.Report) int {
	switch r.Verdict {
	case graph.VerdictOK:
		return exitOK
	case graph.VerdictBroken:
		if r.RootCause != nil &&
			(r.RootCause.Confidence == graph.ConfidenceConfirmed ||
				r.RootCause.Confidence == graph.ConfidenceLikely) {
			return exitBroken
		}
		// Broken but not confident enough to claim exit 1: report inconclusive.
		return exitInconclusive
	case graph.VerdictInconclusive:
		return exitInconclusive
	default:
		return exitInternal
	}
}
