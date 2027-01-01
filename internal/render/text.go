package render

import (
	"fmt"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// Options controls text rendering.
type Options struct {
	// Verbose prints every evidence item, not only those the root cause cites.
	Verbose bool
}

// Text renders the report as the human-readable report shown in the spec (§2).
func Text(r *graph.Report, opts Options) string {
	r.Normalize()
	var b strings.Builder

	// Header: pathwhy  host:port  (uid N[, pid M])
	who := fmt.Sprintf("uid %d", r.Context.UID)
	if r.Context.PID != nil {
		who += fmt.Sprintf(", pid %d", *r.Context.PID)
	}
	fmt.Fprintf(&b, "pathwhy  %s:%d  (%s)\n\n", r.Target.Host, r.Target.Port, who)

	// Stage table. Non-skipped stages first, in order; skipped grouped at end.
	var skipped []string
	for _, s := range r.Stages {
		if s.Status == graph.StatusSkipped {
			skipped = append(skipped, string(s.ID))
			continue
		}
		fmt.Fprintf(&b, "  %-8s %-10s %s\n", statusLabel(s.Status), s.ID, s.Summary)
	}
	if len(skipped) > 0 {
		fmt.Fprintf(&b, "  %-8s %s\n", statusLabel(graph.StatusSkipped), strings.Join(skipped, ", "))
	}

	// Verdict block.
	b.WriteString("\n")
	switch r.Verdict {
	case graph.VerdictBroken:
		writeBroken(&b, r)
	case graph.VerdictInconclusive:
		writeInconclusive(&b, r)
	default: // ok
		writeOK(&b, r)
	}

	// Warnings always listed (they may accompany any verdict).
	for _, w := range r.Warnings {
		fmt.Fprintf(&b, "  warn      %s: %s\n", w.Stage, w.Summary)
	}

	if opts.Verbose {
		b.WriteString("\nevidence\n")
		for _, e := range r.Evidence {
			fmt.Fprintf(&b, "  %-9s [%s] %s: %s\n", e.Kind, e.ID, e.Source, e.Detail)
		}
	}

	return b.String()
}

func writeBroken(b *strings.Builder, r *graph.Report) {
	rc := r.RootCause
	if rc == nil { // defensive: broken without a root cause
		fmt.Fprintln(b, "BROKEN  (no root cause recorded)")
		return
	}
	// The summary already appears on the broken stage's row above, so the
	// verdict block goes straight to the cited evidence (spec §2 sample).
	fmt.Fprintf(b, "BROKEN at %s [%s]  %s\n", rc.Stage, rc.Confidence, rc.Code)
	byID := r.EvidenceByID()
	for _, id := range rc.Evidence {
		if e, ok := byID[id]; ok {
			fmt.Fprintf(b, "  evidence  %s\n", e.Detail)
		}
	}
	if rc.Suggestion != "" {
		fmt.Fprintf(b, "  try       %s\n", rc.Suggestion)
	}
	for _, s := range r.Secondary {
		fmt.Fprintf(b, "  also      %s at %s: %s\n", s.Code, s.Stage, s.Summary)
	}
}

func writeInconclusive(b *strings.Builder, r *graph.Report) {
	if r.LastOKStage != nil {
		fmt.Fprintf(b, "INCONCLUSIVE  last stage known to work: %s\n", *r.LastOKStage)
	} else {
		fmt.Fprintln(b, "INCONCLUSIVE")
	}
}

func writeOK(b *strings.Builder, r *graph.Report) {
	if len(r.Warnings) > 0 {
		fmt.Fprintln(b, "OK  path works (with warnings)")
	} else {
		fmt.Fprintln(b, "OK  path works")
	}
}

// statusLabel renders a stage status; broken is upper-cased for emphasis.
func statusLabel(s graph.Status) string {
	if s == graph.StatusBroken {
		return "BROKEN"
	}
	return string(s)
}
