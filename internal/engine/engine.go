// Package engine probes the connection, collects state, and assembles the
// verdict. It wires the probe context and the proxy, DNS, route, WireGuard,
// nftables, MTU and socket collectors, walks the path in causal order, and
// reports the earliest broken stage as the root cause. When a stage it cannot
// inspect could explain the symptom it stays honest and returns `inconclusive`
// rather than guessing, and it caps a finding's confidence at `likely` when an
// earlier stage could not be inspected.
package engine

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/mtu"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/nft"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/nm"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/proxy"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/resolve"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/route"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/wireguard"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Options configures a run. The Exec/Dialer/Resolver deps are injected so the
// whole engine is testable against recorded output.
type Options struct {
	Target   graph.Target
	Context  graph.Context
	ProbeUID *int
	Warnings []graph.Warning // pre-seeded, e.g. from ResolveContext / proxy env
	Timeout  time.Duration   // per-probe

	// Proxy inputs (spec §3). ProxyEnv is the already-sourced environment map.
	ProxyEnv   map[string]string
	SchemeFlag string // --scheme override ("" if unset)

	Exec     sys.Exec
	Dialer   socket.Dialer
	Resolver resolve.Resolver // minimal fallback when DNS is nil
	DNS      resolve.Checker  // full DNS collector (spec §3); preferred when set

	// Downstream collectors (spec §3). Each is optional; a nil collector leaves
	// its stage `unknown`, which keeps the verdict honest rather than a false ok.
	WGDump wireguard.Dumper
	NFT    nft.Checker
	MTU    mtu.Checker

	// Trace, set only with --trace, confirms a static nftables match against a
	// live packet trace, upgrading the finding from `likely` to `confirmed`.
	Trace nft.TraceConfirmer

	// NM, optional, annotates where DNS/route/MTU settings on the egress device
	// come from. It adds context only; it never produces a verdict.
	NM nm.Reader

	Now func() time.Time
}

// Run executes the check and returns a Report. It does not return an error for a
// broken path — that is a verdict; err is reserved for internal failures.
func Run(ctx context.Context, o Options) (*graph.Report, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	start := o.Now()

	ev := &evidenceBuilder{}
	rep := &graph.Report{
		SchemaVersion: graph.SchemaVersion,
		Target:        o.Target,
		Context:       o.Context,
		Warnings:      append([]graph.Warning{}, o.Warnings...),
	}

	// --- proxy stage --------------------------------------------------------
	scheme := proxy.SchemeFor(o.Target.Port, o.SchemeFlag)
	pres := proxy.Check(ctx, o.Dialer, o.Target, scheme, o.ProxyEnv, o.Timeout)
	proxyEv := ev.add(graph.EvidenceState, "proxy", pres.EvidenceDetail)

	if pres.Applies && pres.Finding != nil {
		// The proxy itself is the root cause; later stages are untested.
		stages := map[graph.Stage]graph.StageResult{graph.StageProxy: pres.Stage}
		rep.Stages = orderStages(stages)
		rep.Verdict = graph.VerdictBroken
		f := *pres.Finding
		f.Evidence = []string{proxyEv}
		rep.RootCause = &f
		finish(rep, ev, start, o.Now)
		return rep, nil
	}
	if pres.Applies && pres.TargetUntested {
		// Reached the proxy; v1 does not diagnose past it (spec non-goals).
		stages := map[graph.Stage]graph.StageResult{graph.StageProxy: pres.Stage}
		for _, s := range []graph.Stage{graph.StageDNS, graph.StageRoute, graph.StageWireGuard, graph.StageNFTables, graph.StageMTU, graph.StageTCP} {
			stages[s] = graph.StageResult{ID: s, Status: graph.StatusOK, Summary: "reached proxy " + pres.DisplayURL}
		}
		rep.Stages = orderStages(stages)
		rep.Warnings = append(rep.Warnings, graph.Warning{
			Stage: graph.StageProxy, Code: "PROXY_TARGET_UNTESTED",
			Summary: fmt.Sprintf("reached proxy %s; the target itself was not probed", pres.DisplayURL),
		})
		rep.Verdict = graph.VerdictOK
		finish(rep, ev, start, o.Now)
		return rep, nil
	}

	// No proxy applies: probe the target directly.
	proxyStage := pres.Stage

	// --- dns: resolve the host and diagnose the DNS stage -------------------
	dnsCheck := o.DNS
	if dnsCheck == nil {
		dnsCheck = resolverDNS{o.Resolver}
	}
	dres := dnsCheck.Check(ctx, o.Target)
	var dnsEv []string
	for _, it := range dres.Evidence {
		dnsEv = append(dnsEv, ev.add(it.Kind, it.Source, it.Detail))
	}

	if dres.Finding != nil {
		// DNS is the root cause; route/wireguard/nft/mtu/tcp are untested.
		rep.Stages = orderStages(map[graph.Stage]graph.StageResult{
			graph.StageProxy: proxyStage,
			graph.StageDNS:   dres.Stage,
		})
		rep.Verdict = graph.VerdictBroken
		f := *dres.Finding
		f.Evidence = dnsEv
		rep.RootCause = &f
		finish(rep, ev, start, o.Now)
		return rep, nil
	}
	if dres.Unresolved {
		rep.Stages = orderStages(map[graph.Stage]graph.StageResult{
			graph.StageProxy: proxyStage,
			graph.StageDNS:   dres.Stage,
		})
		rep.Verdict = graph.VerdictInconclusive
		p := graph.StageProxy
		rep.LastOKStage = &p
		finish(rep, ev, start, o.Now)
		return rep, nil
	}
	primary := dres.Primary

	// --- route --------------------------------------------------------------
	rc := route.Collector{Exec: o.Exec}
	rinfo, _ := rc.Get(ctx, primary, o.ProbeUID, o.Target.Port)
	routeEv := ev.add(graph.EvidenceState, "route", rinfo.Detail)

	diagnoseDownstream(ctx, o, ev, rep, proxyStage, dres.Stage, primary, rinfo, routeEv)
	finish(rep, ev, start, o.Now)
	return rep, nil
}

// diagnoseDownstream walks route → wireguard → nftables → mtu → tcp and reports
// the EARLIEST broken stage as the root cause, demoting every later stage to
// skipped (spec §3; the causal order). Collectors for stages after the root
// cause are not even run, so a downstream symptom (e.g. an MTU probe that
// blackholes only because WireGuard never handshook) never masquerades as the
// cause.
func diagnoseDownstream(ctx context.Context, o Options, ev *evidenceBuilder, rep *graph.Report,
	proxyStage, dnsStage graph.StageResult, primary string, rinfo route.Info, routeEv string) {

	stages := map[graph.Stage]graph.StageResult{graph.StageProxy: proxyStage, graph.StageDNS: dnsStage}

	// route broken is the earliest possible cause here.
	if rinfo.Broken() {
		stages[graph.StageRoute] = broken(graph.StageRoute, rinfo.Detail)
		rep.Stages = orderStages(stages) // wireguard..tcp default to skipped
		rep.Verdict = graph.VerdictBroken
		rep.RootCause = &graph.Finding{
			Stage: graph.StageRoute, Code: rinfo.Code(), Confidence: graph.ConfidenceConfirmed,
			Summary: rinfo.Detail, Evidence: []string{routeEv}, Suggestion: routeSuggestion(rinfo, primary),
		}
		return
	}
	// A route we could not determine (e.g. `ip` missing, or an odd failure) is
	// `unknown`, never a false `ok`: an unreadable route could itself be the fault.
	if rinfo.Outcome == route.OutcomeUnknown {
		stages[graph.StageRoute] = unknownStage(graph.StageRoute, rinfo.Detail)
	} else {
		stages[graph.StageRoute] = okStage(graph.StageRoute, rinfo.Detail)
	}

	// NetworkManager annotation (context only, no verdict): explain where the
	// settings on the egress device came from. Absent service → nothing to add.
	if o.NM != nil {
		if st, ok, _ := o.NM.Read(ctx); ok {
			for _, it := range nm.Annotate(st, rinfo.Dev) {
				ev.add(it.Kind, it.Source, it.Detail)
			}
		}
	}

	// --- wireguard (only if the route egresses a usable wg device) ----------
	wgOnPath := false
	var wgBefore wireguard.State
	if o.WGDump != nil && rinfo.Dev != "" {
		if st, usable, err := o.WGDump.Dump(ctx, rinfo.Dev); err == nil && usable {
			wgOnPath, wgBefore = true, st
		}
	}

	// The probe is the symptom AND what drives a WireGuard handshake, so we take
	// the "after" dump once it has run.
	addrPort := net.JoinHostPort(primary, strconv.Itoa(o.Target.Port))
	sres := socket.Probe(ctx, o.Dialer, addrPort, o.Timeout)
	sockEv := ev.add(graph.EvidenceProbe, "socket", sres.Detail)

	if wgOnPath {
		after, _, _ := o.WGDump.Dump(ctx, rinfo.Dev)
		wr := wireguard.Diagnose(wgBefore, after, primary)
		wgEv := addEvidence(ev, wr.Evidence)
		if wr.Finding != nil {
			stages[graph.StageWireGuard] = wr.Stage
			finalize(rep, stages, wr.Finding, wgEv, graph.StageWireGuard, sres, sockEv)
			return
		}
		stages[graph.StageWireGuard] = wr.Stage
	} else {
		stages[graph.StageWireGuard] = okStage(graph.StageWireGuard, "route does not use WireGuard")
	}

	// --- nftables -----------------------------------------------------------
	if o.NFT != nil {
		nr := o.NFT.Check(ctx, o.Target.Port)
		nftEv := addEvidence(ev, nr.Evidence)
		if nr.Finding != nil {
			// With --trace, confirm the static match against a live packet trace:
			// a traced drop/reject upgrades the finding from `likely` to confirmed.
			if o.Trace != nil {
				if v, ok := o.Trace.Confirm(ctx, nft.Flow{DstIP: primary, DPort: o.Target.Port}); ok && (v == "drop" || v == "reject") {
					nr.Finding.Confidence = graph.ConfidenceConfirmed
					nr.Finding.Suggestion = "remove or amend the matching nftables rule (a live trace confirmed it " + v + "s this flow)"
					nftEv = append(nftEv, ev.add(graph.EvidenceProbe, "nft-trace", "live trace verdict: "+v))
				}
			}
			stages[graph.StageNFTables] = nr.Stage
			finalize(rep, stages, nr.Finding, nftEv, graph.StageNFTables, sres, sockEv)
			return
		}
		stages[graph.StageNFTables] = nr.Stage
	} else {
		stages[graph.StageNFTables] = unknownStage(graph.StageNFTables, "not inspected")
	}

	// --- mtu (runs even when connect succeeds: handshakes are small) --------
	if o.MTU != nil {
		mr := o.MTU.Check(ctx, primary)
		mtuEv := addEvidence(ev, mr.Evidence)
		if mr.Finding != nil {
			stages[graph.StageMTU] = mr.Stage
			finalize(rep, stages, mr.Finding, mtuEv, graph.StageMTU, sres, sockEv)
			return
		}
		stages[graph.StageMTU] = mr.Stage
	} else {
		stages[graph.StageMTU] = unknownStage(graph.StageMTU, "not inspected")
	}

	// --- tcp (the probe result) --------------------------------------------
	socketOK := sres.Status == graph.StatusOK
	reachedServer := socketOK || sres.Outcome.Errno == syscall.ECONNREFUSED
	switch {
	case socketOK:
		stages[graph.StageTCP] = okStage(graph.StageTCP, sres.Detail)
		rep.Stages = orderStages(stages)
		rep.Verdict = graph.VerdictOK
	case reachedServer:
		stages[graph.StageTCP] = broken(graph.StageTCP, sres.Detail)
		rep.Stages = orderStages(stages)
		rep.Verdict = graph.VerdictBroken
		rep.RootCause = &graph.Finding{
			Stage: graph.StageTCP, Code: sres.Code, Confidence: graph.ConfidenceConfirmed,
			Summary:    fmt.Sprintf("%s:%d refused the connection", o.Target.Host, o.Target.Port),
			Evidence:   []string{sockEv, routeEv},
			Suggestion: fmt.Sprintf("confirm a service is listening on %s:%d", primary, o.Target.Port),
		}
	default:
		// Timed out with no stage we can inspect explaining it: stay honest.
		stages[graph.StageTCP] = broken(graph.StageTCP, sres.Detail)
		rep.Stages = orderStages(stages)
		rep.Verdict = graph.VerdictInconclusive
		last := lastOKStage(stages)
		rep.LastOKStage = &last
	}
}

// finalize records an upstream root cause, demotes every later stage to skipped,
// and attaches the (downstream) tcp failure as a secondary symptom when present.
func finalize(rep *graph.Report, stages map[graph.Stage]graph.StageResult,
	finding *graph.Finding, evIDs []string, rootStage graph.Stage, sres socket.Result, sockEv string) {

	f := *finding
	f.Evidence = evIDs
	capForUnknownUpstream(rep, stages, &f)
	// Everything after the root cause is a symptom we deliberately do not probe.
	for _, s := range graph.CanonicalStages {
		if stageAfter(s, rootStage) {
			if _, set := stages[s]; !set {
				stages[s] = graph.StageResult{ID: s, Status: graph.StatusSkipped}
			}
		}
	}
	rep.Stages = orderStages(stages)
	rep.Verdict = graph.VerdictBroken
	rep.RootCause = &f
	if sres.Status != graph.StatusOK && sres.Code != "" {
		rep.Secondary = []graph.Finding{{
			Stage: graph.StageTCP, Code: sres.Code, Confidence: graph.ConfidenceLikely,
			Summary: sres.Detail + " (symptom of the " + string(rootStage) + " fault)", Evidence: []string{sockEv},
		}}
	}
}

// capForUnknownUpstream lowers a `confirmed` finding to `likely` when a stage
// strictly before the root cause could not be inspected: an unreadable upstream
// stage might be the real cause, so we must not claim certainty. A self-proving
// symptom reached through the path (a TCP refusal) does not go through here, so
// its `confirmed` stands. The uncertainty is recorded as a warning.
func capForUnknownUpstream(rep *graph.Report, stages map[graph.Stage]graph.StageResult, f *graph.Finding) {
	if f.Confidence != graph.ConfidenceConfirmed {
		return
	}
	for _, s := range graph.CanonicalStages {
		if !stageAfter(f.Stage, s) { // keep only stages before the root cause
			continue
		}
		if sr, ok := stages[s]; ok && sr.Status == graph.StatusUnknown {
			f.Confidence = graph.ConfidenceLikely
			rep.Warnings = append(rep.Warnings, graph.Warning{
				Stage: s, Code: "UPSTREAM_UNKNOWN",
				Summary: fmt.Sprintf("%s could not be inspected and might explain the symptom; confidence capped at likely", s),
			})
			return
		}
	}
}

// stageAfter reports whether stage a comes strictly after b in canonical order.
func stageAfter(a, b graph.Stage) bool {
	return stageIndex(a) > stageIndex(b)
}

func stageIndex(s graph.Stage) int {
	for i, c := range graph.CanonicalStages {
		if c == s {
			return i
		}
	}
	return -1
}

func lastOKStage(stages map[graph.Stage]graph.StageResult) graph.Stage {
	last := graph.StageProxy
	for _, s := range graph.CanonicalStages {
		if sr, ok := stages[s]; ok && sr.Status == graph.StatusOK {
			last = s
		}
	}
	return last
}

func addEvidence(ev *evidenceBuilder, items []graph.EvItem) []string {
	var ids []string
	for _, it := range items {
		ids = append(ids, ev.add(it.Kind, it.Source, it.Detail))
	}
	return ids
}

// resolverDNS adapts a minimal Resolver to the DNS Checker interface: it just
// resolves the host and marks the DNS stage ok, or inconclusive on failure. Used
// when Options.DNS is not set (keeps Resolver-only callers working).
type resolverDNS struct{ r resolve.Resolver }

func (d resolverDNS) Check(ctx context.Context, t graph.Target) resolve.DNSResult {
	addrs, err := d.r.Lookup(ctx, t.Host)
	if err != nil {
		return resolve.DNSResult{
			Stage:      graph.StageResult{ID: graph.StageDNS, Status: graph.StatusUnknown, Summary: "could not resolve: " + err.Error()},
			Unresolved: true,
		}
	}
	summary := addrs[0]
	if len(addrs) > 1 {
		summary = fmt.Sprintf("%s (+%d more)", addrs[0], len(addrs)-1)
	}
	return resolve.DNSResult{
		Stage:   graph.StageResult{ID: graph.StageDNS, Status: graph.StatusOK, Summary: summary},
		Primary: addrs[0],
	}
}

// --- stage helpers -----------------------------------------------------------

func okStage(s graph.Stage, summary string) graph.StageResult {
	return graph.StageResult{ID: s, Status: graph.StatusOK, Summary: summary}
}
func broken(s graph.Stage, summary string) graph.StageResult {
	return graph.StageResult{ID: s, Status: graph.StatusBroken, Summary: summary}
}
func unknownStage(s graph.Stage, summary string) graph.StageResult {
	return graph.StageResult{ID: s, Status: graph.StatusUnknown, Summary: summary}
}

func orderStages(m map[graph.Stage]graph.StageResult) []graph.StageResult {
	out := make([]graph.StageResult, 0, len(graph.CanonicalStages))
	for _, s := range graph.CanonicalStages {
		if sr, ok := m[s]; ok {
			out = append(out, sr)
		} else {
			out = append(out, graph.StageResult{ID: s, Status: graph.StatusSkipped})
		}
	}
	return out
}

func routeSuggestion(rinfo route.Info, primary string) string {
	switch rinfo.Outcome {
	case route.OutcomeBlackhole:
		return fmt.Sprintf("remove or reorder the ip rule sending %s to a blackhole table (check `ip rule`)", primary)
	case route.OutcomeProhibit:
		return fmt.Sprintf("a route prohibits %s; check `ip rule` and `ip route show`", primary)
	case route.OutcomeNone, route.OutcomeUnreachable:
		return fmt.Sprintf("add a route to %s or fix the default route", primary)
	default:
		return ""
	}
}

// --- evidence / finish -------------------------------------------------------

type evidenceBuilder struct {
	items []graph.Evidence
	n     int
}

func (e *evidenceBuilder) add(kind graph.EvidenceKind, source, detail string) string {
	e.n++
	id := fmt.Sprintf("e%d", e.n)
	e.items = append(e.items, graph.Evidence{ID: id, Kind: kind, Source: source, Detail: detail})
	return id
}

func finish(rep *graph.Report, ev *evidenceBuilder, start time.Time, now func() time.Time) {
	rep.Evidence = ev.items
	rep.DurationMs = now().Sub(start).Milliseconds()
	rep.Normalize()
}
