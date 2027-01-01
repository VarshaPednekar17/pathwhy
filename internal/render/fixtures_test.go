package render_test

import "github.com/VarshaPednekar17/pathwhy/internal/graph"

func intptr(i int) *int                   { return &i }
func stageptr(s graph.Stage) *graph.Stage { return &s }

// brokenWireGuard mirrors the worked example in spec §2: route selects wg0, the
// service address is in no peer's AllowedIPs, and the socket send fails ENOKEY.
func brokenWireGuard() *graph.Report {
	return &graph.Report{
		SchemaVersion: graph.SchemaVersion,
		Target:        graph.Target{Host: "db.corp.example", Port: 5432},
		Context:       graph.Context{UID: 1000, PID: nil, Privileged: true, Trace: false},
		Verdict:       graph.VerdictBroken,
		RootCause: &graph.Finding{
			Stage:      graph.StageWireGuard,
			Code:       "WG_NO_ALLOWED_IP",
			Confidence: graph.ConfidenceConfirmed,
			Summary:    "10.8.0.20 is not in any peer's AllowedIPs on wg0",
			Evidence:   []string{"e3", "e4", "e5"},
			Suggestion: "add 10.8.0.20/32 to the peer's AllowedIPs",
		},
		Stages: []graph.StageResult{
			{ID: graph.StageProxy, Status: graph.StatusOK, Summary: "none applies"},
			{ID: graph.StageDNS, Status: graph.StatusOK, Summary: "10.8.0.20 via 10.8.0.1 (wg0)"},
			{ID: graph.StageRoute, Status: graph.StatusOK, Summary: "dev wg0, table main"},
			{ID: graph.StageWireGuard, Status: graph.StatusBroken, Summary: "10.8.0.20 is not in any peer's AllowedIPs on wg0"},
			{ID: graph.StageNFTables, Status: graph.StatusSkipped},
			{ID: graph.StageMTU, Status: graph.StatusSkipped},
			{ID: graph.StageTCP, Status: graph.StatusSkipped},
		},
		Evidence: []graph.Evidence{
			{ID: "e3", Kind: graph.EvidenceState, Source: "route", Detail: "route selects wg0"},
			{ID: "e4", Kind: graph.EvidenceState, Source: "wireguard", Detail: "wg0 AllowedIPs: 10.8.0.1/32, 10.9.0.0/24"},
			{ID: "e5", Kind: graph.EvidenceProbe, Source: "socket", Detail: "probe send failed: ENOKEY"},
		},
		Secondary:  []graph.Finding{},
		Warnings:   []graph.Warning{},
		DurationMs: 840,
	}
}

// okClean is a healthy path with one non-fatal warning (an unused second peer).
func okClean() *graph.Report {
	return &graph.Report{
		SchemaVersion: graph.SchemaVersion,
		Target:        graph.Target{Host: "db.corp.example", Port: 5432},
		Context:       graph.Context{UID: 1000, PID: intptr(4242), Privileged: true, Trace: false},
		Verdict:       graph.VerdictOK,
		RootCause:     nil,
		Stages: []graph.StageResult{
			{ID: graph.StageProxy, Status: graph.StatusOK, Summary: "none applies"},
			{ID: graph.StageDNS, Status: graph.StatusOK, Summary: "10.8.0.20 via 10.8.0.1 (wg0)"},
			{ID: graph.StageRoute, Status: graph.StatusOK, Summary: "dev wg0, table main"},
			{ID: graph.StageWireGuard, Status: graph.StatusOK, Summary: "handshake fresh, 1 peer"},
			{ID: graph.StageNFTables, Status: graph.StatusOK, Summary: "no matching drop"},
			{ID: graph.StageMTU, Status: graph.StatusOK, Summary: "1420 ok to 1420"},
			{ID: graph.StageTCP, Status: graph.StatusOK, Summary: "connect ok in 12ms"},
		},
		Evidence: []graph.Evidence{
			{ID: "e1", Kind: graph.EvidenceProbe, Source: "socket", Detail: "connect ok in 12ms"},
		},
		Warnings: []graph.Warning{
			{Stage: graph.StageWireGuard, Code: "WG_PEER_NO_HANDSHAKE", Summary: "second peer has no handshake (unused by target)"},
		},
		DurationMs: 210,
	}
}

// inconclusiveUnknownNFT: probe fails but an unknown nftables stage could
// explain it, so the engine declines to guess (spec §3 rule 7).
func inconclusiveUnknownNFT() *graph.Report {
	return &graph.Report{
		SchemaVersion: graph.SchemaVersion,
		Target:        graph.Target{Host: "10.8.0.20", Port: 5432},
		Context:       graph.Context{UID: 0, PID: nil, Privileged: false, Trace: false},
		Verdict:       graph.VerdictInconclusive,
		RootCause:     nil,
		LastOKStage:   stageptr(graph.StageRoute),
		Stages: []graph.StageResult{
			{ID: graph.StageProxy, Status: graph.StatusOK, Summary: "none applies"},
			{ID: graph.StageDNS, Status: graph.StatusOK, Summary: "literal address"},
			{ID: graph.StageRoute, Status: graph.StatusOK, Summary: "dev eth0, table main"},
			{ID: graph.StageWireGuard, Status: graph.StatusSkipped},
			{ID: graph.StageNFTables, Status: graph.StatusUnknown, Summary: "needs CAP_NET_ADMIN to read ruleset"},
			{ID: graph.StageMTU, Status: graph.StatusOK, Summary: "1500 ok to 1500"},
			{ID: graph.StageTCP, Status: graph.StatusBroken, Summary: "connect timed out"},
		},
		Evidence: []graph.Evidence{
			{ID: "e1", Kind: graph.EvidenceProbe, Source: "socket", Detail: "connect timed out after 5s"},
			{ID: "e2", Kind: graph.EvidenceState, Source: "nftables", Detail: "ruleset unreadable (EPERM)"},
		},
		Secondary:  []graph.Finding{},
		Warnings:   []graph.Warning{},
		DurationMs: 5120,
	}
}
