// Package nft inspects the nftables ruleset via `nft -j list ruleset`, behind
// the sys.Exec interface so tests replay recorded JSON (spec §3). Without
// --trace a matching drop/reject rule is reported at most `likely` (spec §3);
// the optional --trace path (see trace.go) upgrades a confirmed verdict.
package nft

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Collector reads the ruleset through an injected Exec.
type Collector struct {
	Exec sys.Exec
}

// Result is the collector's contribution for the nftables stage.
type Result struct {
	Stage    graph.StageResult
	Finding  *graph.Finding
	Evidence []graph.EvItem
}

// Check lists the ruleset and looks for a drop/reject rule that would match a
// TCP connection to dport. confidence is `likely` (static match); --trace
// confirms. A ruleset that matches nothing yields an ok stage.
func (c Collector) Check(ctx context.Context, dport int) Result {
	res, err := c.Exec.Run(ctx, "nft", "-j", "list", "ruleset")
	if err != nil || res.ExitCode != 0 {
		// nft absent or unreadable: cannot inspect, report unknown (the engine
		// keeps this from being a false "ok").
		return Result{Stage: graph.StageResult{ID: graph.StageNFTables, Status: graph.StatusUnknown, Summary: "nftables not readable"}}
	}
	m := matchDropReject(res.Stdout, dport)
	ev := []graph.EvItem{{Kind: graph.EvidenceState, Source: "nftables", Detail: m.detail}}
	if m.code == "" {
		return Result{Stage: graph.StageResult{ID: graph.StageNFTables, Status: graph.StatusOK, Summary: "no matching drop/reject"}, Evidence: ev}
	}
	summary := fmt.Sprintf("a %s rule matches tcp dport %d (%s/%s/%s)", verbFor(m.code), dport, m.family, m.table, m.chain)
	return Result{
		Stage: graph.StageResult{ID: graph.StageNFTables, Status: graph.StatusBroken, Summary: summary},
		Finding: &graph.Finding{Stage: graph.StageNFTables, Code: m.code, Confidence: graph.ConfidenceLikely, Summary: summary,
			Suggestion: fmt.Sprintf("re-run with --trace to confirm, then remove or amend the %s rule (handle %d)", verbFor(m.code), m.handle)},
		Evidence: ev,
	}
}

type match struct {
	code                 string // NFT_DROP | NFT_REJECT | ""
	family, table, chain string
	handle               int
	detail               string
}

// --- ruleset JSON (only the fields we need) ----------------------------------

type rulesetDoc struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

type ruleObj struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Chain  string            `json:"chain"`
	Handle int               `json:"handle"`
	Expr   []json.RawMessage `json:"expr"`
}

func matchDropReject(stdout []byte, dport int) match {
	var doc rulesetDoc
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return match{detail: "unparseable nft -j output"}
	}
	seen := 0
	for _, el := range doc.Nftables {
		raw, ok := el["rule"]
		if !ok {
			continue
		}
		seen++
		var r ruleObj
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		verdict, hasDport, dportMatches := scanExpr(r.Expr, dport)
		if verdict == "" {
			continue
		}
		// A terminal drop/reject counts when it either explicitly matches our
		// dport, or matches the whole path (no dport constraint at all).
		if hasDport && !dportMatches {
			continue
		}
		code := "NFT_DROP"
		if verdict == "reject" {
			code = "NFT_REJECT"
		}
		return match{
			code: code, family: r.Family, table: r.Table, chain: r.Chain, handle: r.Handle,
			detail: fmt.Sprintf("%s rule in %s/%s/%s (handle %d) matches tcp dport %d", verdict, r.Family, r.Table, r.Chain, r.Handle, dport),
		}
	}
	return match{detail: fmt.Sprintf("scanned %d rules; none drop/reject tcp dport %d", seen, dport)}
}

// scanExpr returns the terminal verdict ("drop"/"reject"/""), whether the rule
// constrains tcp dport at all, and whether that constraint includes dport.
func scanExpr(exprs []json.RawMessage, dport int) (verdict string, hasDport, dportMatches bool) {
	for _, e := range exprs {
		var obj map[string]json.RawMessage
		if json.Unmarshal(e, &obj) != nil {
			continue
		}
		if _, ok := obj["drop"]; ok {
			verdict = "drop"
		}
		if _, ok := obj["reject"]; ok {
			verdict = "reject"
		}
		if raw, ok := obj["match"]; ok {
			if isDport, covers := matchIsDport(raw, dport); isDport {
				hasDport = true
				if covers {
					dportMatches = true
				}
			}
		}
	}
	return verdict, hasDport, dportMatches
}

type matchExpr struct {
	Op    string          `json:"op"`
	Left  json.RawMessage `json:"left"`
	Right json.RawMessage `json:"right"`
}

type payloadLeft struct {
	Payload struct {
		Protocol string `json:"protocol"`
		Field    string `json:"field"`
	} `json:"payload"`
}

// matchIsDport reports whether a match expression constrains tcp/udp dport, and
// whether dport falls within the right-hand value (number, range or set).
func matchIsDport(raw json.RawMessage, dport int) (isDport, covers bool) {
	var m matchExpr
	if json.Unmarshal(raw, &m) != nil {
		return false, false
	}
	var pl payloadLeft
	if json.Unmarshal(m.Left, &pl) != nil || pl.Payload.Field != "dport" {
		return false, false
	}
	return true, rightCovers(m.Right, dport)
}

// rightCovers handles a bare number, a {"range":[lo,hi]}, or a set [a,b,...].
func rightCovers(right json.RawMessage, dport int) bool {
	var n int
	if json.Unmarshal(right, &n) == nil {
		return n == dport
	}
	var rng struct {
		Range []int `json:"range"`
	}
	if json.Unmarshal(right, &rng) == nil && len(rng.Range) == 2 {
		return dport >= rng.Range[0] && dport <= rng.Range[1]
	}
	var set []int
	if json.Unmarshal(right, &set) == nil {
		for _, v := range set {
			if v == dport {
				return true
			}
		}
	}
	return false
}

func verbFor(code string) string {
	if code == "NFT_REJECT" {
		return "reject"
	}
	return "drop"
}

// Checker is the nftables stage interface the engine depends on (Collector
// implements it; tests inject a fake).
type Checker interface {
	Check(ctx context.Context, dport int) Result
}
