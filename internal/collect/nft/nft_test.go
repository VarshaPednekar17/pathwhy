package nft

import (
	"context"
	"fmt"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// ruleset builds an `nft -j list ruleset` body with one output rule: a match on
// tcp dport == matchPort followed by the given verdict ("drop"/"reject"/"accept").
func ruleset(matchPort int, verdict string) string {
	return fmt.Sprintf(`{"nftables":[
      {"metainfo":{"version":"1.0"}},
      {"table":{"family":"inet","name":"filter","handle":1}},
      {"chain":{"family":"inet","table":"filter","name":"output","type":"filter","hook":"output","prio":0,"policy":"accept"}},
      {"rule":{"family":"inet","table":"filter","chain":"output","handle":7,
        "expr":[
          {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%d}},
          {"%s":null}
        ]}}
    ]}`, matchPort, verdict)
}

func check(t *testing.T, body string, dport int) Result {
	t.Helper()
	c := Collector{Exec: sys.NewReplay(map[string]sys.Result{
		"nft -j list ruleset": {Stdout: []byte(body)},
	})}
	return c.Check(context.Background(), dport)
}

// F08: an output rule drops the target port.
func TestF08_Drop(t *testing.T) {
	res := check(t, ruleset(5432, "drop"), 5432)
	if res.Finding == nil || res.Finding.Code != "NFT_DROP" {
		t.Fatalf("expected NFT_DROP, got %+v", res.Finding)
	}
	if res.Finding.Confidence != graph.ConfidenceLikely {
		t.Errorf("confidence = %q, want likely (no --trace)", res.Finding.Confidence)
	}
}

func TestReject(t *testing.T) {
	res := check(t, ruleset(443, "reject"), 443)
	if res.Finding == nil || res.Finding.Code != "NFT_REJECT" {
		t.Fatalf("expected NFT_REJECT, got %+v", res.Finding)
	}
}

// C03: the firewall drops a DIFFERENT port; the target is not matched -> ok.
func TestC03_UnrelatedRule(t *testing.T) {
	res := check(t, ruleset(9999, "drop"), 5432)
	if res.Finding != nil {
		t.Fatalf("a rule for another port must not match: %+v", res.Finding)
	}
	if res.Stage.Status != graph.StatusOK {
		t.Errorf("stage = %s, want ok", res.Stage.Status)
	}
}

// An accept rule is not a drop.
func TestAcceptNotFlagged(t *testing.T) {
	res := check(t, ruleset(5432, "accept"), 5432)
	if res.Finding != nil {
		t.Fatalf("accept must not be flagged: %+v", res.Finding)
	}
}

// A dport range/set covering the target matches.
func TestRangeCovers(t *testing.T) {
	body := `{"nftables":[{"rule":{"family":"inet","table":"f","chain":"output","handle":3,
      "expr":[
        {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"range":[5000,6000]}}},
        {"drop":null}
      ]}}]}`
	if res := check(t, body, 5432); res.Finding == nil || res.Finding.Code != "NFT_DROP" {
		t.Fatalf("range should match, got %+v", res.Finding)
	}
	if res := check(t, body, 7000); res.Finding != nil {
		t.Fatalf("out-of-range port must not match: %+v", res.Finding)
	}
}

// A blanket drop on the path (no dport constraint) still applies to the target.
func TestBlanketDrop(t *testing.T) {
	body := `{"nftables":[{"rule":{"family":"inet","table":"f","chain":"output","handle":2,
      "expr":[{"drop":null}]}}]}`
	if res := check(t, body, 5432); res.Finding == nil || res.Finding.Code != "NFT_DROP" {
		t.Fatalf("blanket drop should match, got %+v", res.Finding)
	}
}

// nft not readable -> unknown (never a false ok).
func TestNftUnreadable(t *testing.T) {
	c := Collector{Exec: sys.NewReplay(map[string]sys.Result{
		"nft -j list ruleset": {ExitCode: 1, Stderr: []byte("permission denied")},
	})}
	res := c.Check(context.Background(), 5432)
	if res.Stage.Status != graph.StatusUnknown {
		t.Fatalf("unreadable nft should be unknown, got %s", res.Stage.Status)
	}
}

// --- trace lifecycle ---------------------------------------------------------

func TestStaleTableSweep(t *testing.T) {
	names := []string{
		"filter",                // not ours
		TableName(111),          // dead -> stale
		TableName(222),          // alive -> keep
		TableName(999),          // self -> keep
		"pathwhy_trace_notanum", // malformed -> ignore
	}
	alive := func(pid int) bool { return pid == 222 }
	got := staleTables(names, alive, 999)
	if len(got) != 1 || got[0] != TableName(111) {
		t.Fatalf("stale sweep = %v, want [%s]", got, TableName(111))
	}
}

func TestTableNameAndParse(t *testing.T) {
	if TableName(1234) != "pathwhy_trace_1234" {
		t.Fatalf("TableName = %q", TableName(1234))
	}
	out := "table inet filter\ntable inet pathwhy_trace_1234\ntable ip nat\n"
	names := parseTableNames(out)
	if len(names) != 3 || names[1] != "pathwhy_trace_1234" {
		t.Fatalf("parseTableNames = %v", names)
	}
}

// Delete issues the right nft command (and is safe to call on any exit path).
func TestTraceDelete(t *testing.T) {
	rec := &recordExec{}
	Tracer{Exec: rec, PID: 4242}.Delete(context.Background())
	want := "nft delete table inet pathwhy_trace_4242"
	if len(rec.calls) != 1 || rec.calls[0] != want {
		t.Fatalf("Delete ran %v, want [%q]", rec.calls, want)
	}
}

// recordExec captures the commands issued (for the destructive trace paths).
type recordExec struct{ calls []string }

func (r *recordExec) Run(_ context.Context, name string, args ...string) (sys.Result, error) {
	r.calls = append(r.calls, sys.Key(name, args...))
	return sys.Result{}, nil
}
