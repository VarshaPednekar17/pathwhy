package engine_test

import (
	"context"
	"strings"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/engine"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/render"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Credentials embedded in the proxy env for these tests. They must never appear
// in any rendered output.
const (
	proxyPass = "pr0xyP@ssw0rd"
	proxyUser = "proxy-access-key"
)

func runProxy(t *testing.T, target graph.Target, env map[string]string, dial socket.Outcome, routeOut sys.Result) *graph.Report {
	t.Helper()
	u := 1000
	rep, err := engine.Run(context.Background(), engine.Options{
		Target:   target,
		Context:  graph.Context{UID: 1000, Privileged: true},
		ProbeUID: &u,
		ProxyEnv: env,
		Exec:     sys.NewReplay(map[string]sys.Result{"ip -j route get 10.8.0.20 ipproto tcp dport 443 uid 1000": routeOut}),
		Dialer:   fakeDialer{dial},
		Resolver: fakeResolver{[]string{"10.8.0.20"}},
		Now:      fakeClock(),
	})
	if err != nil {
		t.Fatalf("engine.Run: %v", err)
	}
	return rep
}

// F01: https_proxy points to a dead address -> proxy / PROXY_UNREACHABLE.
func TestF01_ProxyUnreachable(t *testing.T) {
	env := map[string]string{"https_proxy": "http://" + proxyUser + ":" + proxyPass + "@192.0.2.1:8080"}
	rep := runProxy(t, graph.Target{Host: "db.corp.example", Port: 443}, env,
		socket.Outcome{Timeout: true, DurationMs: 2000}, sys.Result{})

	scoreLike(t, rep, graph.VerdictBroken, graph.StageProxy, "PROXY_UNREACHABLE")
	if stageStatus(rep, graph.StageProxy) != graph.StatusBroken {
		t.Error("proxy stage should be broken")
	}
	// Later stages are untested when the proxy is the root cause.
	if stageStatus(rep, graph.StageTCP) != graph.StatusSkipped {
		t.Errorf("tcp should be skipped, got %s", stageStatus(rep, graph.StageTCP))
	}
	assertOutputHasNoCreds(t, rep)
}

// C02: dead proxy set, but no_proxy covers the target -> ok (proxy skipped,
// target probed directly and succeeds).
func TestC02_NoProxyCovers(t *testing.T) {
	env := map[string]string{
		"https_proxy": "http://" + proxyUser + ":" + proxyPass + "@192.0.2.1:8080",
		"no_proxy":    "corp.example",
	}
	okRoute := sys.Result{Stdout: []byte(`[{"dst":"10.8.0.20","dev":"eth0","prefsrc":"10.0.0.2"}]`)}
	rep := runProxy(t, graph.Target{Host: "db.corp.example", Port: 443}, env,
		socket.Outcome{OK: true, DurationMs: 9}, okRoute)

	scoreLike(t, rep, graph.VerdictOK, "", "")
	if !strings.Contains(stageSummary(rep, graph.StageProxy), "no_proxy") {
		t.Errorf("proxy summary should mention no_proxy, got %q", stageSummary(rep, graph.StageProxy))
	}
	assertOutputHasNoCreds(t, rep)
}

// A reachable proxy: ok, but the target itself is flagged untested.
func TestProxyReachableTargetUntested(t *testing.T) {
	env := map[string]string{"https_proxy": "http://" + proxyUser + ":" + proxyPass + "@10.0.0.9:3128"}
	rep := runProxy(t, graph.Target{Host: "db.corp.example", Port: 443}, env,
		socket.Outcome{OK: true, DurationMs: 4}, sys.Result{})
	if rep.Verdict != graph.VerdictOK {
		t.Errorf("verdict = %q, want ok", rep.Verdict)
	}
	if !hasWarning(rep, "PROXY_TARGET_UNTESTED") {
		t.Errorf("expected PROXY_TARGET_UNTESTED warning, got %+v", rep.Warnings)
	}
	assertOutputHasNoCreds(t, rep)
}

// assertOutputHasNoCreds renders the report both ways and fails if any
// credential appears. This is the Task 5 done-check: no creds in text or JSON.
func assertOutputHasNoCreds(t *testing.T, rep *graph.Report) {
	t.Helper()
	jsonOut, err := render.JSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	textOut := render.Text(rep, render.Options{Verbose: true})
	for name, out := range map[string]string{"json": string(jsonOut), "text": textOut} {
		for _, sec := range []string{proxyPass, proxyUser} {
			if strings.Contains(out, sec) {
				t.Errorf("CREDENTIAL LEAK in %s output: %q present:\n%s", name, sec, out)
			}
		}
	}
}

func stageSummary(rep *graph.Report, id graph.Stage) string {
	for _, s := range rep.Stages {
		if s.ID == id {
			return s.Summary
		}
	}
	return ""
}

func hasWarning(rep *graph.Report, code string) bool {
	for _, w := range rep.Warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}
