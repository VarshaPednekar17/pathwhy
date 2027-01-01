package proxy

import (
	"context"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

func TestSchemeFor(t *testing.T) {
	cases := []struct {
		port     int
		override string
		want     string
	}{
		{443, "", "https"},
		{80, "", "http"},
		{5432, "", ""},
		{5432, "https", "https"},
		{80, "https", "https"},
	}
	for _, c := range cases {
		if got := SchemeFor(c.port, c.override); got != c.want {
			t.Errorf("SchemeFor(%d,%q)=%q want %q", c.port, c.override, got, c.want)
		}
	}
}

func TestProxyVarPrecedence(t *testing.T) {
	// http ignores uppercase HTTP_PROXY.
	env := map[string]string{"HTTP_PROXY": "http://up:8080", "all_proxy": "http://all:1"}
	if v, name := proxyVarFor("http", env); name != "all_proxy" || v != "http://all:1" {
		t.Errorf("http should ignore HTTP_PROXY, got %q/%q", v, name)
	}
	// https honors lowercase first, then uppercase.
	env = map[string]string{"HTTPS_PROXY": "http://up:8080"}
	if _, name := proxyVarFor("https", env); name != "HTTPS_PROXY" {
		t.Errorf("want HTTPS_PROXY, got %q", name)
	}
	env = map[string]string{"https_proxy": "http://lo:8080", "HTTPS_PROXY": "http://up:8080"}
	if _, name := proxyVarFor("https", env); name != "https_proxy" {
		t.Errorf("lowercase should win, got %q", name)
	}
	// other scheme ("") only uses all_proxy.
	env = map[string]string{"https_proxy": "http://x:1", "all_proxy": "http://all:1"}
	if _, name := proxyVarFor("", env); name != "all_proxy" {
		t.Errorf("empty scheme should only use all_proxy, got %q", name)
	}
}

func TestMatchNoProxy(t *testing.T) {
	cases := []struct {
		host, noProxy string
		want          bool
	}{
		{"db.corp.example", "corp.example", true},
		{"db.corp.example", ".corp.example", true},
		{"db.corp.example", "corp.example,other.net", true},
		{"db.corp.example", "other.net", false},
		{"db.corp.example", "*", true},
		{"corp.example", "corp.example", true},
		{"evilcorp.example", "corp.example", false}, // suffix must be on a dot boundary
		{"10.0.0.1", "10.0.0.1", true},
	}
	for _, c := range cases {
		if got := matchNoProxy(c.host, c.noProxy); got != c.want {
			t.Errorf("matchNoProxy(%q,%q)=%v want %v", c.host, c.noProxy, got, c.want)
		}
	}
}

type fakeDialer struct{ out socket.Outcome }

func (f fakeDialer) Dial(context.Context, string, time.Duration) socket.Outcome { return f.out }

// F01: https_proxy points to a dead address -> proxy / PROXY_UNREACHABLE.
func TestCheckF01ProxyUnreachable(t *testing.T) {
	env := map[string]string{"https_proxy": "http://user:" + secretPass + "@192.0.2.1:8080"}
	r := Check(context.Background(), fakeDialer{socket.Outcome{Timeout: true, DurationMs: 2000}},
		graph.Target{Host: "db.corp.example", Port: 443}, "https", env, time.Second)

	if !r.Applies || r.Finding == nil {
		t.Fatalf("expected an applying, broken proxy; got %+v", r)
	}
	if r.Finding.Code != "PROXY_UNREACHABLE" {
		t.Errorf("code = %q, want PROXY_UNREACHABLE", r.Finding.Code)
	}
	if c := r.Finding.Confidence; c != graph.ConfidenceConfirmed && c != graph.ConfidenceLikely {
		t.Errorf("confidence = %q, want confirmed/likely", c)
	}
	assertNoCreds(t, r)
}

func TestCheckProxyRefusedConfirmed(t *testing.T) {
	env := map[string]string{"https_proxy": "http://10.0.0.9:3128"}
	r := Check(context.Background(), fakeDialer{socket.Outcome{Errno: syscall.ECONNREFUSED}},
		graph.Target{Host: "h", Port: 443}, "https", env, time.Second)
	if r.Finding == nil || r.Finding.Code != "PROXY_REFUSED" || r.Finding.Confidence != graph.ConfidenceConfirmed {
		t.Errorf("want PROXY_REFUSED/confirmed, got %+v", r.Finding)
	}
}

// C02: dead proxy set, but no_proxy covers the target -> proxy does not apply.
func TestCheckC02NoProxyCovers(t *testing.T) {
	env := map[string]string{
		"https_proxy": "http://user:" + secretPass + "@192.0.2.1:8080",
		"no_proxy":    "corp.example",
	}
	r := Check(context.Background(), fakeDialer{socket.Outcome{Timeout: true}},
		graph.Target{Host: "db.corp.example", Port: 443}, "https", env, time.Second)

	if r.Applies {
		t.Errorf("no_proxy should make the proxy not apply; got Applies=true")
	}
	if r.Stage.Status != graph.StatusOK {
		t.Errorf("proxy stage should be ok, got %s", r.Stage.Status)
	}
	if !strings.Contains(r.Stage.Summary, "no_proxy") {
		t.Errorf("summary should mention no_proxy, got %q", r.Stage.Summary)
	}
	assertNoCreds(t, r)
}

func TestCheckReachableProxyUntestsTarget(t *testing.T) {
	env := map[string]string{"https_proxy": "http://user:" + secretPass + "@10.0.0.9:3128"}
	r := Check(context.Background(), fakeDialer{socket.Outcome{OK: true, DurationMs: 5}},
		graph.Target{Host: "h", Port: 443}, "https", env, time.Second)
	if !r.Applies || !r.TargetUntested || r.Stage.Status != graph.StatusOK {
		t.Errorf("reachable proxy should be ok + TargetUntested, got %+v", r)
	}
	assertNoCreds(t, r)
}

// assertNoCreds fails if either credential appears anywhere in the Result.
func assertNoCreds(t *testing.T, r Result) {
	t.Helper()
	blob := r.Stage.Summary + " | " + r.EvidenceDetail + " | " + r.DisplayURL + " | " + r.Endpoint
	if r.Finding != nil {
		blob += " | " + r.Finding.Summary + " | " + r.Finding.Suggestion
	}
	for _, sec := range []string{secretPass, secretUser} {
		if strings.Contains(blob, sec) {
			t.Errorf("CREDENTIAL LEAK: %q appears in proxy Result: %q", sec, blob)
		}
	}
}
