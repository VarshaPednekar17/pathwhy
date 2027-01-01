package route

import (
	"context"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

func ptr(i int) *int { return &i }

func collectorWith(key string, res sys.Result) Collector {
	return Collector{Exec: sys.NewReplay(map[string]sys.Result{key: res})}
}

const getKey = "ip -j route get 10.8.0.20 ipproto tcp dport 5432 uid 1000"

func TestGetOK(t *testing.T) {
	c := collectorWith(getKey, sys.Result{
		Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2","flags":[]}]`),
	})
	info, err := c.Get(context.Background(), "10.8.0.20", ptr(1000), 5432)
	if err != nil {
		t.Fatal(err)
	}
	if info.Outcome != OutcomeOK || info.Broken() {
		t.Errorf("outcome=%s broken=%v, want ok/false", info.Outcome, info.Broken())
	}
	if info.Dev != "wg0" {
		t.Errorf("dev=%q want wg0", info.Dev)
	}
	if info.Code() != "" {
		t.Errorf("ok route should have no code, got %q", info.Code())
	}
}

func TestGetBlackhole(t *testing.T) {
	c := collectorWith(getKey, sys.Result{
		Stdout: []byte(`[{"type":"blackhole","dst":"10.8.0.20","dev":"lo","table":"100"}]`),
	})
	info, _ := c.Get(context.Background(), "10.8.0.20", ptr(1000), 5432)
	if info.Outcome != OutcomeBlackhole || !info.Broken() {
		t.Fatalf("outcome=%s broken=%v, want blackhole/true", info.Outcome, info.Broken())
	}
	if info.Code() != "ROUTE_BLACKHOLE" {
		t.Errorf("code=%q want ROUTE_BLACKHOLE", info.Code())
	}
}

func TestGetNoRoute(t *testing.T) {
	c := collectorWith(getKey, sys.Result{Stdout: []byte(`[]`)})
	info, _ := c.Get(context.Background(), "10.8.0.20", ptr(1000), 5432)
	if info.Outcome != OutcomeNone || info.Code() != "ROUTE_NONE" {
		t.Errorf("outcome=%s code=%s, want none/ROUTE_NONE", info.Outcome, info.Code())
	}
}

func TestGetStderrUnreachable(t *testing.T) {
	c := collectorWith(getKey, sys.Result{
		Stderr: []byte("RTNETLINK answers: Network is unreachable"), ExitCode: 2,
	})
	info, _ := c.Get(context.Background(), "10.8.0.20", ptr(1000), 5432)
	if info.Outcome != OutcomeUnreachable || !info.Broken() || info.Code() != "ROUTE_NONE" {
		t.Errorf("outcome=%s code=%s broken=%v", info.Outcome, info.Code(), info.Broken())
	}
}

func TestGetStderrProhibit(t *testing.T) {
	c := collectorWith(getKey, sys.Result{
		Stderr: []byte("RTNETLINK answers: Permission denied"), ExitCode: 2,
	})
	info, _ := c.Get(context.Background(), "10.8.0.20", ptr(1000), 5432)
	if info.Outcome != OutcomeProhibit || info.Code() != "ROUTE_PROHIBIT" {
		t.Errorf("outcome=%s code=%s, want prohibit/ROUTE_PROHIBIT", info.Outcome, info.Code())
	}
}

func TestGetUnrecordedFailsLoudly(t *testing.T) {
	c := collectorWith("some other key", sys.Result{})
	if _, err := c.Get(context.Background(), "10.8.0.20", ptr(1000), 5432); err == nil {
		t.Error("expected replay to error on an unrecorded command")
	}
}
