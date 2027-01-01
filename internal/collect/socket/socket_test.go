package socket

import (
	"context"
	"syscall"
	"testing"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name   string
		out    Outcome
		status graph.Status
		code   string
	}{
		{"ok", Outcome{OK: true, DurationMs: 12}, graph.StatusOK, ""},
		{"refused", Outcome{Errno: syscall.ECONNREFUSED}, graph.StatusBroken, "TCP_REFUSED"},
		{"net unreach", Outcome{Errno: syscall.ENETUNREACH}, graph.StatusBroken, "TCP_UNREACHABLE"},
		{"host unreach", Outcome{Errno: syscall.EHOSTUNREACH}, graph.StatusBroken, "TCP_UNREACHABLE"},
		{"timeout flag", Outcome{Timeout: true, DurationMs: 5000}, graph.StatusBroken, "TCP_TIMEOUT"},
		{"etimedout", Outcome{Errno: syscall.ETIMEDOUT}, graph.StatusBroken, "TCP_TIMEOUT"},
		{"other", Outcome{Err: "weird"}, graph.StatusBroken, "TCP_ERROR"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Classify(c.out)
			if r.Status != c.status || r.Code != c.code {
				t.Errorf("Classify(%+v) = status %s code %q, want %s %q", c.out, r.Status, r.Code, c.status, c.code)
			}
			if r.Detail == "" {
				t.Error("detail should never be empty")
			}
		})
	}
}

type fakeDialer struct{ out Outcome }

func (f fakeDialer) Dial(context.Context, string, time.Duration) Outcome { return f.out }

func TestProbeUsesDialer(t *testing.T) {
	r := Probe(context.Background(), fakeDialer{Outcome{Errno: syscall.ECONNREFUSED}}, "10.8.0.20:5432", time.Second)
	if r.Code != "TCP_REFUSED" {
		t.Errorf("Probe code = %q, want TCP_REFUSED", r.Code)
	}
}
