package mtu

import (
	"context"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// cannedExec returns a fixed Result for any command, mimicking sys.realExec:
// a non-zero ping exit is surfaced as ExitCode, never as a Go error.
type cannedExec struct {
	stdout, stderr string
	exit           int
}

func (c cannedExec) Run(context.Context, string, ...string) (sys.Result, error) {
	return sys.Result{Stdout: []byte(c.stdout), Stderr: []byte(c.stderr), ExitCode: c.exit}, nil
}

// A DF probe larger than the egress interface MTU makes ping print
// "local error: message too long" and exit non-zero. The parser must read that
// as a local size cap (LocalLimit), not as a silent drop.
func TestExecPinger_MessageTooLong(t *testing.T) {
	p := ExecPinger{Exec: cannedExec{
		stderr: "ping: local error: message too long, mtu=1420\n",
		stdout: "PING 10.0.0.1 (10.0.0.1) 1400(1428) bytes of data.\n\n" +
			"--- 10.0.0.1 ping statistics ---\n" +
			"1 packets transmitted, 0 received, +1 errors, 100% packet loss, time 0ms\n",
		exit: 1,
	}}
	r := p.Ping(context.Background(), "10.0.0.1", 1400, true)
	if !r.LocalLimit {
		t.Fatalf("expected LocalLimit for 'message too long', got %+v", r)
	}
	if r.Replied || r.FragNeeded {
		t.Fatalf("message-too-long is neither a reply nor frag-needed: %+v", r)
	}
}

// A successful echo: " 0% packet loss" -> Replied, and not mistaken for
// "100% packet loss".
func TestExecPinger_Reply(t *testing.T) {
	p := ExecPinger{Exec: cannedExec{
		stdout: "64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.5 ms\n" +
			"1 packets transmitted, 1 received, 0% packet loss, time 0ms\n",
	}}
	r := p.Ping(context.Background(), "10.0.0.1", 120, true)
	if !r.Replied || r.LocalLimit || r.FragNeeded {
		t.Fatalf("expected a plain reply, got %+v", r)
	}
}

// A fragmentation-needed reply means PMTUD signalling works.
func TestExecPinger_FragNeeded(t *testing.T) {
	p := ExecPinger{Exec: cannedExec{
		stdout: "From 10.0.0.9 icmp_seq=1 Frag needed and DF set (mtu = 1300)\n" +
			"1 packets transmitted, 0 received, 100% packet loss, time 0ms\n",
		exit: 1,
	}}
	r := p.Ping(context.Background(), "10.0.0.1", 1400, true)
	if !r.FragNeeded {
		t.Fatalf("expected FragNeeded, got %+v", r)
	}
	if r.Replied || r.LocalLimit {
		t.Fatalf("frag-needed is not a reply or local limit: %+v", r)
	}
}
