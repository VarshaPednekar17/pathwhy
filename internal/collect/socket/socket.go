// Package socket runs the end-to-end TCP connect probe and classifies the
// result into a pathwhy finding code (spec §3 collector table).
package socket

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// Outcome is the raw result of one connect attempt, independent of diagnosis.
type Outcome struct {
	OK         bool
	Errno      syscall.Errno // 0 when OK or when the error carried no errno
	Timeout    bool
	DurationMs int64
	Err        string // human-readable error, empty when OK
}

// Dialer performs one TCP connect. The real implementation talks to the
// network; tests inject a fake so socket classification is tested without it.
type Dialer interface {
	Dial(ctx context.Context, addr string, timeout time.Duration) Outcome
}

// NetDialer is the real Dialer.
type NetDialer struct{}

// Dial connects to addr (host:port) and extracts the errno on failure.
func (NetDialer) Dial(ctx context.Context, addr string, timeout time.Duration) Outcome {
	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	dur := time.Since(start).Milliseconds()
	if err == nil {
		_ = conn.Close()
		return Outcome{OK: true, DurationMs: dur}
	}
	o := Outcome{DurationMs: dur, Err: err.Error()}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		o.Errno = errno
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		o.Timeout = true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		o.Timeout = true
	}
	return o
}

// Result is the diagnosed probe: an outcome plus the stage status, a finding
// code, and a one-line evidence detail.
type Result struct {
	Outcome Outcome
	Status  graph.Status
	Code    string // "" when OK
	Detail  string
}

// Probe dials addr and classifies the outcome.
func Probe(ctx context.Context, d Dialer, addr string, timeout time.Duration) Result {
	return Classify(d.Dial(ctx, addr, timeout))
}

// Classify turns a raw Outcome into a Result. Exported so the engine and tests
// can classify recorded outcomes directly.
func Classify(o Outcome) Result {
	if o.OK {
		return Result{Outcome: o, Status: graph.StatusOK, Detail: fmt.Sprintf("connect ok in %dms", o.DurationMs)}
	}
	code, detail := diagnose(o)
	return Result{Outcome: o, Status: graph.StatusBroken, Code: code, Detail: detail}
}

func diagnose(o Outcome) (code, detail string) {
	switch {
	case o.Errno == syscall.ECONNREFUSED:
		return "TCP_REFUSED", "connect refused (ECONNREFUSED)"
	case o.Errno == syscall.ENETUNREACH:
		return "TCP_UNREACHABLE", "network unreachable (ENETUNREACH)"
	case o.Errno == syscall.EHOSTUNREACH:
		return "TCP_UNREACHABLE", "host unreachable (EHOSTUNREACH)"
	case o.Timeout || o.Errno == syscall.ETIMEDOUT:
		return "TCP_TIMEOUT", fmt.Sprintf("connect timed out after %dms", o.DurationMs)
	default:
		// Unknown failure: name it but don't invent a specific code.
		d := o.Err
		if d == "" {
			d = "connect failed"
		}
		return "TCP_ERROR", d
	}
}
