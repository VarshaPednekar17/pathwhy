package mtu

import (
	"context"
	"strconv"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// ExecPinger is the real Pinger: `ping -M do -s <payload> -c 1 -W <wait> <addr>`.
// It is used by the CLI; tests use a fake Pinger, so the exact output parsing is
// a design assumption until the lab confirms it (docs/deviations.md, MTU-01).
type ExecPinger struct {
	Exec    sys.Exec
	WaitSec int // per-probe timeout (default 1)
}

func (p ExecPinger) Ping(ctx context.Context, addr string, payload int, df bool) PingResult {
	wait := p.WaitSec
	if wait == 0 {
		wait = 1
	}
	args := []string{"-c", "1", "-W", strconv.Itoa(wait)}
	if df {
		args = append(args, "-M", "do")
	}
	args = append(args, "-s", strconv.Itoa(payload), addr)

	res, err := p.Exec.Run(ctx, "ping", args...)
	if err != nil {
		return PingResult{Err: err.Error()}
	}
	out := strings.ToLower(string(res.Stdout) + "\n" + string(res.Stderr))
	r := PingResult{}
	switch {
	case strings.Contains(out, "frag needed"), strings.Contains(out, "fragmentation needed"):
		r.FragNeeded = true
	case strings.Contains(out, "message too long"):
		// The probe is larger than this host's egress interface MTU, so the
		// kernel refuses to emit it (EMSGSIZE, "message too long") rather than it
		// vanishing on the path: a local size cap, not a path black hole.
		r.LocalLimit = true
	}
	if strings.Contains(out, " 0% packet loss") {
		r.Replied = true
	}
	return r
}
