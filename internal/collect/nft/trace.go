package nft

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// TracePrefix names pathwhy's temporary trace tables. The owning PID is appended
// so a crashed run's table can be swept by a later run (--trace).
const TracePrefix = "pathwhy_trace_"

// TableName is the trace table for a given owner PID.
func TableName(pid int) string { return fmt.Sprintf("%s%d", TracePrefix, pid) }

// Flow identifies the probe packet to trace: the destination address and TCP
// port. Source is left to the kernel's route choice, which is what we probe.
type Flow struct {
	DstIP string
	DPort int
}

// TraceConfirmer confirms, via a live nft trace, whether the probe packet is
// dropped or rejected. The engine injects it only with --trace; a fake stands in
// for it in tests, so the confidence upgrade is proven without root or nft.
type TraceConfirmer interface {
	Confirm(ctx context.Context, flow Flow) (verdict string, captured bool)
}

// Tracer creates, reads and (always) deletes the temporary trace table. It is
// the only part of pathwhy that changes system state, and only with --trace.
type Tracer struct {
	Exec   sys.Exec
	PID    int           // owner pid (usually os.Getpid())
	Dialer socket.Dialer // sends the traced SYN during Confirm (real net dialer)
	Wait   time.Duration // how long to watch the monitor per probe (default 150ms)
}

// SweepStale removes any pathwhy trace table whose owner PID is no longer alive.
// Run at startup so a crashed --trace run never leaves a table behind.
func (t Tracer) SweepStale(ctx context.Context) error {
	res, err := t.Exec.Run(ctx, "nft", "list", "tables")
	if err != nil || res.ExitCode != 0 {
		return err
	}
	for _, name := range staleTables(parseTableNames(string(res.Stdout)), processAlive, t.PID) {
		// inet family is what Begin creates.
		_, _ = t.Exec.Run(ctx, "nft", "delete", "table", "inet", name)
	}
	return nil
}

// Delete removes this run's trace table. Safe to call more than once and on any
// exit path (defer + signal handler both call it).
func (t Tracer) Delete(ctx context.Context) {
	_, _ = t.Exec.Run(ctx, "nft", "delete", "table", "inet", TableName(t.PID))
}

// Begin creates the trace table: an output chain at an early priority whose one
// rule marks the probe flow for tracing (meta nftrace set 1) WITHOUT adding any
// accept or drop of its own. Once marked, `nft monitor trace` reports every
// later rule the packet hits, including a drop in another table.
func (t Tracer) Begin(ctx context.Context, flow Flow) error {
	table := TableName(t.PID)
	daddr := "ip daddr"
	if strings.Contains(flow.DstIP, ":") {
		daddr = "ip6 daddr"
	}
	cmds := [][]string{
		{"add", "table", "inet", table},
		// Priority -300 runs before an ordinary output filter (priority 0), so the
		// mark is set before the drop rule we are trying to observe.
		{"add", "chain", "inet", table, "trace", "{ type filter hook output priority -300; policy accept; }"},
		{"add", "rule", "inet", table, "trace", daddr, flow.DstIP, "tcp", "dport", strconv.Itoa(flow.DPort), "meta", "nftrace", "set", "1"},
	}
	for _, c := range cmds {
		res, err := t.Exec.Run(ctx, "nft", c...)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("nft %s: %s", strings.Join(c, " "), strings.TrimSpace(string(res.Stderr)))
		}
	}
	return nil
}

// Confirm sets up the trace, sends one SYN to the flow while watching
// `nft monitor trace`, tears the table down, and returns the terminal verdict
// the kernel applied to that packet. It always deletes the table, on every path.
// The live capture needs root and a real nft; its parsing is unit-tested via
// ParseTraceVerdict against recorded monitor output.
func (t Tracer) Confirm(ctx context.Context, flow Flow) (string, bool) {
	if err := t.Begin(ctx, flow); err != nil {
		t.Delete(context.Background())
		return "", false
	}
	defer t.Delete(context.Background())

	wait := t.Wait
	if wait <= 0 {
		wait = 150 * time.Millisecond
	}
	mctx, cancel := context.WithCancel(ctx)
	out := make(chan string, 1)
	go func() {
		res, _ := t.Exec.Run(mctx, "nft", "monitor", "trace")
		out <- string(res.Stdout)
	}()

	// Let the monitor attach, send the traced SYN, then let the trace print.
	time.Sleep(wait / 3)
	if t.Dialer != nil {
		_ = t.Dialer.Dial(ctx, net.JoinHostPort(flow.DstIP, strconv.Itoa(flow.DPort)), wait)
	}
	time.Sleep(wait)
	cancel()

	verdict := ParseTraceVerdict(<-out)
	return verdict, verdict != ""
}

// ParseTraceVerdict extracts the strongest terminal verdict from `nft monitor
// trace` output. nft renders a reject as the statement word "reject" followed by
// "(verdict drop)" (reject is a drop plus a response), so the statement token —
// the word just before "(verdict …)", or the trailing token otherwise — is what
// distinguishes reject from a plain drop. A drop outranks a reject outranks an
// accept. Empty when nothing terminal was traced. Pure, so it is unit-tested
// against recorded monitor output without root or nft.
func ParseTraceVerdict(monitorOut string) string {
	best := ""
	rank := map[string]int{"accept": 1, "reject": 2, "drop": 3}
	consider := func(v string) {
		if r, ok := rank[v]; ok && r > rank[best] {
			best = v
		}
	}
	for _, line := range strings.Split(monitorOut, "\n") {
		if !strings.Contains(line, "trace id") {
			continue
		}
		f := strings.Fields(line)
		stmt := ""
		for i, tok := range f {
			if strings.HasPrefix(tok, "(verdict") && i > 0 {
				stmt = f[i-1] // the terminal statement: drop | reject | accept
				break
			}
		}
		if stmt == "" && len(f) > 0 {
			stmt = f[len(f)-1] // no verdict annotation: trailing statement
		}
		consider(stmt)
	}
	return best
}

// parseTableNames pulls table names out of `nft list tables` output, whose lines
// read like "table inet pathwhy_trace_1234".
func parseTableNames(out string) []string {
	var names []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "table" {
			names = append(names, f[2])
		}
	}
	return names
}

// staleTables returns pathwhy trace tables owned by a dead pid (never the
// current pid). Pure, so the sweep rule is unit-tested without nft.
func staleTables(names []string, alive func(int) bool, selfPID int) []string {
	var stale []string
	for _, n := range names {
		if !strings.HasPrefix(n, TracePrefix) {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimPrefix(n, TracePrefix))
		if err != nil {
			continue
		}
		if pid == selfPID || alive(pid) {
			continue
		}
		stale = append(stale, n)
	}
	return stale
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	// signal 0 probes existence without delivering a signal.
	return syscall.Kill(pid, 0) == nil
}
