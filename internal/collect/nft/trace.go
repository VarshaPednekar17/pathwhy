package nft

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"syscall"

	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// TracePrefix names pathwhy's temporary trace tables. The owning PID is appended
// so a crashed run's table can be swept by a later run (spec §3 --trace).
const TracePrefix = "pathwhy_trace_"

// TableName is the trace table for a given owner PID.
func TableName(pid int) string { return fmt.Sprintf("%s%d", TracePrefix, pid) }

// Tracer creates, reads and (always) deletes the temporary trace table. It is
// the only part of pathwhy that changes system state, and only with --trace.
type Tracer struct {
	Exec sys.Exec
	PID  int // owner pid (usually os.Getpid())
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
