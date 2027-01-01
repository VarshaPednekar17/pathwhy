// Package sys hides the OS-facing calls (running subprocesses like `ip`, `nft`
// and `getent`) behind interfaces, so collectors can be tested against recorded
// output instead of the live system (spec §3).
package sys

import (
	"context"
	"os/exec"
	"strings"
)

// Result is the outcome of running a subprocess.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Exec runs a subprocess to completion. Implementations must not inspect the
// live system beyond running the named command; the fixture replay depends on
// Run being the only side-effecting call.
type Exec interface {
	Run(ctx context.Context, name string, args ...string) (Result, error)
}

// realExec runs commands for real.
type realExec struct{}

// NewExec returns an Exec backed by os/exec.
func NewExec() Exec { return realExec{} }

func (realExec) Run(ctx context.Context, name string, args ...string) (Result, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := Result{Stdout: []byte(stdout.String()), Stderr: []byte(stderr.String())}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	// A non-zero exit is reported via ExitCode, not as a Go error, so callers
	// can read stderr. Only a failure to start (binary missing, ctx cancelled)
	// comes back as err.
	if ee, ok := err.(*exec.ExitError); ok {
		_ = ee
		return res, nil
	}
	return res, err
}

// Key is the canonical fixture key for a command invocation. ReplayExec and the
// fixtures share this format: name, then args, space-joined.
func Key(name string, args ...string) string {
	if len(args) == 0 {
		return name
	}
	return name + " " + strings.Join(args, " ")
}
