// Command pathwhy finds the first broken stage between a Linux process and a
// TCP service, shows the evidence, and says how sure it is.
//
// This file is the Task 0 CLI skeleton: subcommand dispatch, `version`, and
// exit-code discipline. check/snapshot/diff parse their arguments but are not
// implemented yet (later tasks).
package main

import (
	"fmt"
	"io"
	"os"
)

// Exit codes. These are contract, shared by check and diff per the spec (§2).
// Keep them stable.
const (
	exitOK           = 0 // check: path works (warnings allowed) / diff: no meaningful change
	exitBroken       = 1 // check: broken, confidence confirmed or likely / diff: changes found
	exitInconclusive = 2 // check: inconclusive / diff: comparison incomplete
	exitUsage        = 3 // usage error (either command)
	exitInternal     = 4 // internal error
)

// errNotImplemented is returned by stub subcommands during early tasks.
const errNotImplemented = exitInternal

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches a subcommand and returns the process exit code. It is kept
// separate from main so tests can drive it without spawning a process.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "version", "-v", "--version":
		// Note: bare `-v` here means version only at the top level. Within
		// `check`, -v is the verbose flag (spec §2); that is handled there.
		printVersion(stdout)
		return exitOK
	case "-h", "--help", "help":
		usage(stdout)
		return exitOK
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "snapshot":
		return cmdSnapshot(args[1:], stdout, stderr)
	case "diff":
		return cmdDiff(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "pathwhy: unknown subcommand %q\n\n", args[0])
		usage(stderr)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `pathwhy - find the first broken stage between a process and a TCP service

Usage:
  pathwhy check HOST:PORT [--json] [--uid N] [--pid N] [--trace] [--scheme http|https]
                          [-4|-6] [--timeout 5s] [--deadline 20s] [-v]
  pathwhy snapshot [-o FILE] [--target HOST:PORT]... [--uid N] [--pid N]
  pathwhy diff BEFORE [AFTER] [--target HOST:PORT] [--json]
  pathwhy version

Exit codes:
  0 ok        1 broken        2 inconclusive        3 usage        4 internal

IPv6 literals use [addr]:port. This build does not run or change anything on the
system except with --trace.
`)
}
