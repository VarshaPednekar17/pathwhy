package main

import (
	"fmt"
	"io"
	"net"
	"strconv"
)

func cmdSnapshot(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprint(stdout, "usage: pathwhy snapshot [-o FILE] [--target HOST:PORT]...\n")
			return exitOK
		}
	}
	fmt.Fprintln(stderr, "pathwhy snapshot: not implemented yet (Task 12)")
	return errNotImplemented
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprint(stdout, "usage: pathwhy diff BEFORE [AFTER] [--target HOST:PORT] [--json]\n")
			return exitOK
		}
	}
	fmt.Fprintln(stderr, "pathwhy diff: not implemented yet (Task 13)")
	return errNotImplemented
}

// parseHostPort splits a "host:port" target. IPv6 literals must be bracketed:
// "[2001:db8::1]:443". The port must be 1-65535. The host is not resolved here.
func parseHostPort(s string) (host string, port int, err error) {
	if s == "" {
		return "", 0, fmt.Errorf("empty target")
	}
	h, p, splitErr := net.SplitHostPort(s)
	if splitErr != nil {
		return "", 0, fmt.Errorf("target %q must be HOST:PORT (IPv6 as [addr]:port): %v", s, splitErr)
	}
	if h == "" {
		return "", 0, fmt.Errorf("target %q has an empty host", s)
	}
	port, convErr := strconv.Atoi(p)
	if convErr != nil {
		return "", 0, fmt.Errorf("target %q has a non-numeric port %q", s, p)
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("target %q port %d out of range 1-65535", s, port)
	}
	return h, port, nil
}
