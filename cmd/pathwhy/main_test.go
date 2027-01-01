package main

import (
	"bytes"
	"testing"
)

func TestParseHostPort(t *testing.T) {
	ok := []struct {
		in   string
		host string
		port int
	}{
		{"db.corp.example:5432", "db.corp.example", 5432},
		{"10.8.0.20:80", "10.8.0.20", 80},
		{"[2001:db8::1]:443", "2001:db8::1", 443},
		{"host:1", "host", 1},
		{"host:65535", "host", 65535},
	}
	for _, c := range ok {
		h, p, err := parseHostPort(c.in)
		if err != nil {
			t.Errorf("parseHostPort(%q) unexpected error: %v", c.in, err)
			continue
		}
		if h != c.host || p != c.port {
			t.Errorf("parseHostPort(%q) = (%q,%d), want (%q,%d)", c.in, h, p, c.host, c.port)
		}
	}

	bad := []string{
		"",                // empty
		"nohost",          // no port
		"host:0",          // port too low
		"host:65536",      // port too high
		"host:abc",        // non-numeric port
		":443",            // empty host
		"2001:db8::1:443", // unbracketed IPv6
	}
	for _, in := range bad {
		if _, _, err := parseHostPort(in); err == nil {
			t.Errorf("parseHostPort(%q) = nil error, want error", in)
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	var out, errb bytes.Buffer

	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no args", nil, exitUsage},
		{"unknown subcommand", []string{"frobnicate"}, exitUsage},
		{"version", []string{"version"}, exitOK},
		{"help", []string{"--help"}, exitOK},
		{"check missing target", []string{"check"}, exitUsage},
		{"check bad target", []string{"check", "host:99999"}, exitUsage},
		{"check two targets", []string{"check", "a:1", "b:2"}, exitUsage},
		{"check unknown flag", []string{"check", "host:443", "--nope"}, exitUsage},
		{"check help", []string{"check", "--help"}, exitOK},
		// A valid `check` now runs the engine (network/exec) — exercised in the
		// engine tests with injected deps, not here.
		{"snapshot help", []string{"snapshot", "--help"}, exitOK},
		{"snapshot bad flag", []string{"snapshot", "--nope"}, exitUsage},
		{"snapshot bad target", []string{"snapshot", "--target", "host:99999"}, exitUsage},
		{"diff help", []string{"diff", "--help"}, exitOK},
		{"diff no args", []string{"diff"}, exitUsage},
		{"diff unreadable snapshot", []string{"diff", "/nonexistent/before.json"}, exitUsage},
	}
	for _, c := range cases {
		out.Reset()
		errb.Reset()
		if got := run(c.args, &out, &errb); got != c.want {
			t.Errorf("%s: run(%v) = %d, want %d", c.name, c.args, got, c.want)
		}
	}
}

func TestVersionOutput(t *testing.T) {
	var out bytes.Buffer
	printVersion(&out)
	if !bytes.Contains(out.Bytes(), []byte("pathwhy ")) {
		t.Errorf("version output missing product name: %q", out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("platform:")) {
		t.Errorf("version output missing platform line: %q", out.String())
	}
}
