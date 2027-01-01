package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

// These are overridable at link time:
//
//	go build -ldflags "-X main.version=v0.1.0 -X main.commit=abc123"
//
// When unset (plain `go build` / `go run`), version falls back to the module
// build info so the command still reports something truthful.
var (
	version = ""
	commit  = ""
	date    = ""
)

func printVersion(w io.Writer) {
	v, c, d := resolveVersion()
	fmt.Fprintf(w, "pathwhy %s\n", v)
	fmt.Fprintf(w, "  commit:   %s\n", c)
	fmt.Fprintf(w, "  built:    %s\n", d)
	fmt.Fprintf(w, "  go:       %s\n", runtime.Version())
	fmt.Fprintf(w, "  platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)
}

// resolveVersion prefers ldflags values, then VCS build info, then "dev".
func resolveVersion() (v, c, d string) {
	v, c, d = version, commit, date

	if info, ok := debug.ReadBuildInfo(); ok {
		if v == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			v = info.Main.Version
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if c == "" {
					c = s.Value
				}
			case "vcs.time":
				if d == "" {
					d = s.Value
				}
			}
		}
	}

	if v == "" {
		v = "dev"
	}
	if c == "" {
		c = "unknown"
	}
	if d == "" {
		d = "unknown"
	}
	return v, c, d
}
