package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/nm"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/proxy"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/resolve"
	"github.com/VarshaPednekar17/pathwhy/internal/snapshot"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

type snapshotConfig struct {
	out     string
	targets []string
	pid     *int
}

func cmdSnapshot(args []string, stdout, stderr io.Writer) int {
	cfg, herr := parseSnapshotArgs(args, stdout)
	if herr != nil {
		if herr == errHelpShown {
			return exitOK
		}
		fmt.Fprintf(stderr, "pathwhy snapshot: %v\n", herr)
		return exitUsage
	}

	exec := sys.NewExec()
	proxyEnv, _, _ := proxy.ResolveEnv(proxy.OSProc{}, cfg.pid, os.Getenv("SUDO_UID"), proxy.EnvMap(os.Environ()))

	snap, err := snapshot.Build(context.Background(), snapshot.Deps{
		Exec:     exec,
		Resolved: resolve.DBusResolved{},
		NM:       nm.DBusNM{},
		ProxyEnv: proxyEnv,
		Targets:  cfg.targets,
		Host:     hostInfo(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "pathwhy snapshot: %v\n", err)
		return exitInternal
	}

	if cfg.out == "" || cfg.out == "-" {
		b, err := snapshot.Marshal(snap)
		if err != nil {
			fmt.Fprintf(stderr, "pathwhy snapshot: %v\n", err)
			return exitInternal
		}
		stdout.Write(b)
		return exitOK
	}
	if err := snapshot.Write(cfg.out, snap); err != nil {
		fmt.Fprintf(stderr, "pathwhy snapshot: %v\n", err)
		return exitInternal
	}
	fmt.Fprintf(stdout, "wrote %s  (%s)\n", cfg.out, snapshot.Describe(snap))
	return exitOK
}

func parseSnapshotArgs(args []string, stdout io.Writer) (snapshotConfig, error) {
	var cfg snapshotConfig
	needVal := func(i *int) (string, error) {
		if *i+1 >= len(args) {
			return "", fmt.Errorf("flag %q needs a value", args[*i])
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "-h", "--help":
			fmt.Fprint(stdout, "usage: pathwhy snapshot [-o FILE] [--target HOST:PORT]... [--uid N] [--pid N]\n")
			return cfg, errHelpShown
		case "-o", "--output":
			v, err := needVal(&i)
			if err != nil {
				return cfg, err
			}
			cfg.out = v
		case "--target":
			v, err := needVal(&i)
			if err != nil {
				return cfg, err
			}
			if _, _, err := parseHostPort(v); err != nil {
				return cfg, err
			}
			cfg.targets = append(cfg.targets, v)
		case "--uid":
			if _, err := needVal(&i); err != nil { // accepted; does not change a snapshot
				return cfg, err
			}
		case "--pid":
			v, err := needVal(&i)
			if err != nil {
				return cfg, err
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				return cfg, fmt.Errorf("--pid: %v", err)
			}
			cfg.pid = &n
		default:
			if len(a) > 0 && a[0] == '-' {
				return cfg, fmt.Errorf("unknown flag %q", a)
			}
			return cfg, fmt.Errorf("unexpected argument %q", a)
		}
	}
	return cfg, nil
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprint(stdout, "usage: pathwhy diff BEFORE [AFTER] [--target HOST:PORT] [--json]\n")
			return exitOK
		}
	}
	fmt.Fprintln(stderr, "pathwhy diff: not implemented yet")
	return errNotImplemented
}

// hostInfo reads the kernel release and distro name from the usual files. It is
// best-effort: an unreadable file leaves the field empty rather than failing.
func hostInfo() snapshot.Host {
	h := snapshot.Host{}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		h.Distro = osReleaseName(string(b))
	}
	return h
}

// osReleaseName extracts a short distro label from /etc/os-release.
func osReleaseName(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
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
