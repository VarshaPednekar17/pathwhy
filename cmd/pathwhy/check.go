package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/mtu"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/nft"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/nm"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/proxy"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/resolve"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/wireguard"
	"github.com/VarshaPednekar17/pathwhy/internal/engine"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/render"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

type checkConfig struct {
	target   graph.Target
	json     bool
	verbose  bool
	trace    bool
	scheme   string
	uid      *int
	pid      *int
	timeout  time.Duration
	deadline time.Duration
}

// cmdCheck parses flags, runs the engine, renders, and returns the exit code.
func cmdCheck(args []string, stdout, stderr io.Writer) int {
	cfg, herr := parseCheckArgs(args, stdout, stderr)
	if herr != nil {
		if herr == errHelpShown {
			return exitOK
		}
		fmt.Fprintf(stderr, "pathwhy check: %v\n", herr)
		return exitUsage
	}

	rep, err := runCheck(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "pathwhy check: internal error: %v\n", err)
		return exitInternal
	}

	if cfg.json {
		out, err := render.JSON(rep)
		if err != nil {
			fmt.Fprintf(stderr, "pathwhy check: render: %v\n", err)
			return exitInternal
		}
		stdout.Write(out)
	} else {
		fmt.Fprint(stdout, render.Text(rep, render.Options{Verbose: cfg.verbose}))
	}
	return exitForReport(rep)
}

// runCheck builds the real collectors and runs the engine. Split out so tests
// can drive the CLI path with injected deps if needed.
func runCheck(cfg checkConfig) (*graph.Report, error) {
	exec := sys.NewExec()
	gctx, probeUID, warnings := engine.ResolveContext(engine.ContextInput{
		UIDFlag: cfg.uid,
		PIDFlag: cfg.pid,
		Trace:   cfg.trace,
		SudoUID: os.Getenv("SUDO_UID"),
		RealUID: os.Getuid(),
		EUID:    os.Geteuid(),
	})

	// Source the proxy environment per the probe context (spec §3).
	proxyEnv, envSource, envWarnings := proxy.ResolveEnv(
		proxy.OSProc{}, cfg.pid, os.Getenv("SUDO_UID"), proxy.EnvMap(os.Environ()))
	warnings = append(warnings, envWarnings...)
	_ = envSource // surfaced in -v/evidence once the proxy stage reports it

	parent := context.Background()
	if cfg.deadline > 0 {
		var cancel context.CancelFunc
		parent, cancel = context.WithTimeout(parent, cfg.deadline)
		defer cancel()
	}

	// --trace: enable live nft trace confirmation. Sweep any trace table a crashed
	// run left behind, and guarantee our own table is deleted on exit AND on
	// SIGINT/SIGTERM, so no trace table ever survives the run.
	var tracer nft.TraceConfirmer
	if cfg.trace {
		tr := nft.Tracer{Exec: exec, PID: os.Getpid(), Dialer: socket.NetDialer{}}
		_ = tr.SweepStale(parent)
		defer tr.Delete(context.Background())
		sigc := make(chan os.Signal, 1)
		signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigc
			tr.Delete(context.Background())
			os.Exit(exitInternal)
		}()
		tracer = tr
	}

	return engine.Run(parent, engine.Options{
		Target:     cfg.target,
		Context:    gctx,
		ProbeUID:   probeUID,
		Warnings:   warnings,
		Timeout:    cfg.timeout,
		ProxyEnv:   proxyEnv,
		SchemeFlag: cfg.scheme,
		Exec:       exec,
		Dialer:     socket.NetDialer{},
		DNS: resolve.Collector{
			App:      resolve.Getent{Exec: exec},
			Config:   resolve.FileConfig{},
			Querier:  resolve.MiekgQuerier{Timeout: cfg.timeout},
			Resolved: resolve.DBusResolved{},
		},
		WGDump: wireguard.Collector{Exec: exec},
		NFT:    nft.Collector{Exec: exec},
		MTU:    mtu.Collector{Pinger: mtu.ExecPinger{Exec: exec}},
		Trace:  tracer,
		NM:     nm.DBusNM{},
	})
}

// errHelpShown signals that help was printed and the caller should exit 0.
var errHelpShown = fmt.Errorf("help shown")

func parseCheckArgs(args []string, stdout, _ io.Writer) (checkConfig, error) {
	cfg := checkConfig{timeout: 5 * time.Second, deadline: 20 * time.Second}
	var positional []string

	needVal := func(i *int) (string, error) {
		if *i+1 >= len(args) {
			return "", fmt.Errorf("flag %q needs a value", args[*i])
		}
		*i++
		return args[*i], nil
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-h", "--help":
			fmt.Fprint(stdout, "usage: pathwhy check HOST:PORT [--json] [--uid N] [--pid N] [--trace]\n"+
				"                        [--scheme http|https] [-4|-6] [--timeout 5s] [--deadline 20s] [-v]\n")
			return cfg, errHelpShown
		case "--json":
			cfg.json = true
		case "-v":
			cfg.verbose = true
		case "--trace":
			cfg.trace = true
		case "-4", "-6":
			// Accepted for interface compatibility; address-family selection is
			// refined in a later task.
		case "--scheme":
			v, err := needVal(&i)
			if err != nil {
				return cfg, err
			}
			if v != "http" && v != "https" {
				return cfg, fmt.Errorf("--scheme must be http or https, got %q", v)
			}
			cfg.scheme = v
		case "--uid":
			v, err := needVal(&i)
			if err != nil {
				return cfg, err
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				return cfg, fmt.Errorf("--uid: %v", err)
			}
			cfg.uid = &n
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
		case "--timeout":
			v, err := needVal(&i)
			if err != nil {
				return cfg, err
			}
			d, err := time.ParseDuration(v)
			if err != nil {
				return cfg, fmt.Errorf("--timeout: %v", err)
			}
			cfg.timeout = d
		case "--deadline":
			v, err := needVal(&i)
			if err != nil {
				return cfg, err
			}
			d, err := time.ParseDuration(v)
			if err != nil {
				return cfg, fmt.Errorf("--deadline: %v", err)
			}
			cfg.deadline = d
		default:
			if len(a) > 0 && a[0] == '-' {
				return cfg, fmt.Errorf("unknown flag %q", a)
			}
			positional = append(positional, a)
		}
	}

	if len(positional) != 1 {
		return cfg, fmt.Errorf("expected exactly one HOST:PORT argument, got %d", len(positional))
	}
	host, port, err := parseHostPort(positional[0])
	if err != nil {
		return cfg, err
	}
	cfg.target = graph.Target{Host: host, Port: port}
	return cfg, nil
}
