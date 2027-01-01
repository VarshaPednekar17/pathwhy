// Package route collects the kernel's forwarding decision for a destination via
// `ip -j route get` (and `ip -j rule` for context), behind the sys.Exec
// interface so tests replay recorded output (spec §3).
//
// Kernel-behavior note: the exact way `ip route get` reports an admin route type
// (blackhole / unreachable / prohibit) — JSON `"type"` with exit 0 vs. an
// RTNETLINK error on stderr — is a design assumption until the lab confirms it
// (spec §0). This collector handles both forms; see docs/deviations.md (ROUTE-01).
package route

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Outcome is the forwarding decision for the destination.
type Outcome string

const (
	OutcomeOK          Outcome = "ok"
	OutcomeBlackhole   Outcome = "blackhole"
	OutcomeUnreachable Outcome = "unreachable"
	OutcomeProhibit    Outcome = "prohibit"
	OutcomeNone        Outcome = "none"
	OutcomeUnknown     Outcome = "unknown" // could not determine (e.g. ip failed oddly)
)

// Info is the parsed result of a route lookup.
type Info struct {
	Outcome Outcome
	Dev     string
	Gateway string
	Table   string
	Prefsrc string
	RawType string // the route "type" when present
	Detail  string // one-line human summary
	Raw     string // raw stdout/stderr, for evidence
}

// Code maps the outcome to a pathwhy finding code (spec §3 route row). There is
// no ROUTE_UNREACHABLE in the spec; an `unreachable` route type is reported as
// ROUTE_NONE (no usable route from the app's view), with the type kept in Detail.
func (i Info) Code() string {
	switch i.Outcome {
	case OutcomeBlackhole:
		return "ROUTE_BLACKHOLE"
	case OutcomeProhibit:
		return "ROUTE_PROHIBIT"
	case OutcomeNone, OutcomeUnreachable:
		return "ROUTE_NONE"
	default:
		return ""
	}
}

// Broken reports whether the outcome means the packet cannot be forwarded.
func (i Info) Broken() bool {
	switch i.Outcome {
	case OutcomeBlackhole, OutcomeUnreachable, OutcomeProhibit, OutcomeNone:
		return true
	default:
		return false
	}
}

// Collector reads routing state through an injected Exec.
type Collector struct {
	Exec sys.Exec
}

type ipRoute struct {
	Type    string `json:"type"`
	Dst     string `json:"dst"`
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
	Prefsrc string `json:"prefsrc"`
	Table   string `json:"table"`
}

// Get resolves how the kernel would forward to addr. uid (if non-nil), the TCP
// dport, and protocol are passed to `ip route get` so per-uid and per-port rules
// are honored. A network/tool error yields OutcomeUnknown, never a crash.
func (c Collector) Get(ctx context.Context, addr string, uid *int, port int) (Info, error) {
	args := []string{"-j", "route", "get", addr}
	if port > 0 {
		args = append(args, "ipproto", "tcp", "dport", strconv.Itoa(port))
	}
	if uid != nil {
		args = append(args, "uid", strconv.Itoa(*uid))
	}

	res, err := c.Exec.Run(ctx, "ip", args...)
	if err != nil {
		return Info{Outcome: OutcomeUnknown, Detail: "ip route get failed to run: " + err.Error()}, err
	}
	if res.ExitCode != 0 {
		return classifyStderr(string(res.Stderr)), nil
	}
	return parseRouteGet(res.Stdout)
}

func parseRouteGet(stdout []byte) (Info, error) {
	var routes []ipRoute
	if err := json.Unmarshal(stdout, &routes); err != nil {
		return Info{Outcome: OutcomeUnknown, Detail: "unparseable ip -j route get output", Raw: string(stdout)}, nil
	}
	if len(routes) == 0 {
		return Info{Outcome: OutcomeNone, Detail: "no route to destination", Raw: string(stdout)}, nil
	}
	r := routes[0]
	info := Info{
		Dev: r.Dev, Gateway: r.Gateway, Table: r.Table, Prefsrc: r.Prefsrc,
		RawType: r.Type, Raw: string(stdout),
	}
	switch r.Type {
	case "blackhole":
		info.Outcome = OutcomeBlackhole
		info.Detail = summary("blackhole", r)
	case "unreachable":
		info.Outcome = OutcomeUnreachable
		info.Detail = summary("unreachable", r)
	case "prohibit":
		info.Outcome = OutcomeProhibit
		info.Detail = summary("prohibit", r)
	default:
		if r.Dev == "" {
			info.Outcome = OutcomeNone
			info.Detail = "no usable route"
			return info, nil
		}
		info.Outcome = OutcomeOK
		info.Detail = summary("", r)
	}
	return info, nil
}

func summary(kind string, r ipRoute) string {
	var b strings.Builder
	if kind != "" {
		b.WriteString(kind + " ")
	}
	if r.Dev != "" {
		fmt.Fprintf(&b, "dev %s", r.Dev)
	}
	if r.Gateway != "" {
		fmt.Fprintf(&b, ", via %s", r.Gateway)
	}
	tbl := r.Table
	if tbl == "" {
		tbl = "main"
	}
	fmt.Fprintf(&b, ", table %s", tbl)
	return b.String()
}

// classifyStderr maps an RTNETLINK error to an outcome (the non-JSON form of an
// admin route type). See the package/deviations note.
func classifyStderr(stderr string) Info {
	s := strings.ToLower(stderr)
	raw := strings.TrimSpace(stderr)
	switch {
	case strings.Contains(s, "network is unreachable"):
		return Info{Outcome: OutcomeUnreachable, Detail: "network is unreachable", Raw: raw}
	case strings.Contains(s, "permission denied"):
		return Info{Outcome: OutcomeProhibit, Detail: "route prohibited (permission denied)", Raw: raw}
	case strings.Contains(s, "no route to host"):
		return Info{Outcome: OutcomeNone, Detail: "no route to host", Raw: raw}
	case strings.Contains(s, "invalid argument"):
		// On some kernels a blackhole route surfaces as EINVAL here. We record
		// it as blackhole but flag the raw text so the lab can confirm (ROUTE-01).
		return Info{Outcome: OutcomeBlackhole, Detail: "blackhole (EINVAL on route get)", Raw: raw}
	default:
		return Info{Outcome: OutcomeUnknown, Detail: "ip route get error: " + raw, Raw: raw}
	}
}
