package proxy

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// Decision is the outcome of applying curl's proxy rules to the target. It holds
// only redacted/safe fields: DisplayURL is redacted and Host/Port carry no
// credentials.
type Decision struct {
	Applies        bool
	Var            string // which env var applied, e.g. "https_proxy"
	DisplayURL     string // redacted, safe to print
	Host           string
	Port           int
	NoProxyMatched bool
	Reason         string // why no proxy applies (for the ok summary)
	ParseError     string // set if the proxy URL could not be parsed
}

// SchemeFor picks the proxy scheme: an explicit override wins, else 443→https,
// 80→http, anything else → "" (only all_proxy applies), per spec §2.
func SchemeFor(port int, override string) string {
	if override != "" {
		return override
	}
	switch port {
	case 443:
		return "https"
	case 80:
		return "http"
	default:
		return ""
	}
}

// Decide applies no_proxy and the proxy-variable precedence to the target.
func Decide(target graph.Target, scheme string, env map[string]string) Decision {
	noProxy := firstNonEmpty(env["no_proxy"], env["NO_PROXY"])
	if matchNoProxy(target.Host, noProxy) {
		return Decision{Applies: false, NoProxyMatched: true,
			Reason: fmt.Sprintf("no_proxy covers %s", target.Host)}
	}

	val, varName := proxyVarFor(scheme, env)
	if val == "" {
		return Decision{Applies: false, Reason: "no proxy variable applies"}
	}

	host, port, perr := parseProxy(val)
	d := Decision{
		Applies:    true,
		Var:        varName,
		DisplayURL: RedactProxyURL(val),
		Host:       host,
		Port:       port,
		ParseError: perr,
	}
	return d
}

// proxyVarFor implements curl's precedence: <scheme>_proxy (lowercase), then the
// uppercase form for non-http schemes, then all_proxy / ALL_PROXY. For http,
// uppercase HTTP_PROXY is deliberately ignored (CGI-header safety).
func proxyVarFor(scheme string, env map[string]string) (value, name string) {
	if scheme != "" {
		if v := env[scheme+"_proxy"]; v != "" {
			return v, scheme + "_proxy"
		}
		if scheme != "http" {
			up := strings.ToUpper(scheme) + "_PROXY"
			if v := env[up]; v != "" {
				return v, up
			}
		}
	}
	if v := env["all_proxy"]; v != "" {
		return v, "all_proxy"
	}
	if v := env["ALL_PROXY"]; v != "" {
		return v, "ALL_PROXY"
	}
	return "", ""
}

// parseProxy extracts host and port from a proxy URL (adding a scheme if the
// value is a bare host:port). Credentials are discarded here and never returned.
func parseProxy(raw string) (host string, port int, perr string) {
	s := raw
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", 0, "unparseable proxy URL"
	}
	host = u.Hostname()
	if host == "" {
		return "", 0, "proxy URL has no host"
	}
	port = defaultProxyPort(u.Scheme)
	if p := u.Port(); p != "" {
		if n, e := strconv.Atoi(p); e == nil {
			port = n
		}
	}
	return host, port, ""
}

func defaultProxyPort(scheme string) int {
	switch {
	case scheme == "https":
		return 443
	case strings.HasPrefix(scheme, "socks"):
		return 1080
	default:
		return 80
	}
}

// matchNoProxy implements curl's no_proxy semantics: comma/space separated,
// "*" matches all, entries are domain suffixes (leading dot optional), and a
// literal IP matches exactly.
func matchNoProxy(host, noProxy string) bool {
	if noProxy == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, raw := range strings.FieldsFunc(noProxy, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		if e == "*" {
			return true
		}
		e = strings.TrimPrefix(e, ".")
		if host == e || strings.HasSuffix(host, "."+e) {
			return true
		}
	}
	return false
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Result is the proxy stage's contribution: a stage status, an optional finding,
// and whether a reachable proxy means the target itself was not tested.
type Result struct {
	Stage          graph.StageResult
	Finding        *graph.Finding // set when the proxy is unreachable/refused
	Applies        bool
	TargetUntested bool   // true when a proxy applies and is reachable
	Endpoint       string // "host:port" of the proxy, for later stages
	DisplayURL     string // redacted proxy URL, safe to print ("" when none applies)
	EvidenceDetail string // redacted
}

// Check decides and, if a proxy applies, probes its reachability via the socket
// dialer. The dialer is injected so this is testable without a network.
func Check(ctx context.Context, d socket.Dialer, target graph.Target, scheme string,
	env map[string]string, timeout time.Duration) Result {

	dec := Decide(target, scheme, env)

	if !dec.Applies {
		summary := "none applies"
		if dec.NoProxyMatched {
			summary = dec.Reason
		}
		return Result{
			Stage:          graph.StageResult{ID: graph.StageProxy, Status: graph.StatusOK, Summary: summary},
			Applies:        false,
			EvidenceDetail: summary,
		}
	}

	if dec.ParseError != "" || dec.Host == "" {
		detail := fmt.Sprintf("%s (%s): %s", dec.Var, dec.DisplayURL, dec.ParseError)
		return Result{
			Stage: graph.StageResult{ID: graph.StageProxy, Status: graph.StatusBroken, Summary: detail},
			Finding: &graph.Finding{
				Stage: graph.StageProxy, Code: "PROXY_MALFORMED", Confidence: graph.ConfidenceConfirmed,
				Summary: detail, Suggestion: "fix the " + dec.Var + " value",
			},
			Applies:        true,
			EvidenceDetail: detail,
		}
	}

	endpoint := net.JoinHostPort(dec.Host, strconv.Itoa(dec.Port))
	probe := socket.Probe(ctx, d, endpoint, timeout)

	if probe.Status == graph.StatusOK {
		summary := fmt.Sprintf("via %s (%s); target not tested", dec.DisplayURL, dec.Var)
		return Result{
			Stage:          graph.StageResult{ID: graph.StageProxy, Status: graph.StatusOK, Summary: summary},
			Applies:        true,
			TargetUntested: true,
			Endpoint:       endpoint,
			DisplayURL:     dec.DisplayURL,
			EvidenceDetail: fmt.Sprintf("connected to proxy %s", dec.DisplayURL),
		}
	}

	code, conf := proxyFailure(probe)
	detail := fmt.Sprintf("%s unreachable: %s", dec.DisplayURL, probe.Detail)
	return Result{
		Stage: graph.StageResult{ID: graph.StageProxy, Status: graph.StatusBroken, Summary: detail},
		Finding: &graph.Finding{
			Stage: graph.StageProxy, Code: code, Confidence: conf,
			Summary:    detail,
			Suggestion: fmt.Sprintf("check the proxy at %s, or unset %s / add the target to no_proxy", dec.DisplayURL, dec.Var),
		},
		Applies:        true,
		Endpoint:       endpoint,
		DisplayURL:     dec.DisplayURL,
		EvidenceDetail: detail,
	}
}

// proxyFailure maps a failed proxy connect to a code and confidence. A refusal
// (RST) is confirmed; an unreachable/timeout is likely (a counterfactual direct
// probe would raise it, but we don't have one here).
func proxyFailure(probe socket.Result) (code string, conf graph.Confidence) {
	switch probe.Code {
	case "TCP_REFUSED":
		return "PROXY_REFUSED", graph.ConfidenceConfirmed
	case "TCP_UNREACHABLE":
		return "PROXY_UNREACHABLE", graph.ConfidenceConfirmed
	default: // TCP_TIMEOUT, TCP_ERROR
		return "PROXY_UNREACHABLE", graph.ConfidenceLikely
	}
}
