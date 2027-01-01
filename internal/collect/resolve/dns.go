package resolve

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// DNSConfig is the local resolver configuration an application would obey.
type DNSConfig struct {
	FilesFirst bool                // nsswitch: hosts db lists "files" before "dns"
	Hosts      map[string][]string // /etc/hosts, name (lowercased) -> addresses
	Servers    []string            // resolv.conf nameservers
	Search     []string            // resolv.conf search domains
}

// HostsFor returns the /etc/hosts addresses for name, if any.
func (c DNSConfig) HostsFor(name string) []string {
	return c.Hosts[strings.ToLower(strings.TrimSuffix(name, "."))]
}

// ConfigLoader reads nsswitch.conf, hosts and resolv.conf (behind an interface
// so tests supply a DNSConfig without touching the filesystem).
type ConfigLoader interface {
	Load(ctx context.Context) (DNSConfig, error)
}

// QueryResult is the outcome of one direct DNS query to one server.
type QueryResult struct {
	Server      string
	Addrs       []string
	Rcode       string // NOERROR, NXDOMAIN, SERVFAIL, ...
	Unreachable bool   // could not reach the server at all
	Err         string
}

// Querier sends a direct A/AAAA query to a specific server.
type Querier interface {
	Query(ctx context.Context, server, name string) QueryResult
}

// Domain is a systemd-resolved per-link domain; RoutingOnly marks a "~domain".
type Domain struct {
	Name        string
	RoutingOnly bool
}

// Link is one systemd-resolved link's DNS configuration.
type Link struct {
	Name         string
	Servers      []string
	Domains      []Domain
	DefaultRoute bool
}

// RoutesName reports whether this link would receive a query for name (a search
// or routing domain is a suffix of name).
func (l Link) RoutesName(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range l.Domains {
		dn := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(d.Name, "."), "~"))
		if dn == "" {
			continue
		}
		if n == dn || strings.HasSuffix(n, "."+dn) {
			return true
		}
	}
	return false
}

// Resolved exposes systemd-resolved's per-link configuration. available is false
// when resolved is not running (then resolv.conf servers are used).
type Resolved interface {
	Links(ctx context.Context) (links []Link, available bool, err error)
}

// EvItem is a piece of evidence a collector contributes to the report. It is an
// alias of graph.EvItem so every collector hands the engine the same shape.
type EvItem = graph.EvItem

// DNSResult is the collector's contribution to the report.
type DNSResult struct {
	Stage      graph.StageResult
	Finding    *graph.Finding // non-nil when DNS is the (candidate) root cause
	Primary    string         // address for later stages, when resolution works
	Unresolved bool           // could not resolve and not a confident fault -> inconclusive
	Evidence   []EvItem
}

// Checker resolves a target and diagnoses the DNS stage. Collector implements
// it; the engine injects a fake (or a resolver-only shim) in tests.
type Checker interface {
	Check(ctx context.Context, target graph.Target) DNSResult
}

// Collector is the full DNS collector (spec §3 resolve row).
type Collector struct {
	App      Resolver // getent ahosts: what applications actually see
	Config   ConfigLoader
	Querier  Querier
	Resolved Resolved
}

// Check resolves target.Host, comparing /etc/hosts, resolv.conf and resolved,
// and diagnoses DNS_HOSTS_OVERRIDE / DNS_SERVER_UNREACHABLE / DNS_SPLIT_MISROUTE
// / DNS_NXDOMAIN. A literal IP passes straight through.
func (c Collector) Check(ctx context.Context, target graph.Target) DNSResult {
	host := target.Host
	if net.ParseIP(host) != nil {
		return DNSResult{
			Stage:   graph.StageResult{ID: graph.StageDNS, Status: graph.StatusOK, Summary: "literal address"},
			Primary: host,
		}
	}

	var ev []EvItem
	cfg, _ := c.Config.Load(ctx)

	appAddrs, appErr := c.App.Lookup(ctx, host)
	if len(appAddrs) > 0 {
		ev = append(ev, EvItem{Kind: graph.EvidenceState, Source: "getent", Detail: fmt.Sprintf("getent ahosts %s -> %s", host, strings.Join(appAddrs, ", "))})
	} else if appErr != nil {
		ev = append(ev, EvItem{Kind: graph.EvidenceState, Source: "getent", Detail: fmt.Sprintf("getent ahosts %s: %v", host, appErr)})
	}

	// Candidate servers: resolved links if available, else resolv.conf.
	links, resolvedOK, _ := c.Resolved.Links(ctx)
	defaultServers := cfg.Servers
	if resolvedOK {
		defaultServers = defaultServersFromLinks(links)
	}

	var defResults []QueryResult
	for _, s := range defaultServers {
		r := c.Querier.Query(ctx, s, host)
		defResults = append(defResults, r)
		ev = append(ev, EvItem{Kind: graph.EvidenceProbe, Source: "dns", Detail: describeQuery(r)})
	}

	// Per non-default link, probe whether that link's server could resolve the
	// name (for split-DNS detection).
	var linkProbes []LinkProbe
	if resolvedOK {
		for _, l := range links {
			if l.DefaultRoute || len(l.Servers) == 0 {
				continue
			}
			r := c.Querier.Query(ctx, l.Servers[0], host)
			linkProbes = append(linkProbes, LinkProbe{Link: l, Result: r})
			if len(r.Addrs) > 0 {
				ev = append(ev, EvItem{Kind: graph.EvidenceProbe, Source: "dns", Detail: fmt.Sprintf("link %s server %s resolves %s -> %s", l.Name, l.Servers[0], host, strings.Join(r.Addrs, ", "))})
			}
		}
	}

	hostsAddrs := cfg.HostsFor(host)
	if len(hostsAddrs) > 0 && cfg.FilesFirst {
		ev = append(ev, EvItem{Kind: graph.EvidenceState, Source: "hosts", Detail: fmt.Sprintf("/etc/hosts: %s -> %s", host, strings.Join(hostsAddrs, ", "))})
	}

	d := diagnose(diagInput{
		Host:           host,
		FilesFirst:     cfg.FilesFirst,
		HostsAddrs:     hostsAddrs,
		AppAddrs:       appAddrs,
		ResolvedOK:     resolvedOK,
		DefaultServers: defResults,
		LinkProbes:     linkProbes,
	})

	res := DNSResult{Stage: d.stage, Finding: d.finding, Primary: d.primary, Unresolved: d.unresolved, Evidence: ev}
	return res
}

// LinkProbe pairs a link with the result of querying its server directly.
type LinkProbe struct {
	Link   Link
	Result QueryResult
}

type diagInput struct {
	Host           string
	FilesFirst     bool
	HostsAddrs     []string
	AppAddrs       []string
	ResolvedOK     bool
	DefaultServers []QueryResult
	LinkProbes     []LinkProbe
}

type diagnosis struct {
	stage      graph.StageResult
	finding    *graph.Finding
	primary    string
	unresolved bool
}

func diagnose(in diagInput) diagnosis {
	dnsAns := firstAnswer(in.DefaultServers)

	// 1. /etc/hosts shadows a different DNS answer (stale hosts entry).
	if in.FilesFirst && len(in.HostsAddrs) > 0 {
		if len(dnsAns) > 0 && !sameAddrSet(in.HostsAddrs, dnsAns) {
			summary := fmt.Sprintf("/etc/hosts pins %s to %s, shadowing DNS answer %s",
				in.Host, join(in.HostsAddrs), join(dnsAns))
			return broken(graph.StageDNS, "DNS_HOSTS_OVERRIDE", graph.ConfidenceConfirmed, summary,
				"remove or update the stale /etc/hosts entry for "+in.Host, in.HostsAddrs[0])
		}
		// hosts agrees with DNS (or no DNS to compare): hosts is authoritative.
		return okDNS(in.HostsAddrs[0], "via /etc/hosts")
	}

	// 2. all configured servers unreachable.
	if len(in.DefaultServers) > 0 && !anyReachable(in.DefaultServers) {
		servers := serverList(in.DefaultServers)
		return broken(graph.StageDNS, "DNS_SERVER_UNREACHABLE", graph.ConfidenceConfirmed,
			fmt.Sprintf("no configured DNS server answered (%s unreachable)", servers),
			"fix resolv.conf or the route to the DNS server", "")
	}

	// 3. split-DNS misroute: a non-default link's server can resolve the name,
	//    but that link has no matching routing domain, so the query went to the
	//    default server, which failed.
	if in.ResolvedOK && len(dnsAns) == 0 {
		for _, lp := range in.LinkProbes {
			if len(lp.Result.Addrs) > 0 && !lp.Link.RoutesName(in.Host) {
				summary := fmt.Sprintf("%s resolves via link %s (%s) but that link has no routing domain for it; the default server did not answer",
					in.Host, lp.Link.Name, lp.Link.Servers[0])
				return broken(graph.StageDNS, "DNS_SPLIT_MISROUTE", graph.ConfidenceConfirmed, summary,
					fmt.Sprintf("add a routing domain (e.g. ~%s) to link %s in systemd-resolved", domainOf(in.Host), lp.Link.Name), "")
			}
		}
	}

	// 4. reachable servers, but no answer anywhere.
	if len(dnsAns) == 0 && len(in.HostsAddrs) == 0 {
		if anyReachable(in.DefaultServers) {
			return broken(graph.StageDNS, "DNS_NXDOMAIN", graph.ConfidenceConfirmed,
				fmt.Sprintf("%s does not resolve (NXDOMAIN)", in.Host),
				"check the name, search domains, or the authoritative zone", "")
		}
		// No servers configured and no answer: cannot resolve, but not a
		// confident fault -> inconclusive.
		return diagnosis{
			stage:      graph.StageResult{ID: graph.StageDNS, Status: graph.StatusUnknown, Summary: "no resolver configured and name did not resolve"},
			unresolved: true,
		}
	}

	// 5. resolution works.
	primary := pickPrimary(in.AppAddrs, dnsAns, in.HostsAddrs)
	summary := primary
	if len(in.AppAddrs) > 1 {
		summary = fmt.Sprintf("%s (+%d more)", primary, len(in.AppAddrs)-1)
	}
	return okDNS(primary, summary)
}

// --- helpers -----------------------------------------------------------------

func broken(stage graph.Stage, code string, conf graph.Confidence, summary, suggestion, primary string) diagnosis {
	return diagnosis{
		stage: graph.StageResult{ID: stage, Status: graph.StatusBroken, Summary: summary},
		finding: &graph.Finding{
			Stage: stage, Code: code, Confidence: conf, Summary: summary, Suggestion: suggestion,
		},
		primary: primary,
	}
}

func okDNS(primary, summary string) diagnosis {
	return diagnosis{
		stage:   graph.StageResult{ID: graph.StageDNS, Status: graph.StatusOK, Summary: summary},
		primary: primary,
	}
}

func firstAnswer(results []QueryResult) []string {
	for _, r := range results {
		if len(r.Addrs) > 0 {
			return r.Addrs
		}
	}
	return nil
}

func anyReachable(results []QueryResult) bool {
	for _, r := range results {
		if !r.Unreachable {
			return true
		}
	}
	return false
}

func serverList(results []QueryResult) string {
	var s []string
	for _, r := range results {
		s = append(s, r.Server)
	}
	return strings.Join(s, ", ")
}

func defaultServersFromLinks(links []Link) []string {
	var s []string
	for _, l := range links {
		if l.DefaultRoute {
			s = append(s, l.Servers...)
		}
	}
	return s
}

func sameAddrSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]string{}, a...)
	bs := append([]string{}, b...)
	sort.Strings(as)
	sort.Strings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

func pickPrimary(appAddrs, dnsAns, hostsAddrs []string) string {
	for _, s := range [][]string{appAddrs, dnsAns, hostsAddrs} {
		if len(s) > 0 {
			return s[0]
		}
	}
	return ""
}

func join(a []string) string { return strings.Join(a, ", ") }

func domainOf(host string) string {
	if i := strings.Index(host, "."); i >= 0 {
		return host[i+1:]
	}
	return host
}

func describeQuery(r QueryResult) string {
	switch {
	case r.Unreachable:
		return fmt.Sprintf("query to %s: unreachable (%s)", r.Server, r.Err)
	case len(r.Addrs) > 0:
		return fmt.Sprintf("query to %s: %s -> %s", r.Server, r.Rcode, strings.Join(r.Addrs, ", "))
	default:
		return fmt.Sprintf("query to %s: %s", r.Server, r.Rcode)
	}
}
