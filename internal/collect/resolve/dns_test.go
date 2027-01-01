package resolve

import (
	"context"
	"errors"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// --- fakes -------------------------------------------------------------------

type fakeConfig struct{ cfg DNSConfig }

func (f fakeConfig) Load(context.Context) (DNSConfig, error) { return f.cfg, nil }

type fakeApp struct {
	addrs []string
	err   error
}

func (f fakeApp) Lookup(context.Context, string) ([]string, error) { return f.addrs, f.err }

type fakeQuerier struct{ byServer map[string]QueryResult }

func (f fakeQuerier) Query(_ context.Context, server, _ string) QueryResult {
	if r, ok := f.byServer[server]; ok {
		r.Server = server
		return r
	}
	return QueryResult{Server: server, Unreachable: true, Err: "no route to host"}
}

type fakeResolved struct {
	links []Link
	ok    bool
}

func (f fakeResolved) Links(context.Context) ([]Link, bool, error) { return f.links, f.ok, nil }

func target(host string) graph.Target { return graph.Target{Host: host, Port: 443} }

func run(t *testing.T, c Collector, host string) DNSResult {
	t.Helper()
	return c.Check(context.Background(), target(host))
}

// --- tests -------------------------------------------------------------------

func TestDNSLiteralIP(t *testing.T) {
	c := Collector{App: fakeApp{}, Config: fakeConfig{}, Querier: fakeQuerier{}, Resolved: fakeResolved{}}
	r := run(t, c, "192.0.2.10")
	if r.Stage.Status != graph.StatusOK || r.Primary != "192.0.2.10" || r.Finding != nil {
		t.Fatalf("literal IP should pass through ok: %+v", r)
	}
}

func TestDNSHealthy(t *testing.T) {
	c := Collector{
		App:    fakeApp{addrs: []string{"10.0.0.5"}},
		Config: fakeConfig{DNSConfig{FilesFirst: true, Servers: []string{"10.0.0.53"}}},
		Querier: fakeQuerier{byServer: map[string]QueryResult{
			"10.0.0.53": {Addrs: []string{"10.0.0.5"}, Rcode: "NOERROR"},
		}},
		Resolved: fakeResolved{},
	}
	r := run(t, c, "svc.lab.test")
	if r.Stage.Status != graph.StatusOK || r.Finding != nil {
		t.Fatalf("expected ok, got %+v (finding %+v)", r.Stage, r.Finding)
	}
	if r.Primary != "10.0.0.5" {
		t.Fatalf("primary = %q, want 10.0.0.5", r.Primary)
	}
}

// F02: a stale /etc/hosts entry shadows a different DNS answer.
func TestF02HostsOverride(t *testing.T) {
	c := Collector{
		App: fakeApp{addrs: []string{"10.9.9.9"}}, // app sees the hosts address (files first)
		Config: fakeConfig{DNSConfig{
			FilesFirst: true,
			Hosts:      map[string][]string{"svc.lab.test": {"10.9.9.9"}},
			Servers:    []string{"10.0.0.53"},
		}},
		Querier: fakeQuerier{byServer: map[string]QueryResult{
			"10.0.0.53": {Addrs: []string{"10.0.0.5"}, Rcode: "NOERROR"}, // DNS says the real address
		}},
		Resolved: fakeResolved{},
	}
	r := run(t, c, "svc.lab.test")
	if r.Finding == nil || r.Finding.Code != "DNS_HOSTS_OVERRIDE" {
		t.Fatalf("expected DNS_HOSTS_OVERRIDE, got %+v", r.Finding)
	}
	if r.Finding.Confidence != graph.ConfidenceConfirmed {
		t.Fatalf("confidence = %q, want confirmed", r.Finding.Confidence)
	}
	if r.Finding.Stage != graph.StageDNS {
		t.Fatalf("stage = %q, want dns", r.Finding.Stage)
	}
}

// A hosts entry that AGREES with DNS must not be flagged (guards C01-style
// intentional host pinning from becoming a false positive).
func TestHostsAgreesNoFinding(t *testing.T) {
	c := Collector{
		App: fakeApp{addrs: []string{"10.0.0.5"}},
		Config: fakeConfig{DNSConfig{
			FilesFirst: true,
			Hosts:      map[string][]string{"svc.lab.test": {"10.0.0.5"}},
			Servers:    []string{"10.0.0.53"},
		}},
		Querier: fakeQuerier{byServer: map[string]QueryResult{
			"10.0.0.53": {Addrs: []string{"10.0.0.5"}, Rcode: "NOERROR"},
		}},
		Resolved: fakeResolved{},
	}
	r := run(t, c, "svc.lab.test")
	if r.Finding != nil {
		t.Fatalf("hosts agreeing with DNS must not be flagged: %+v", r.Finding)
	}
	if r.Stage.Status != graph.StatusOK || r.Primary != "10.0.0.5" {
		t.Fatalf("expected ok via hosts, got %+v", r.Stage)
	}
}

// No DNS server to compare against: a hosts entry is authoritative, not flagged.
func TestHostsOnlyNoServerNoFinding(t *testing.T) {
	c := Collector{
		App: fakeApp{addrs: []string{"10.0.0.5"}},
		Config: fakeConfig{DNSConfig{
			FilesFirst: true,
			Hosts:      map[string][]string{"svc.lab.test": {"10.0.0.5"}},
			Servers:    []string{"10.0.0.53"},
		}},
		Querier:  fakeQuerier{}, // server unreachable -> no DNS answer to compare
		Resolved: fakeResolved{},
	}
	r := run(t, c, "svc.lab.test")
	if r.Finding != nil {
		t.Fatalf("hosts with no comparable DNS answer must not be flagged: %+v", r.Finding)
	}
	if r.Stage.Status != graph.StatusOK {
		t.Fatalf("expected ok, got %+v", r.Stage)
	}
}

// F03: resolv.conf names an unreachable server.
func TestF03ServerUnreachable(t *testing.T) {
	c := Collector{
		App:      fakeApp{err: errors.New("getent: not found")},
		Config:   fakeConfig{DNSConfig{FilesFirst: true, Servers: []string{"10.0.0.53"}}},
		Querier:  fakeQuerier{}, // every server unreachable
		Resolved: fakeResolved{},
	}
	r := run(t, c, "svc.lab.test")
	if r.Finding == nil || r.Finding.Code != "DNS_SERVER_UNREACHABLE" {
		t.Fatalf("expected DNS_SERVER_UNREACHABLE, got %+v", r.Finding)
	}
	if r.Finding.Confidence != graph.ConfidenceConfirmed {
		t.Fatalf("confidence = %q, want confirmed", r.Finding.Confidence)
	}
}

// F04: the wg link can resolve the corp name, but it lacks the routing domain,
// so the query goes to the default (public) server, which returns NXDOMAIN.
func TestF04SplitMisroute(t *testing.T) {
	c := Collector{
		App:    fakeApp{err: errors.New("getent: not found")},
		Config: fakeConfig{DNSConfig{FilesFirst: true}},
		Querier: fakeQuerier{byServer: map[string]QueryResult{
			"8.8.8.8":  {Rcode: "NXDOMAIN"},                             // default/public: no answer
			"10.7.0.1": {Addrs: []string{"10.0.0.5"}, Rcode: "NOERROR"}, // corp server on wg0: resolves it
		}},
		Resolved: fakeResolved{ok: true, links: []Link{
			{Name: "eth0", Servers: []string{"8.8.8.8"}, DefaultRoute: true, Domains: []Domain{{Name: ".", RoutingOnly: true}}},
			{Name: "wg0", Servers: []string{"10.7.0.1"}, Domains: nil}, // MISSING ~corp.example
		}},
	}
	r := run(t, c, "db.corp.example")
	if r.Finding == nil || r.Finding.Code != "DNS_SPLIT_MISROUTE" {
		t.Fatalf("expected DNS_SPLIT_MISROUTE, got %+v", r.Finding)
	}
	if r.Finding.Confidence != graph.ConfidenceConfirmed {
		t.Fatalf("confidence = %q, want confirmed", r.Finding.Confidence)
	}
}

// When the wg link DOES route the corp domain, there is no misroute: the default
// server still fails, so it is a plain NXDOMAIN, not a split fault. Guards the
// split detection from firing when routing is correct.
func TestSplitRoutedIsNotMisroute(t *testing.T) {
	c := Collector{
		App:    fakeApp{err: errors.New("getent: not found")},
		Config: fakeConfig{DNSConfig{FilesFirst: true}},
		Querier: fakeQuerier{byServer: map[string]QueryResult{
			"8.8.8.8":  {Rcode: "NXDOMAIN"},
			"10.7.0.1": {Addrs: []string{"10.0.0.5"}, Rcode: "NOERROR"},
		}},
		Resolved: fakeResolved{ok: true, links: []Link{
			{Name: "eth0", Servers: []string{"8.8.8.8"}, DefaultRoute: true, Domains: []Domain{{Name: ".", RoutingOnly: true}}},
			{Name: "wg0", Servers: []string{"10.7.0.1"}, Domains: []Domain{{Name: "corp.example", RoutingOnly: true}}},
		}},
	}
	r := run(t, c, "db.corp.example")
	if r.Finding == nil || r.Finding.Code != "DNS_NXDOMAIN" {
		t.Fatalf("correctly-routed link should yield NXDOMAIN, got %+v", r.Finding)
	}
}

func TestDNSNxdomain(t *testing.T) {
	c := Collector{
		App:    fakeApp{err: errors.New("getent: not found")},
		Config: fakeConfig{DNSConfig{FilesFirst: true, Servers: []string{"10.0.0.53"}}},
		Querier: fakeQuerier{byServer: map[string]QueryResult{
			"10.0.0.53": {Rcode: "NXDOMAIN"},
		}},
		Resolved: fakeResolved{},
	}
	r := run(t, c, "nope.lab.test")
	if r.Finding == nil || r.Finding.Code != "DNS_NXDOMAIN" {
		t.Fatalf("expected DNS_NXDOMAIN, got %+v", r.Finding)
	}
}

func TestLinkRoutesName(t *testing.T) {
	l := Link{Domains: []Domain{{Name: "corp.example", RoutingOnly: true}}}
	if !l.RoutesName("db.corp.example") {
		t.Fatal("should route db.corp.example")
	}
	if l.RoutesName("db.other.example") {
		t.Fatal("should not route db.other.example")
	}
}
