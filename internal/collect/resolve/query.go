package resolve

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// MiekgQuerier sends real A queries with github.com/miekg/dns. It is used by the
// CLI; tests use a fake Querier, so this code is exercised only against a live
// resolver (the lab). Behaviour here is a design assumption until the lab
// confirms it (see docs/deviations.md, DNS-01).
type MiekgQuerier struct {
	Timeout time.Duration
}

// Query asks server for name's A records. A server may be "ip" or "ip#port";
// the default port is 53.
func (q MiekgQuerier) Query(ctx context.Context, server, name string) QueryResult {
	timeout := q.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	addr := withPort(server, "53")

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.RecursionDesired = true

	c := &dns.Client{Timeout: timeout}
	resp, _, err := c.ExchangeContext(ctx, m, addr)
	if err != nil {
		return QueryResult{Server: server, Unreachable: true, Err: err.Error()}
	}

	res := QueryResult{Server: server, Rcode: dns.RcodeToString[resp.Rcode]}
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			res.Addrs = append(res.Addrs, a.A.String())
		}
	}
	return res
}

func withPort(server, def string) string {
	if strings.Contains(server, "#") {
		parts := strings.SplitN(server, "#", 2)
		return net.JoinHostPort(parts[0], parts[1])
	}
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(server, def)
}
