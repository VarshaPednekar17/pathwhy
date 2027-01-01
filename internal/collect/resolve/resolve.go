// Package resolve turns the target host into addresses the way applications see
// it, via `getent ahosts` behind the sys.Exec interface.
//
// This is the MINIMAL resolver needed by Task 3 (socket/route need an address).
// The full DNS collector — resolved over D-Bus, per-link servers, split-DNS
// misrouting, direct server probes, and the DNS_* findings — is Task 6. This
// package only turns a name into addresses (or passes through a literal IP).
package resolve

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Resolver maps a host to ordered candidate addresses.
type Resolver interface {
	Lookup(ctx context.Context, host string) ([]string, error)
}

// Getent resolves through `getent ahosts`, which reflects nsswitch order
// (files, then dns) exactly as a normal client would.
type Getent struct {
	Exec sys.Exec
}

// Lookup returns addresses for host. A literal IP passes straight through. The
// result preserves getent's order and is de-duplicated.
func (g Getent) Lookup(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	res, err := g.Exec.Run(ctx, "getent", "ahosts", host)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		// getent exits 2 when the name is not found.
		return nil, fmt.Errorf("getent ahosts %s: exit %d", host, res.ExitCode)
	}
	addrs := parseAhosts(string(res.Stdout))
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return addrs, nil
}

// parseAhosts reads the first field (address) of each line, de-duplicated in
// order. `getent ahosts` prints one line per address/socket-type.
func parseAhosts(out string) []string {
	var addrs []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		a := fields[0]
		if net.ParseIP(a) == nil || seen[a] {
			continue
		}
		seen[a] = true
		addrs = append(addrs, a)
	}
	return addrs
}
