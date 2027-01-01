// Package nm reads active NetworkManager profiles over the system D-Bus and
// annotates where a DNS, default-route or MTU setting on the egress device came
// from. It produces no verdicts of its own — it only adds context to another
// stage's finding — so a missing NetworkManager service is reported as
// unavailable (the caller treats it as `unknown`) and never fails a run.
package nm

import (
	"context"
	"fmt"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// Profile is one active NetworkManager connection, reduced to the settings that
// explain DNS, routing and MTU on its device.
type Profile struct {
	Name              string
	Device            string
	IPv4IgnoreAutoDNS bool
	IPv6IgnoreAutoDNS bool
	NeverDefault      bool
	MTU               int
	DNS               []string
}

// State is the set of active profiles.
type State struct {
	Profiles []Profile
}

// Reader reads NetworkManager state. available is false when NetworkManager is
// not reachable on the bus; then there is simply nothing to annotate.
type Reader interface {
	Read(ctx context.Context) (state State, available bool, err error)
}

// Annotate returns evidence that explains the settings NetworkManager applies to
// the egress device dev. It is pure, so the annotation is unit-tested without
// D-Bus. An empty result means no active profile manages dev.
func Annotate(state State, dev string) []graph.EvItem {
	var out []graph.EvItem
	for _, p := range state.Profiles {
		if p.Device != dev || dev == "" {
			continue
		}
		var parts []string
		if p.IPv4IgnoreAutoDNS || p.IPv6IgnoreAutoDNS {
			parts = append(parts, "ignore-auto-dns="+boolWord(p.IPv4IgnoreAutoDNS || p.IPv6IgnoreAutoDNS))
		}
		if p.NeverDefault {
			parts = append(parts, "never-default=true")
		}
		if len(p.DNS) > 0 {
			parts = append(parts, "dns="+strings.Join(p.DNS, ","))
		}
		if p.MTU > 0 {
			parts = append(parts, fmt.Sprintf("mtu=%d", p.MTU))
		}
		detail := fmt.Sprintf("NetworkManager profile %q manages %s", p.Name, dev)
		if len(parts) > 0 {
			detail += ": " + strings.Join(parts, ", ")
		}
		out = append(out, graph.EvItem{Kind: graph.EvidenceState, Source: "networkmanager", Detail: detail})
	}
	return out
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
