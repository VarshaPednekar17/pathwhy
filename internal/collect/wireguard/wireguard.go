// Package wireguard inspects a WireGuard interface via `wg show <dev> dump`,
// behind the sys.Exec interface so tests replay recorded output (spec §3).
//
// SAFETY: the dump's first field (interface private key) and each peer's second
// field (preshared key) are SECRET. They are discarded at parse time and never
// enter State, evidence, findings or snapshots. Only public-key fingerprints,
// endpoints, AllowedIPs, handshake time and byte counters are kept. The
// "no key material in any output" done-check is enforced by redact_test.go.
package wireguard

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Peer is a WireGuard peer with all secret fields removed.
type Peer struct {
	PubFingerprint  string   // first 7 chars of the public key + "…" (public keys are not secret, but we keep only a fingerprint)
	Endpoint        string   // host:port or ""
	AllowedIPs      []string // CIDRs
	LatestHandshake int64    // unix seconds, 0 = never
	RxBytes         int64
	TxBytes         int64
	Keepalive       string
}

// State is a parsed `wg show dump` with no key material.
type State struct {
	Device string
	Peers  []Peer
}

// Dumper reads a WireGuard interface's state.
type Dumper interface {
	Dump(ctx context.Context, dev string) (State, bool, error) // bool: device exists/usable
}

// Collector implements Dumper via `wg show <dev> dump`.
type Collector struct {
	Exec sys.Exec
}

func (c Collector) Dump(ctx context.Context, dev string) (State, bool, error) {
	res, err := c.Exec.Run(ctx, "wg", "show", dev, "dump")
	if err != nil {
		return State{}, false, err
	}
	if res.ExitCode != 0 {
		// Not a wireguard device, or wg unavailable.
		return State{Device: dev}, false, nil
	}
	return parseDump(dev, string(res.Stdout)), true, nil
}

// parseDump reads `wg show <dev> dump`. The first line is the interface
// (private-key, public-key, listen-port, fwmark) — the private key is dropped.
// Each later line is a peer (public-key, preshared-key, endpoint, allowed-ips,
// latest-handshake, rx, tx, keepalive) — the preshared key is dropped.
func parseDump(dev, out string) State {
	st := State{Device: dev}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if i == 0 {
			continue // interface line: private key in f[0] — never retained
		}
		if len(f) < 4 {
			continue
		}
		p := Peer{
			PubFingerprint: fingerprint(f[0]), // f[1] (preshared key) is dropped
			Endpoint:       cleanNone(f[2]),
			AllowedIPs:     splitAllowed(f[3]),
		}
		if len(f) >= 5 {
			p.LatestHandshake = atoi(f[4])
		}
		if len(f) >= 6 {
			p.RxBytes = atoi(f[5])
		}
		if len(f) >= 7 {
			p.TxBytes = atoi(f[6])
		}
		if len(f) >= 8 {
			p.Keepalive = f[7]
		}
		st.Peers = append(st.Peers, p)
	}
	return st
}

// Result is the collector's contribution for the wireguard stage.
type Result struct {
	Stage     graph.StageResult
	Finding   *graph.Finding
	Evidence  []graph.EvItem
	NotOnPath bool // the route does not egress a wireguard device
}

// Diagnose compares the state before and after the probe and decides the
// wireguard stage for the target address. before/after are the same device's
// dumps taken around the socket probe.
func Diagnose(before, after State, targetAddr string) Result {
	peerAfter, idx := peerCovering(after, targetAddr)
	ev := []graph.EvItem{{Kind: graph.EvidenceState, Source: "wireguard", Detail: describe(after, targetAddr)}}

	// F06: no peer's AllowedIPs covers the destination, yet the route uses wg.
	if peerAfter == nil {
		return broken("WG_NO_ALLOWED_IP", graph.ConfidenceConfirmed,
			fmt.Sprintf("%s is not in any peer's AllowedIPs on %s", targetAddr, after.Device),
			fmt.Sprintf("add %s to the peer's AllowedIPs on %s", targetAddr, after.Device), ev)
	}

	// Healthy: a handshake has happened (and, better still, bytes are flowing).
	if peerAfter.LatestHandshake != 0 {
		return ok(fmt.Sprintf("peer %s handshook, AllowedIPs %s",
			peerAfter.PubFingerprint, strings.Join(peerAfter.AllowedIPs, ", ")), ev)
	}

	// F07: the covering peer never handshook. If the probe pushed tx but no rx
	// came back, the handshake is being dropped (UDP port blocked) — confirmed.
	beforeTx := int64(0)
	if idx >= 0 && idx < len(before.Peers) && before.Peers[idx].PubFingerprint == peerAfter.PubFingerprint {
		beforeTx = before.Peers[idx].TxBytes
	}
	conf := graph.ConfidenceLikely
	if peerAfter.TxBytes > beforeTx && peerAfter.RxBytes == 0 {
		conf = graph.ConfidenceConfirmed
	}
	return broken("WG_NO_HANDSHAKE", conf,
		fmt.Sprintf("peer %s on %s has no completed handshake (no reply to the WireGuard UDP port)", peerAfter.PubFingerprint, after.Device),
		"check that the WireGuard endpoint UDP port is reachable (not dropped by a firewall on the path)", ev)
}

// --- helpers -----------------------------------------------------------------

func peerCovering(st State, addr string) (*Peer, int) {
	ip := net.ParseIP(addr)
	if ip == nil {
		return nil, -1
	}
	for i := range st.Peers {
		for _, cidr := range st.Peers[i].AllowedIPs {
			_, n, err := net.ParseCIDR(cidr)
			if err == nil && n.Contains(ip) {
				return &st.Peers[i], i
			}
		}
	}
	return nil, -1
}

func describe(st State, addr string) string {
	var parts []string
	for _, p := range st.Peers {
		parts = append(parts, fmt.Sprintf("%s[%s]", p.PubFingerprint, strings.Join(p.AllowedIPs, ",")))
	}
	return fmt.Sprintf("%s peers for %s: %s", st.Device, addr, strings.Join(parts, " "))
}

func ok(summary string, ev []graph.EvItem) Result {
	return Result{Stage: graph.StageResult{ID: graph.StageWireGuard, Status: graph.StatusOK, Summary: summary}, Evidence: ev}
}

func broken(code string, conf graph.Confidence, summary, suggestion string, ev []graph.EvItem) Result {
	return Result{
		Stage:    graph.StageResult{ID: graph.StageWireGuard, Status: graph.StatusBroken, Summary: summary},
		Finding:  &graph.Finding{Stage: graph.StageWireGuard, Code: code, Confidence: conf, Summary: summary, Suggestion: suggestion},
		Evidence: ev,
	}
}

func fingerprint(pub string) string {
	pub = strings.TrimSpace(pub)
	if len(pub) <= 7 {
		return pub
	}
	return pub[:7] + "…"
}

func cleanNone(s string) string {
	if s == "(none)" {
		return ""
	}
	return s
}

func splitAllowed(s string) []string {
	if s == "" || s == "(none)" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func atoi(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}
