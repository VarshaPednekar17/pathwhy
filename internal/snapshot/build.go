package snapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/nm"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/proxy"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/resolve"
	"github.com/VarshaPednekar17/pathwhy/internal/collect/wireguard"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Deps are the (injectable) inputs Build needs. Exec is required; the D-Bus
// readers and proxy environment are optional. Everything runs through an
// interface so Build is tested against recorded command output.
type Deps struct {
	Exec     sys.Exec
	Resolved resolve.Resolved
	NM       nm.Reader
	ProxyEnv map[string]string
	Targets  []string
	Now      func() time.Time
	Host     Host // if zero, left empty (the CLI fills it from the real host)
}

// Build captures and normalizes the current state. A collector that is absent or
// unreadable is recorded in Collectors and leaves its state empty; Build never
// fails because one source is missing.
func Build(ctx context.Context, d Deps) (*Snapshot, error) {
	now := d.Now
	if now == nil {
		now = time.Now
	}
	snap := &Snapshot{
		SchemaVersion: SchemaVersion,
		CreatedAt:     now().UTC().Format(time.RFC3339),
		Host:          d.Host,
		Collectors:    map[string]string{},
		Targets:       append([]string{}, d.Targets...),
	}

	snap.State.Links = parseLinks(runJSON(ctx, d.Exec, "ip", "-j", "link", "show"))
	snap.State.Rules = parseRules(runJSON(ctx, d.Exec, "ip", "-j", "rule", "show"))
	snap.State.Routes = parseRoutes(runJSON(ctx, d.Exec, "ip", "-j", "route", "show", "table", "all"))

	snap.State.WireGuard = collectWireGuard(ctx, d.Exec, snap.Collectors)
	snap.State.NFT = collectNFT(ctx, d.Exec, snap.Collectors)
	snap.State.DNS = collectDNS(ctx, d.Resolved, snap.Collectors)
	snap.State.NM = collectNM(ctx, d.NM, snap.Collectors)
	snap.State.Proxy = redactEnv(d.ProxyEnv)

	return snap.Normalize(), nil
}

// runJSON runs a command and returns its stdout, or nil on any failure (a
// missing tool simply yields an empty section).
func runJSON(ctx context.Context, e sys.Exec, name string, args ...string) []byte {
	res, err := e.Run(ctx, name, args...)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	return res.Stdout
}

// --- ip link / rule / route --------------------------------------------------

func parseLinks(b []byte) []Link {
	var raw []struct {
		IfName string `json:"ifname"`
		MTU    int    `json:"mtu"`
	}
	if json.Unmarshal(b, &raw) != nil {
		return nil
	}
	var out []Link
	for _, r := range raw {
		if r.IfName == "" {
			continue
		}
		out = append(out, Link{Name: r.IfName, MTU: r.MTU})
	}
	return out
}

func parseRules(b []byte) []Rule {
	var raw []struct {
		Priority int    `json:"priority"`
		Src      string `json:"src"`
		Dst      string `json:"dst"`
		Table    string `json:"table"`
		Action   string `json:"action"`
	}
	if json.Unmarshal(b, &raw) != nil {
		return nil
	}
	var out []Rule
	for _, r := range raw {
		out = append(out, Rule{Priority: r.Priority, Src: r.Src, Dst: r.Dst, Table: r.Table, Action: r.Action})
	}
	return out
}

func parseRoutes(b []byte) []Route {
	var raw []struct {
		Dst     string          `json:"dst"`
		Dev     string          `json:"dev"`
		Gateway string          `json:"gateway"`
		PrefSrc string          `json:"prefsrc"`
		Table   string          `json:"table"`
		Type    string          `json:"type"`
		Flags   json.RawMessage `json:"flags"`
	}
	if json.Unmarshal(b, &raw) != nil {
		return nil
	}
	var out []Route
	for _, r := range raw {
		out = append(out, Route{Dst: r.Dst, Dev: r.Dev, Gateway: r.Gateway, PrefSrc: r.PrefSrc, Table: r.Table, Type: r.Type})
	}
	return out
}

// --- wireguard (no key material, no handshake/counters) ----------------------

func collectWireGuard(ctx context.Context, e sys.Exec, status map[string]string) []WGDevice {
	res, err := e.Run(ctx, "wg", "show", "interfaces")
	if err != nil || res.ExitCode != 0 {
		status["wireguard"] = "unavailable"
		return nil
	}
	status["wireguard"] = "ok"
	var devs []WGDevice
	for _, dev := range strings.Fields(string(res.Stdout)) {
		st, ok, err := (wireguard.Collector{Exec: e}).Dump(ctx, dev)
		if err != nil || !ok {
			continue
		}
		d := WGDevice{Name: dev}
		for _, p := range st.Peers {
			d.Peers = append(d.Peers, WGPeer{PubFingerprint: p.PubFingerprint, AllowedIPs: p.AllowedIPs, Endpoint: p.Endpoint})
		}
		devs = append(devs, d)
	}
	return devs
}

// --- nftables (strip handles and counters) -----------------------------------

func collectNFT(ctx context.Context, e sys.Exec, status map[string]string) []NFTRule {
	res, err := e.Run(ctx, "nft", "-j", "list", "ruleset")
	if err != nil || res.ExitCode != 0 {
		status["nftables"] = "unavailable"
		return nil
	}
	status["nftables"] = "ok"
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(res.Stdout, &doc) != nil {
		return nil
	}
	var out []NFTRule
	for _, el := range doc.Nftables {
		raw, ok := el["rule"]
		if !ok {
			continue
		}
		var r struct {
			Family string            `json:"family"`
			Table  string            `json:"table"`
			Chain  string            `json:"chain"`
			Expr   []json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		out = append(out, NFTRule{Family: r.Family, Table: r.Table, Chain: r.Chain, Expr: normalizeExpr(r.Expr)})
	}
	return out
}

// normalizeExpr renders a rule's expression to stable text with the volatile
// "counter" statement removed, so a snapshot does not churn on packet counts.
func normalizeExpr(exprs []json.RawMessage) string {
	var parts []string
	for _, e := range exprs {
		var obj map[string]json.RawMessage
		if json.Unmarshal(e, &obj) != nil {
			continue
		}
		for k, v := range obj {
			if k == "counter" {
				continue // volatile
			}
			parts = append(parts, k+":"+string(v))
		}
	}
	// Stable order within a rule.
	return strings.Join(sortedStrings(parts), " ")
}

// --- dns (resolved) / nm / proxy ---------------------------------------------

func collectDNS(ctx context.Context, r resolve.Resolved, status map[string]string) []DNSLink {
	if r == nil {
		return nil
	}
	links, ok, err := r.Links(ctx)
	if err != nil || !ok {
		status["resolved"] = "unavailable"
		return nil
	}
	status["resolved"] = "ok"
	var out []DNSLink
	for _, l := range links {
		var domains []string
		for _, d := range l.Domains {
			domains = append(domains, d.Name)
		}
		out = append(out, DNSLink{Link: l.Name, Servers: l.Servers, Domains: domains})
	}
	return out
}

func collectNM(ctx context.Context, r nm.Reader, status map[string]string) []NMProfile {
	if r == nil {
		return nil
	}
	st, ok, err := r.Read(ctx)
	if err != nil || !ok {
		status["networkmanager"] = "unavailable"
		return nil
	}
	status["networkmanager"] = "ok"
	var out []NMProfile
	for _, p := range st.Profiles {
		out = append(out, NMProfile{
			Name: p.Name, Device: p.Device,
			IgnoreAutoDNS: p.IPv4IgnoreAutoDNS || p.IPv6IgnoreAutoDNS,
			NeverDefault:  p.NeverDefault, MTU: p.MTU,
		})
	}
	return out
}

// redactEnv keeps only proxy-relevant variables, with any credentials in a proxy
// URL stripped through the shared redaction point.
func redactEnv(env map[string]string) map[string]string {
	if len(env) == 0 {
		return map[string]string{}
	}
	out := map[string]string{}
	for k, v := range env {
		lk := strings.ToLower(k)
		if strings.HasSuffix(lk, "_proxy") || lk == "no_proxy" {
			out[k] = proxy.RedactProxyURL(v)
		}
	}
	return out
}

func sortedStrings(s []string) []string {
	cp := append([]string{}, s...)
	for i := 1; i < len(cp); i++ {
		for j := i; j > 0 && cp[j-1] > cp[j]; j-- {
			cp[j-1], cp[j] = cp[j], cp[j-1]
		}
	}
	return cp
}

// Describe gives the one-line summary the CLI prints after writing a snapshot.
func Describe(s *Snapshot) string {
	return fmt.Sprintf("links %d, rules %d, routes %d, nft rules %d, wg peers %d, targets %d",
		len(s.State.Links), len(s.State.Rules), len(s.State.Routes), len(s.State.NFT),
		wgPeerCount(s.State.WireGuard), len(s.Targets))
}

func wgPeerCount(devs []WGDevice) int {
	n := 0
	for _, d := range devs {
		n += len(d.Peers)
	}
	return n
}
