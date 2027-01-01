// Package snapshot captures the local network configuration, normalizes away
// volatile fields (counters, lifetimes, handles, handshake times), and writes it
// to a 0600 file for later diffing. Secrets never reach a snapshot: WireGuard
// private and preshared keys are dropped at parse time and proxy credentials are
// redacted through proxy.RedactProxyURL. Normalization is deterministic, so two
// snapshots of unchanged state are byte-identical apart from created_at.
package snapshot

import "sort"

// SchemaVersion is the snapshot file format version.
const SchemaVersion = 1

// Snapshot is the whole captured state.
type Snapshot struct {
	SchemaVersion int               `json:"schema_version"`
	CreatedAt     string            `json:"created_at"`
	Host          Host              `json:"host"`
	Collectors    map[string]string `json:"collectors"` // name -> ok | unavailable | error
	State         State             `json:"state"`
	Targets       []string          `json:"targets"`
}

// Host identifies the machine (never anything user-identifying).
type Host struct {
	Kernel string `json:"kernel"`
	Distro string `json:"distro"`
}

// State is the normalized configuration. Every list is kept sorted so repeated
// captures of the same state serialize identically.
type State struct {
	Links     []Link            `json:"links"`
	Rules     []Rule            `json:"rules"`
	Routes    []Route           `json:"routes"`
	DNS       []DNSLink         `json:"dns"`
	NM        []NMProfile       `json:"nm"`
	WireGuard []WGDevice        `json:"wireguard"`
	NFT       []NFTRule         `json:"nft"`
	Proxy     map[string]string `json:"proxy"`
}

type Link struct {
	Name string `json:"name"`
	MTU  int    `json:"mtu"`
}

type Rule struct {
	Priority int    `json:"priority"`
	Src      string `json:"src,omitempty"`
	Dst      string `json:"dst,omitempty"`
	Table    string `json:"table,omitempty"`
	Action   string `json:"action,omitempty"` // blackhole | prohibit | unreachable | ""
}

type Route struct {
	Dst     string `json:"dst"`
	Dev     string `json:"dev,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	PrefSrc string `json:"prefsrc,omitempty"`
	Table   string `json:"table,omitempty"`
	Type    string `json:"type,omitempty"` // blackhole | prohibit | unreachable | ""
}

type DNSLink struct {
	Link    string   `json:"link"`
	Servers []string `json:"servers"`
	Domains []string `json:"domains"`
}

type NMProfile struct {
	Name          string `json:"name"`
	Device        string `json:"device"`
	IgnoreAutoDNS bool   `json:"ignore_auto_dns"`
	NeverDefault  bool   `json:"never_default"`
	MTU           int    `json:"mtu,omitempty"`
}

type WGDevice struct {
	Name  string   `json:"name"`
	Peers []WGPeer `json:"peers"`
}

// WGPeer carries only non-secret, non-volatile fields: the public-key
// fingerprint, the allowed IPs, and the endpoint. Keys, handshake time and byte
// counters are never stored.
type WGPeer struct {
	PubFingerprint string   `json:"pub_fingerprint"`
	AllowedIPs     []string `json:"allowed_ips"`
	Endpoint       string   `json:"endpoint,omitempty"`
}

// NFTRule is one rule reduced to its family/table/chain and a normalized text of
// its expression, with handles and counters stripped.
type NFTRule struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Chain  string `json:"chain"`
	Expr   string `json:"expr"`
}

// Normalize sorts every list and the allowed-IP / domain / server slices so the
// snapshot serializes deterministically. It mutates s in place and returns it.
func (s *Snapshot) Normalize() *Snapshot {
	st := &s.State
	sort.Slice(st.Links, func(i, j int) bool { return st.Links[i].Name < st.Links[j].Name })
	sort.Slice(st.Rules, func(i, j int) bool {
		if st.Rules[i].Priority != st.Rules[j].Priority {
			return st.Rules[i].Priority < st.Rules[j].Priority
		}
		return st.Rules[i].Dst < st.Rules[j].Dst
	})
	sort.Slice(st.Routes, func(i, j int) bool {
		if st.Routes[i].Dst != st.Routes[j].Dst {
			return st.Routes[i].Dst < st.Routes[j].Dst
		}
		return st.Routes[i].Table < st.Routes[j].Table
	})
	sort.Slice(st.DNS, func(i, j int) bool { return st.DNS[i].Link < st.DNS[j].Link })
	for i := range st.DNS {
		sort.Strings(st.DNS[i].Servers)
		sort.Strings(st.DNS[i].Domains)
	}
	sort.Slice(st.NM, func(i, j int) bool { return st.NM[i].Name < st.NM[j].Name })
	sort.Slice(st.WireGuard, func(i, j int) bool { return st.WireGuard[i].Name < st.WireGuard[j].Name })
	for i := range st.WireGuard {
		ps := st.WireGuard[i].Peers
		for j := range ps {
			sort.Strings(ps[j].AllowedIPs)
		}
		sort.Slice(ps, func(a, b int) bool { return ps[a].PubFingerprint < ps[b].PubFingerprint })
	}
	sort.Slice(st.NFT, func(i, j int) bool {
		a, b := st.NFT[i], st.NFT[j]
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.Table != b.Table {
			return a.Table < b.Table
		}
		if a.Chain != b.Chain {
			return a.Chain < b.Chain
		}
		return a.Expr < b.Expr
	})
	sort.Strings(s.Targets)
	return s
}
