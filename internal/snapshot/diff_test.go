package snapshot

import (
	"strings"
	"testing"
)

// healthy is a baseline snapshot: a route to the service over wg0, a peer that
// covers it, no firewall drop.
func healthy() *Snapshot {
	return (&Snapshot{
		SchemaVersion: SchemaVersion,
		State: State{
			Links:  []Link{{Name: "wg0", MTU: 1420}, {Name: "eth0", MTU: 1500}},
			Routes: []Route{{Dst: "10.8.0.20", Dev: "wg0", Table: "main", PrefSrc: "10.8.0.2"}, {Dst: "default", Dev: "eth0", Table: "main"}},
			WireGuard: []WGDevice{{Name: "wg0", Peers: []WGPeer{
				{PubFingerprint: "aB3fXXX…", AllowedIPs: []string{"10.8.0.0/24"}, Endpoint: "198.51.100.1:51820"},
			}}},
		},
	}).Normalize()
}

func findChange(d DiffResult, substr string) *Change {
	for i := range d.Changes {
		c := d.Changes[i]
		if strings.Contains(c.Path, substr) || strings.Contains(c.After, substr) || strings.Contains(c.Before, substr) {
			return &d.Changes[i]
		}
	}
	return nil
}

// Two identical snapshots diff to nothing.
func TestDiffNoChange(t *testing.T) {
	d := Diff(healthy(), healthy(), "10.8.0.20:5432", nil)
	if d.Changed() {
		t.Fatalf("unchanged state should diff to nothing, got %+v", d.Changes)
	}
}

// F05: a blackhole route for the target appears in the faulty snapshot.
func TestDiffNamesBlackholeRoute(t *testing.T) {
	after := healthy()
	after.State.Routes = append(after.State.Routes, Route{Dst: "default", Table: "100", Type: "blackhole"})
	after.State.Rules = append(after.State.Rules, Rule{Priority: 1000, Dst: "10.8.0.20", Table: "100"})
	after.Normalize()

	d := Diff(healthy(), after, "10.8.0.20:5432", nil)
	if c := findChange(d, "blackhole"); c == nil || c.Op != OpAdd {
		t.Fatalf("diff should name the added blackhole route, got %+v", d.Changes)
	}
	// The ip rule that sends the target to table 100 is related (mentions the addr).
	if c := findChange(d, "10.8.0.20"); c == nil || !c.Related {
		t.Errorf("the rule touching the target address should be related: %+v", d.Changes)
	}
}

// F06: the peer's AllowedIPs no longer cover the service address.
func TestDiffNamesWireGuardAllowedIPs(t *testing.T) {
	after := healthy()
	after.State.WireGuard[0].Peers[0].AllowedIPs = []string{"10.8.0.1/32"} // dropped the /24
	after.Normalize()

	d := Diff(healthy(), after, "10.8.0.20:5432", nil)
	c := findChange(d, "allowed_ips")
	if c == nil || c.Op != OpModify {
		t.Fatalf("diff should name the modified AllowedIPs, got %+v", d.Changes)
	}
	if !c.Related {
		t.Errorf("a wg0 AllowedIPs change must be related to a target routed via wg0: %+v", c)
	}
	if !strings.Contains(c.Before, "10.8.0.0/24") || strings.Contains(c.After, "10.8.0.0/24") {
		t.Errorf("before/after wrong: %+v", c)
	}
}

// F08: an output drop rule for the target port appears.
func TestDiffNamesNftDrop(t *testing.T) {
	after := healthy()
	after.State.NFT = append(after.State.NFT, NFTRule{Family: "inet", Table: "f08", Chain: "output", Expr: `drop:null match:{"dport":5432}`})
	after.Normalize()

	d := Diff(healthy(), after, "10.8.0.20:5432", nil)
	if c := findChange(d, "drop"); c == nil || c.Op != OpAdd || c.Stage != "nftables" {
		t.Fatalf("diff should name the added nft drop rule, got %+v", d.Changes)
	}
}

// An unrelated change (a new link) is listed but not marked related.
func TestDiffUnrelatedChange(t *testing.T) {
	after := healthy()
	after.State.Links = append(after.State.Links, Link{Name: "docker0", MTU: 1500})
	after.Normalize()

	d := Diff(healthy(), after, "10.8.0.20:5432", nil)
	c := findChange(d, "docker0")
	if c == nil || c.Op != OpAdd {
		t.Fatalf("diff should list the new link, got %+v", d.Changes)
	}
	if c.Related {
		t.Errorf("a new docker0 link is not on the target's path: %+v", c)
	}
}

// Incomplete collectors are carried through (so live diffs can report them).
func TestDiffIncomplete(t *testing.T) {
	d := Diff(healthy(), healthy(), "", []string{"nftables"})
	if len(d.Incomplete) != 1 || d.Incomplete[0] != "nftables" {
		t.Errorf("incomplete not carried: %+v", d.Incomplete)
	}
}
