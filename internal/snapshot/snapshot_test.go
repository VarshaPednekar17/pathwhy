package snapshot

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Planted FAKE secrets that must never reach a snapshot.
const (
	fakePriv = "PRIVATEKEYsecretAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	fakePSK  = "PRESHAREDKEYsecretBBBBBBBBBBBBBBBBBBBBBBBBB="
	peerPub  = "PUBLICKEYccccccccccccccccccccccccccccccccc="
)

func fixtures() sys.Exec {
	wgDump := strings.Join([]string{
		// interface line: private key in field 0 is never retained.
		fakePriv + "\tSERVERPUBdddddddddddddddddddddddddddddddd=\t51820\toff",
		// peer line: public key, preshared key (dropped), endpoint, allowed-ips, ...
		peerPub + "\t" + fakePSK + "\t1.2.3.4:51820\t10.8.0.1/32,10.9.0.0/24\t1700000000\t1000\t2000\toff",
	}, "\n")
	nftRuleset := `{"nftables":[
	  {"table":{"family":"inet","name":"filter"}},
	  {"rule":{"family":"inet","table":"filter","chain":"output","handle":7,
	    "expr":[
	      {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":5432}},
	      {"counter":{"packets":9,"bytes":540}},
	      {"drop":null}
	    ]}}
	]}`
	return sys.NewReplay(map[string]sys.Result{
		"ip -j link show":            {Stdout: []byte(`[{"ifname":"lo","mtu":65536},{"ifname":"wg0","mtu":1420}]`)},
		"ip -j rule show":            {Stdout: []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":1000,"src":"all","dst":"10.8.0.20","table":"100"},{"priority":32766,"src":"all","table":"main"}]`)},
		"ip -j route show table all": {Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2","table":"main"},{"type":"blackhole","dst":"default","table":"100"}]`)},
		"wg show interfaces":         {Stdout: []byte("wg0\n")},
		"wg show wg0 dump":           {Stdout: []byte(wgDump)},
		"nft -j list ruleset":        {Stdout: []byte(nftRuleset)},
	})
}

func fixedClock() func() time.Time {
	return func() time.Time { return time.Unix(1700000000, 0) }
}

func build(t *testing.T, env map[string]string) *Snapshot {
	t.Helper()
	s, err := Build(context.Background(), Deps{Exec: fixtures(), ProxyEnv: env, Now: fixedClock(), Targets: []string{"db:5432"}})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return s
}

// The done-check: two snapshots of unchanged state are byte-identical.
func TestIdempotentSnapshots(t *testing.T) {
	a, _ := Marshal(build(t, nil))
	b, _ := Marshal(build(t, nil))
	if !bytes.Equal(a, b) {
		t.Fatalf("two snapshots of unchanged state differ:\n--- a ---\n%s\n--- b ---\n%s", a, b)
	}
}

// No WireGuard key material, ever.
func TestNoSecretsInSnapshot(t *testing.T) {
	out, _ := Marshal(build(t, map[string]string{"https_proxy": "http://user:pass@proxy:3128"}))
	for _, secret := range []string{fakePriv, fakePSK, "user:pass", "pass@"} {
		if bytes.Contains(out, []byte(secret)) {
			t.Errorf("snapshot leaked secret %q", secret)
		}
	}
	// The peer is kept as a fingerprint, and the proxy URL is redacted.
	if !bytes.Contains(out, []byte("PUBLICK…")) {
		t.Errorf("expected the peer public-key fingerprint in the snapshot")
	}
	if !bytes.Contains(out, []byte("<redacted>@proxy:3128")) {
		t.Errorf("expected the redacted proxy URL in the snapshot")
	}
}

// Volatile fields are stripped: the nft rule is captured but its counter is not.
func TestNftCounterStripped(t *testing.T) {
	s := build(t, nil)
	if len(s.State.NFT) != 1 {
		t.Fatalf("want one nft rule, got %d", len(s.State.NFT))
	}
	if strings.Contains(s.State.NFT[0].Expr, "counter") || strings.Contains(s.State.NFT[0].Expr, "packets") {
		t.Errorf("nft expr should not carry a counter: %q", s.State.NFT[0].Expr)
	}
	if !strings.Contains(s.State.NFT[0].Expr, "drop") {
		t.Errorf("nft expr should keep the drop verdict: %q", s.State.NFT[0].Expr)
	}
}

// The blackhole route in table 100 is captured (it is the F05 fault object).
func TestCapturesBlackholeRoute(t *testing.T) {
	s := build(t, nil)
	found := false
	for _, r := range s.State.Routes {
		if r.Type == "blackhole" && r.Table == "100" {
			found = true
		}
	}
	if !found {
		t.Errorf("blackhole route in table 100 not captured: %+v", s.State.Routes)
	}
}

// Write is 0600 and round-trips through Load.
func TestWriteIsPrivateAndRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snap.json")
	if err := Write(path, build(t, nil)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("snapshot mode = %o, want 600", info.Mode().Perm())
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	a, _ := Marshal(build(t, nil))
	b, _ := Marshal(loaded)
	if !bytes.Equal(a, b) {
		t.Errorf("loaded snapshot differs from written one")
	}
}
