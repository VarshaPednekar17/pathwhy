package wireguard

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

// Recognizable secrets planted in the dump; they must never surface anywhere.
const (
	privKey = "PRIVATEKEYsecretAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	pskKey  = "PRESHAREDKEYsecretBBBBBBBBBBBBBBBBBBBBBBBBBB="
	peerPub = "aB3fPUBLICkeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
)

// dump builds a `wg show dump` body. handshake/rx/tx let tests vary peer health.
func dump(allowed string, handshake, rx, tx int64) string {
	iface := strings.Join([]string{privKey, "IFACEPUBkeyDDD=", "51820", "off"}, "\t")
	peer := strings.Join([]string{peerPub, pskKey, "192.0.2.9:51820", allowed,
		fmt.Sprint(handshake), fmt.Sprint(rx), fmt.Sprint(tx), "25"}, "\t")
	return iface + "\n" + peer + "\n"
}

func parse(t *testing.T, body string) State {
	t.Helper()
	c := Collector{Exec: sys.NewReplay(map[string]sys.Result{
		"wg show wg0 dump": {Stdout: []byte(body)},
	})}
	st, ok, err := c.Dump(context.Background(), "wg0")
	if err != nil || !ok {
		t.Fatalf("Dump: ok=%v err=%v", ok, err)
	}
	return st
}

// The done-check: no private or preshared key appears in parsed state or output.
func TestNoKeyMaterialLeaks(t *testing.T) {
	st := parse(t, dump("10.8.0.0/24", 1700000000, 500, 500))
	res := Diagnose(st, st, "10.8.0.20")

	var sb strings.Builder
	fmt.Fprintf(&sb, "%+v", st)
	fmt.Fprintf(&sb, "%+v", res.Stage)
	for _, e := range res.Evidence {
		sb.WriteString(e.Detail)
	}
	if res.Finding != nil {
		fmt.Fprintf(&sb, "%+v", *res.Finding)
	}
	out := sb.String()
	for _, secret := range []string{privKey, pskKey, "PRIVATEKEYsecret", "PRESHAREDKEYsecret"} {
		if strings.Contains(out, secret) {
			t.Fatalf("key material leaked into output: %q found", secret)
		}
	}
	// The public key must appear only as a short fingerprint, not in full.
	if strings.Contains(out, peerPub) {
		t.Fatalf("full public key leaked; expected only a fingerprint")
	}
}

// F06: the covering peer's AllowedIPs omits the service address.
func TestF06_NoAllowedIP(t *testing.T) {
	st := parse(t, dump("10.8.0.0/24", 1700000000, 10, 10)) // covers .0/24 but NOT 10.9.x
	res := Diagnose(st, st, "10.9.0.20")
	if res.Finding == nil || res.Finding.Code != "WG_NO_ALLOWED_IP" {
		t.Fatalf("expected WG_NO_ALLOWED_IP, got %+v", res.Finding)
	}
	if res.Finding.Confidence != graph.ConfidenceConfirmed {
		t.Errorf("confidence = %q, want confirmed", res.Finding.Confidence)
	}
}

// F07: the covering peer never handshook; the probe pushed tx, no rx came back.
func TestF07_NoHandshake(t *testing.T) {
	before := parse(t, dump("10.8.0.0/24", 0, 0, 100))
	after := parse(t, dump("10.8.0.0/24", 0, 0, 300)) // tx grew, rx still 0, no handshake
	res := Diagnose(before, after, "10.8.0.20")
	if res.Finding == nil || res.Finding.Code != "WG_NO_HANDSHAKE" {
		t.Fatalf("expected WG_NO_HANDSHAKE, got %+v", res.Finding)
	}
	if res.Finding.Confidence != graph.ConfidenceConfirmed {
		t.Errorf("confidence = %q, want confirmed (tx grew, no rx, no handshake)", res.Finding.Confidence)
	}
}

// A covering peer that has handshook is healthy.
func TestWGHealthy(t *testing.T) {
	st := parse(t, dump("10.8.0.0/24", 1700000000, 5000, 5000))
	res := Diagnose(st, st, "10.8.0.20")
	if res.Finding != nil {
		t.Fatalf("healthy peer should not be flagged: %+v", res.Finding)
	}
	if res.Stage.Status != graph.StatusOK {
		t.Errorf("stage = %s, want ok", res.Stage.Status)
	}
}

// C04: a second, dead peer (no handshake) that does NOT cover the target must
// not cause a false WG_NO_HANDSHAKE — only the covering peer matters.
func TestC04_UnrelatedDeadPeer(t *testing.T) {
	iface := strings.Join([]string{privKey, "IFACEPUBkeyDDD=", "51820", "off"}, "\t")
	live := strings.Join([]string{peerPub, pskKey, "192.0.2.9:51820", "10.8.0.0/24",
		"1700000000", "5000", "5000", "25"}, "\t")
	dead := strings.Join([]string{"deadPEERkeyEEE=", "(none)", "(none)", "10.99.0.0/24",
		"0", "0", "0", "off"}, "\t")
	body := iface + "\n" + live + "\n" + dead + "\n"
	st := parse(t, body)
	res := Diagnose(st, st, "10.8.0.20") // target covered by the LIVE peer
	if res.Finding != nil {
		t.Fatalf("unrelated dead peer must not be flagged: %+v", res.Finding)
	}
}

// A non-wireguard device: Dump reports not-usable without error.
func TestNonWireguardDevice(t *testing.T) {
	c := Collector{Exec: sys.NewReplay(map[string]sys.Result{
		"wg show eth0 dump": {ExitCode: 1, Stderr: []byte("Unable to access interface: No such device")},
	})}
	_, ok, err := c.Dump(context.Background(), "eth0")
	if err != nil || ok {
		t.Fatalf("non-wg device should be ok=false,err=nil; got ok=%v err=%v", ok, err)
	}
}
