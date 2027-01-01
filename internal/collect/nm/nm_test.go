package nm

import (
	"context"
	"strings"
	"testing"
)

// fakeReader stands in for the D-Bus reader.
type fakeReader struct {
	state     State
	available bool
	err       error
}

func (f fakeReader) Read(context.Context) (State, bool, error) {
	return f.state, f.available, f.err
}

func sample() State {
	return State{Profiles: []Profile{
		{Name: "corp-vpn", Device: "wg0", IPv4IgnoreAutoDNS: true, NeverDefault: true, MTU: 1420, DNS: []string{"10.8.0.1"}},
		{Name: "Wired", Device: "eth0", MTU: 1500},
	}}
}

// Annotate explains the settings on the egress device, and only that device.
func TestAnnotateMatchingDevice(t *testing.T) {
	ev := Annotate(sample(), "wg0")
	if len(ev) != 1 {
		t.Fatalf("want one annotation for wg0, got %d: %+v", len(ev), ev)
	}
	d := ev[0].Detail
	for _, want := range []string{`"corp-vpn"`, "wg0", "ignore-auto-dns=true", "never-default=true", "mtu=1420", "dns=10.8.0.1"} {
		if !strings.Contains(d, want) {
			t.Errorf("annotation %q missing %q", d, want)
		}
	}
	if ev[0].Source != "networkmanager" {
		t.Errorf("source = %q, want networkmanager", ev[0].Source)
	}
}

// A device no profile manages produces no annotation (and never a verdict).
func TestAnnotateNoMatch(t *testing.T) {
	if ev := Annotate(sample(), "docker0"); len(ev) != 0 {
		t.Fatalf("unmanaged device should get no annotation, got %+v", ev)
	}
	if ev := Annotate(sample(), ""); len(ev) != 0 {
		t.Fatalf("empty device should get no annotation, got %+v", ev)
	}
}

// A plain wired profile with no special DNS/route settings still names the
// managing profile and its MTU, without inventing flags.
func TestAnnotatePlainProfile(t *testing.T) {
	ev := Annotate(sample(), "eth0")
	if len(ev) != 1 {
		t.Fatalf("want one annotation, got %+v", ev)
	}
	d := ev[0].Detail
	if !strings.Contains(d, "mtu=1500") || strings.Contains(d, "ignore-auto-dns") || strings.Contains(d, "never-default") {
		t.Errorf("plain profile annotation wrong: %q", d)
	}
}

// Missing NetworkManager: available=false, no error surfaced to the caller as a
// crash — the caller treats it as unknown and annotates nothing.
func TestReaderUnavailable(t *testing.T) {
	r := fakeReader{available: false}
	st, ok, err := r.Read(context.Background())
	if ok {
		t.Errorf("available should be false when NetworkManager is absent")
	}
	if err != nil {
		t.Errorf("a missing service is not an error here: %v", err)
	}
	if ev := Annotate(st, "wg0"); len(ev) != 0 {
		t.Errorf("no state should yield no annotation, got %+v", ev)
	}
}
