//go:build dbusintegration

// Integration check for the real NetworkManager D-Bus adapter (NM-01). It is
// excluded from the default build and run only by lab/integration/dbus_live.sh,
// which starts a private NetworkManager, activates one connection on a test
// device, and sets the PWLIVE_NM_* variables below. It confirms DBusNM.Read
// traverses ActiveConnections -> device -> settings on a live bus, and that
// Annotate turns the result into evidence for that device.
package nm

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLiveNetworkManagerRead(t *testing.T) {
	dev := os.Getenv("PWLIVE_NM_DEVICE")
	wantDNS := os.Getenv("PWLIVE_NM_DNS")
	if dev == "" {
		t.Skip("set PWLIVE_NM_DEVICE to run against a live NetworkManager")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	state, available, err := DBusNM{}.Read(ctx)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !available {
		t.Fatal("NetworkManager reported unavailable, want available on the live bus")
	}

	var found *Profile
	for i := range state.Profiles {
		if state.Profiles[i].Device == dev {
			found = &state.Profiles[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("no active profile for device %q; live profiles: %+v", dev, state.Profiles)
	}

	if !found.IPv4IgnoreAutoDNS {
		t.Errorf("profile %s: IPv4IgnoreAutoDNS = false, want true", dev)
	}
	if !found.NeverDefault {
		t.Errorf("profile %s: NeverDefault = false, want true", dev)
	}
	if wantDNS != "" {
		hasDNS := false
		for _, s := range found.DNS {
			if s == wantDNS {
				hasDNS = true
			}
		}
		if !hasDNS {
			t.Errorf("profile %s: DNS = %v, want to include %s", dev, found.DNS, wantDNS)
		}
	}

	// The pure Annotate path must turn the live state into device evidence.
	ev := Annotate(state, dev)
	if len(ev) == 0 {
		t.Fatalf("Annotate produced no evidence for device %s from live state %+v", dev, state)
	}
	joined := ""
	for _, e := range ev {
		joined += e.Detail + "\n"
	}
	if !strings.Contains(joined, "ignore-auto-dns=true") {
		t.Errorf("Annotate evidence missing ignore-auto-dns=true: %q", joined)
	}
}
