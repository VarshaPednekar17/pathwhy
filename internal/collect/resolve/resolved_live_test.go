//go:build dbusintegration

// Integration check for the real systemd-resolved D-Bus adapter (DNS-01). It is
// excluded from the default build and run only by lab/integration/dbus_live.sh,
// which starts a private resolved, configures one link, and sets the PWLIVE_*
// variables below. It confirms DBusResolved.Links parses the live `a(iay)` DNS
// and `a(sb)` Domains property shapes, not just a recorded fixture.
package resolve

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLiveResolvedLinks(t *testing.T) {
	link := os.Getenv("PWLIVE_RESOLVED_LINK")
	wantDNS := os.Getenv("PWLIVE_RESOLVED_DNS")
	wantDomain := os.Getenv("PWLIVE_RESOLVED_DOMAIN")
	if link == "" || wantDNS == "" || wantDomain == "" {
		t.Skip("set PWLIVE_RESOLVED_LINK/DNS/DOMAIN to run against a live resolved")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	links, available, err := DBusResolved{}.Links(ctx)
	if err != nil {
		t.Fatalf("Links: %v", err)
	}
	if !available {
		t.Fatal("resolved reported unavailable, want available on the live bus")
	}

	var found *Link
	for i := range links {
		if links[i].Name == link {
			found = &links[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("link %q not found among live links %+v", link, links)
	}

	hasDNS := false
	for _, s := range found.Servers {
		if s == wantDNS {
			hasDNS = true
		}
	}
	if !hasDNS {
		t.Errorf("link %s DNS servers = %v, want to include %s", link, found.Servers, wantDNS)
	}

	hasDomain := false
	for _, d := range found.Domains {
		if d.Name == wantDomain {
			hasDomain = true
		}
	}
	if !hasDomain {
		t.Errorf("link %s domains = %+v, want to include %s", link, found.Domains, wantDomain)
	}

	// RoutesName must agree that the routing domain captures a name under it:
	// this is the per-link routing the split-DNS diagnosis relies on.
	if !found.RoutesName("host." + wantDomain) {
		t.Errorf("link %s should route a name under %s; domains=%+v", link, wantDomain, found.Domains)
	}
}
