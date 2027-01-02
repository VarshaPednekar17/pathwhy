package resolve

import (
	"context"
	"net"
	"strings"

	"github.com/godbus/dbus/v5"
)

// DBusResolved reads systemd-resolved's per-link configuration over the system
// D-Bus (spec §3). Used by the CLI; tests use a fake Resolved. Behaviour here is
// a design assumption until the lab confirms it (docs/deviations.md, DNS-01).
type DBusResolved struct{}

const (
	resolve1Dest      = "org.freedesktop.resolve1"
	resolve1Path      = "/org/freedesktop/resolve1"
	resolve1Manager   = "org.freedesktop.resolve1.Manager"
	resolve1LinkIface = "org.freedesktop.resolve1.Link"
)

// Links returns each link's DNS servers and domains. available is false when
// resolved is not reachable on the bus (then resolv.conf is used instead).
func (DBusResolved) Links(ctx context.Context) ([]Link, bool, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()

	mgr := conn.Object(resolve1Dest, dbus.ObjectPath(resolve1Path))

	// resolved's Manager has no "list links" method; it exposes GetLink(ifindex)
	// -> object path. Enumerate the host's interfaces and ask for each one's link
	// object, which also gives us the interface name directly.
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, false, err
	}

	var links []Link
	available := false
	for _, ifi := range ifaces {
		var path dbus.ObjectPath
		callErr := mgr.CallWithContext(ctx, resolve1Manager+".GetLink", 0, int32(ifi.Index)).Store(&path)
		if callErr != nil {
			// A name-resolution error means resolved is not on the bus at all;
			// any other error just means this link has no resolved object.
			if isServiceUnknown(callErr) {
				return nil, false, callErr
			}
			available = true
			continue
		}
		available = true
		obj := conn.Object(resolve1Dest, path)
		l := Link{Name: ifi.Name}
		l.Servers = readLinkDNS(ctx, obj)
		l.Domains, l.DefaultRoute = readLinkDomains(ctx, obj)
		links = append(links, l)
	}
	return links, available, nil
}

// isServiceUnknown reports whether a D-Bus call failed because nothing owns the
// resolved name (resolved is not running), as opposed to a per-link error.
func isServiceUnknown(err error) bool {
	if de, ok := err.(dbus.Error); ok {
		switch de.Name {
		case "org.freedesktop.DBus.Error.ServiceUnknown",
			"org.freedesktop.DBus.Error.NameHasNoOwner":
			return true
		}
	}
	return false
}

func readLinkDNS(ctx context.Context, obj dbus.BusObject) []string {
	v, err := obj.GetProperty(resolve1LinkIface + ".DNS")
	if err != nil {
		return nil
	}
	// DNS is a(iay): array of (family, address-bytes).
	raw, ok := v.Value().([][]interface{})
	if !ok {
		return nil
	}
	var servers []string
	for _, e := range raw {
		if len(e) < 2 {
			continue
		}
		if s := addrBytesToString(e[1]); s != "" {
			servers = append(servers, s)
		}
	}
	return servers
}

func readLinkDomains(ctx context.Context, obj dbus.BusObject) ([]Domain, bool) {
	v, err := obj.GetProperty(resolve1LinkIface + ".Domains")
	if err != nil {
		return nil, false
	}
	// Domains is a(sb): array of (domain, routing-only).
	raw, ok := v.Value().([][]interface{})
	if !ok {
		return nil, false
	}
	var domains []Domain
	defaultRoute := false
	for _, e := range raw {
		if len(e) < 2 {
			continue
		}
		name, _ := e[0].(string)
		routing, _ := e[1].(bool)
		if name == "." {
			defaultRoute = true
		}
		domains = append(domains, Domain{Name: strings.TrimPrefix(name, "~"), RoutingOnly: routing})
	}
	return domains, defaultRoute
}

func addrBytesToString(v interface{}) string {
	b, ok := v.([]byte)
	if !ok {
		return ""
	}
	if len(b) == 4 || len(b) == 16 {
		return net.IP(b).String()
	}
	return ""
}
