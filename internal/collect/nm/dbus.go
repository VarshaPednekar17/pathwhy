package nm

import (
	"context"

	"github.com/godbus/dbus/v5"
)

// DBusNM reads active NetworkManager profiles over the system D-Bus. It is used
// by the CLI; tests inject a fake Reader. The live traversal is a design
// assumption until the lab confirms it (docs/deviations.md, NM-01).
type DBusNM struct{}

const (
	nmDest         = "org.freedesktop.NetworkManager"
	nmPath         = "/org/freedesktop/NetworkManager"
	nmIface        = "org.freedesktop.NetworkManager"
	nmActiveIface  = "org.freedesktop.NetworkManager.Connection.Active"
	nmDeviceIface  = "org.freedesktop.NetworkManager.Device"
	nmSettingsConn = "org.freedesktop.NetworkManager.Settings.Connection"
)

// Read enumerates active connections and, for each, the managed device and the
// ipv4/ipv6 dns/route settings. available is false when NetworkManager is not on
// the bus, in which case there is nothing to annotate.
func (DBusNM) Read(ctx context.Context) (State, bool, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return State{}, false, err
	}
	defer conn.Close()

	mgr := conn.Object(nmDest, dbus.ObjectPath(nmPath))
	v, err := mgr.GetProperty(nmIface + ".ActiveConnections")
	if err != nil {
		return State{}, false, err // NetworkManager not present
	}
	active, ok := v.Value().([]dbus.ObjectPath)
	if !ok {
		return State{}, true, nil
	}

	var st State
	for _, ap := range active {
		p := readActive(ctx, conn, ap)
		if p.Device != "" || p.Name != "" {
			st.Profiles = append(st.Profiles, p)
		}
	}
	return st, true, nil
}

func readActive(ctx context.Context, conn *dbus.Conn, ap dbus.ObjectPath) Profile {
	obj := conn.Object(nmDest, ap)
	var p Profile
	if v, err := obj.GetProperty(nmActiveIface + ".Id"); err == nil {
		p.Name, _ = v.Value().(string)
	}
	if v, err := obj.GetProperty(nmActiveIface + ".Devices"); err == nil {
		if devs, ok := v.Value().([]dbus.ObjectPath); ok && len(devs) > 0 {
			d := conn.Object(nmDest, devs[0])
			if dv, err := d.GetProperty(nmDeviceIface + ".IpInterface"); err == nil {
				p.Device, _ = dv.Value().(string)
			}
		}
	}
	if v, err := obj.GetProperty(nmActiveIface + ".Connection"); err == nil {
		if cp, ok := v.Value().(dbus.ObjectPath); ok {
			applySettings(ctx, conn.Object(nmDest, cp), &p)
		}
	}
	return p
}

// applySettings pulls ignore-auto-dns / never-default / mtu out of the
// connection's nested settings map (a{sa{sv}}).
func applySettings(ctx context.Context, sc dbus.BusObject, p *Profile) {
	var settings map[string]map[string]dbus.Variant
	if err := sc.CallWithContext(ctx, nmSettingsConn+".GetSettings", 0).Store(&settings); err != nil {
		return
	}
	if v4, ok := settings["ipv4"]; ok {
		p.IPv4IgnoreAutoDNS = variantBool(v4["ignore-auto-dns"])
		if variantBool(v4["never-default"]) {
			p.NeverDefault = true
		}
		p.DNS = append(p.DNS, variantStrings(v4["dns-data"])...)
	}
	if v6, ok := settings["ipv6"]; ok {
		p.IPv6IgnoreAutoDNS = variantBool(v6["ignore-auto-dns"])
		if variantBool(v6["never-default"]) {
			p.NeverDefault = true
		}
		p.DNS = append(p.DNS, variantStrings(v6["dns-data"])...)
	}
	// MTU lives under the device-type setting (e.g. 802-3-ethernet).
	for _, sect := range settings {
		if mtu, ok := sect["mtu"]; ok {
			if n := variantUint(mtu); n > 0 {
				p.MTU = n
			}
		}
	}
}

func variantBool(v dbus.Variant) bool {
	b, _ := v.Value().(bool)
	return b
}

// variantStrings reads a D-Bus "as". NetworkManager exposes the human-readable
// DNS servers under the "dns-data" key (the legacy "dns" key is packed uint32).
func variantStrings(v dbus.Variant) []string {
	s, _ := v.Value().([]string)
	return s
}

func variantUint(v dbus.Variant) int {
	switch n := v.Value().(type) {
	case uint32:
		return int(n)
	case int32:
		return int(n)
	case uint64:
		return int(n)
	default:
		return 0
	}
}
