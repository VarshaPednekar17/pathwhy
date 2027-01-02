#!/usr/bin/env bash
# lab/integration/dbus_live.sh — exercise pathwhy's real D-Bus adapters against
# live systemd-resolved and NetworkManager daemons (docs/deviations.md DNS-01,
# NM-01). Unlike the ip netns fault lab, this does not probe a target; it checks
# that DBusResolved.Links and DBusNM.Read read a real daemon correctly, via the
# build-tagged integration tests.
#
# It needs root and a clean, systemd-free environment (its own dbus-daemon,
# resolved and NetworkManager), so run it in a disposable container or VM — e.g.
#
#   docker run --rm -i --privileged -v "$PWD:/src:ro" golang:1.26-bookworm \
#       bash -c 'cp -a /src /w && cd /w && lab/integration/dbus_live.sh'
#
# It installs dbus, systemd-resolved and network-manager with apt if they are
# missing. It never weakens a check: a daemon that cannot be driven is a failure.

set -uo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_DIR"

log() { printf '[dbus-live] %s\n' "$*"; }
die() { printf '[dbus-live] FATAL: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root"
command -v go >/dev/null || die "go toolchain not found"

if ! command -v dbus-daemon >/dev/null || ! command -v NetworkManager >/dev/null \
	|| ! command -v systemd-resolved >/dev/null 2>&1 && [ ! -x /usr/lib/systemd/systemd-resolved ]; then
	log "installing daemons"
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq
	apt-get install -y -qq dbus systemd-resolved network-manager iproute2 >/dev/null
fi

# --- private system bus -------------------------------------------------------
mkdir -p /run/dbus
if [ ! -S /run/dbus/system_bus_socket ]; then
	dbus-daemon --system --fork || die "could not start dbus-daemon"
	sleep 0.3
fi

cleanup() {
	pkill -f systemd-resolved 2>/dev/null
	pkill -x NetworkManager 2>/dev/null
	ip link del rlink0 2>/dev/null
}
trap cleanup EXIT

rc=0

# --- systemd-resolved: one link with a split DNS server + routing domain ------
log "starting systemd-resolved"
# Our manually started instance must own the bus name (no systemd to activate it).
rm -f /usr/share/dbus-1/system-services/org.freedesktop.resolve1.service
rm -rf /run/systemd/resolve
install -d -o systemd-resolve -g systemd-resolve /run/systemd/resolve 2>/dev/null \
	|| install -d /run/systemd/resolve
/usr/lib/systemd/systemd-resolved >/tmp/pw-resolved.log 2>&1 &
sleep 1.5
ip link add rlink0 type dummy && ip link set rlink0 up
RIDX="$(cat /sys/class/net/rlink0/ifindex)"
busctl --system call org.freedesktop.resolve1 /org/freedesktop/resolve1 \
	org.freedesktop.resolve1.Manager SetLinkDNS 'ia(iay)' "$RIDX" 1 2 4 192 0 2 53 >/dev/null \
	|| die "SetLinkDNS failed (resolved not serving? see /tmp/pw-resolved.log)"
busctl --system call org.freedesktop.resolve1 /org/freedesktop/resolve1 \
	org.freedesktop.resolve1.Manager SetLinkDomains 'ia(sb)' "$RIDX" 1 corp.example true >/dev/null \
	|| die "SetLinkDomains failed"

log "running resolved adapter test"
PWLIVE_RESOLVED_LINK=rlink0 PWLIVE_RESOLVED_DNS=192.0.2.53 PWLIVE_RESOLVED_DOMAIN=corp.example \
	go test -tags dbusintegration ./internal/collect/resolve/ -run TestLiveResolvedLinks -count=1 -v || rc=1

# --- NetworkManager: one active profile with ignore-auto-dns + a DNS server ---
log "starting NetworkManager"
# The distro ships a rule that leaves everything but wifi/wwan unmanaged; drop it.
rm -f /usr/lib/NetworkManager/conf.d/10-globally-managed-devices.conf
mkdir -p /etc/NetworkManager/conf.d
printf '[keyfile]\nunmanaged-devices=none\n' > /etc/NetworkManager/conf.d/99-pw-manage.conf
/usr/sbin/NetworkManager --no-daemon >/tmp/pw-nm.log 2>&1 &
sleep 3
# Let NM create and manage the device via the connection (a pre-existing veth
# stays unmanaged).
nmcli con add type dummy con-name pwlive ifname pwdummy \
	ipv4.method manual ipv4.addresses 10.123.0.2/24 ipv4.dns 192.0.2.53 \
	ipv4.ignore-auto-dns yes ipv4.never-default yes ipv6.method ignore >/dev/null \
	|| die "nmcli con add failed (see /tmp/pw-nm.log)"
nmcli con up pwlive >/dev/null || die "nmcli con up failed"
sleep 1.5

log "running NetworkManager adapter test"
PWLIVE_NM_DEVICE=pwdummy PWLIVE_NM_DNS=192.0.2.53 \
	go test -tags dbusintegration ./internal/collect/nm/ -run TestLiveNetworkManagerRead -count=1 -v || rc=1

nmcli con delete pwlive >/dev/null 2>&1

[ "$rc" -eq 0 ] && log "all live adapter checks passed" || log "a live adapter check FAILED"
exit "$rc"
