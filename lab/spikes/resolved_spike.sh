#!/usr/bin/env bash
# lab/spikes/resolved_spike.sh — Task 4 spike: can the lab run a PRIVATE
# systemd-resolved that inside-the-lab queries reach, instead of leaking to the
# host's resolved? (spec §4, "The resolved problem".)
#
# Why this is needed
# ------------------
# `ip netns` isolates the network but NOT D-Bus or systemd. So a naive F04
# (split-DNS via resolved) would talk to the host's org.freedesktop.resolve1 on
# the host's D-Bus, querying the host's network — a silently wrong test.
#
# Approach A (this script): private mount + net namespace, a private
# dbus-daemon, and a private systemd-resolved, with its ONLY upstream a sentinel
# DNS server. Isolation is PROVEN if a query for the sentinel name returns the
# sentinel IP (which the host resolver does not know).
#
# If Approach A fails on a given kernel/distro, fall back to Approach B
# (systemd-nspawn or a full VM); see docs/deviations.md (RESOLVED-01).
#
# MUST run as root in a DISPOSABLE VM. It starts services and changes mounts.
# It confines everything to new namespaces and tears them down on exit.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPERS="$(cd "$HERE/../helpers" && pwd)"

SENTINEL_NAME="probe.pathwhy.test"
SENTINEL_IP="192.0.2.123"          # TEST-NET-1: host resolver will not know this
UPSTREAM_ADDR="127.0.0.2"          # private upstream, loopback inside the net ns
MARKER="PWLAB_SPIKE"
TOKEN="$$"

log()  { printf '[spike] %s\n' "$*" >&2; }
die()  { printf '[spike] FATAL: %s\n' "$*" >&2; exit 3; }

[[ "$(id -u)" -eq 0 ]] || die "needs root; run in a disposable VM"

# Locate systemd-resolved (path varies by distro).
RESOLVED=""
for p in /usr/lib/systemd/systemd-resolved /lib/systemd/systemd-resolved /usr/libexec/systemd/systemd-resolved; do
  [[ -x "$p" ]] && RESOLVED="$p" && break
done
for t in unshare dbus-daemon python3 resolvectl; do
  command -v "$t" >/dev/null 2>&1 || die "missing required tool: $t"
done
[[ -n "$RESOLVED" ]] || die "systemd-resolved binary not found (try Approach B, see docs/deviations.md)"

log "using resolved at $RESOLVED"
log "sentinel: $SENTINEL_NAME -> $SENTINEL_IP via private upstream $UPSTREAM_ADDR"

# Everything below runs inside a fresh mount+net+pid namespace. `unshare --fork
# --pid --mount-proc` gives a private /proc and makes child processes die with
# the namespace, so teardown is automatic when this subshell exits.
export MARKER TOKEN SENTINEL_NAME SENTINEL_IP UPSTREAM_ADDR RESOLVED HELPERS

unshare --mount --net --pid --fork --mount-proc /usr/bin/env bash -euo pipefail <<'INNER'
log() { printf '[spike:ns] %s\n' "$*" >&2; }

# Make mounts in here private so we never disturb the host filesystem view.
mount --make-rprivate / 2>/dev/null || true

# Loopback up; the upstream and resolved stub live on 127.0.0.0/8.
ip link set lo up
ip addr add "${UPSTREAM_ADDR}/8" dev lo 2>/dev/null || true

# Private /run so dbus-daemon and resolved do not touch the host's sockets.
mount -t tmpfs tmpfs /run
mkdir -p /run/dbus /run/systemd/resolve

# Private system D-Bus.
dbus-daemon --system --fork
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
log "private dbus at $DBUS_SYSTEM_BUS_ADDRESS"

# Sentinel upstream DNS (only this server knows SENTINEL_NAME).
python3 "${HELPERS}/dns_sentinel.py" "${UPSTREAM_ADDR}" 53 "${SENTINEL_NAME}" "${SENTINEL_IP}" "${MARKER}" "${TOKEN}" &
sleep 0.3

# Point resolved at the sentinel upstream via a private resolved.conf.
printf '[Resolve]\nDNS=%s\nFallbackDNS=\nDNSStubListener=yes\n' "${UPSTREAM_ADDR}" > /run/pathwhy-resolved.conf
mount --bind /run/pathwhy-resolved.conf /etc/systemd/resolved.conf

# Private systemd-resolved, talking to the private bus.
"${RESOLVED}" &
sleep 1.0

# Query THROUGH resolved (D-Bus API) for the sentinel name.
log "querying ${SENTINEL_NAME} through the private resolved..."
answer="$(resolvectl query "${SENTINEL_NAME}" 2>&1 || true)"
printf '%s\n' "$answer" >&2

if printf '%s' "$answer" | grep -q "${SENTINEL_IP}"; then
  log "PASS: private resolved answered with the sentinel IP -> isolation proven"
  exit 0
fi
log "FAIL: sentinel IP not returned; query did not provably reach the private resolved"
log "  -> fall back to Approach B (systemd-nspawn / VM); see docs/deviations.md RESOLVED-01"
exit 1
INNER
rc=$?

if [[ $rc -eq 0 ]]; then
  log "SPIKE RESULT: PASS (Approach A works on this host)"
else
  log "SPIKE RESULT: FAIL/INCONCLUSIVE (rc=$rc) — use Approach B; see docs/deviations.md"
fi
exit $rc
