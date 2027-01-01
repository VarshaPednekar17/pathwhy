#!/usr/bin/env bash
# lab/scenarios/F06.sh — the wg peer's AllowedIPs omits the service address, but
# the route still egresses wg0. Expected: wireguard / WG_NO_ALLOWED_IP.
#
# We narrow the existing peer's AllowedIPs to the server's wg address only, so
# the kernel has no peer to send the service address to and silently drops it.
# The route (WG_NET/24 dev wg0) is untouched, so wireguard is the earliest fault.

SCENARIO_ID="F06"

scenario_inject() {
  local spub
  spub="$(nsx "$NS_C" wg show wg0 peers | head -1)"
  [[ -n "$spub" ]] || die "F06: could not read wg peer public key"
  nsx "$NS_C" wg set wg0 peer "$spub" allowed-ips "$WG_SERVER/32"
}

scenario_target() {
  printf '%s' "$TARGET"
}
