#!/usr/bin/env bash
# lab/scenarios/F07.sh — the router drops the WireGuard UDP port, so the tunnel
# never handshakes. Expected: wireguard / WG_NO_HANDSHAKE.
#
# AllowedIPs and the route are fine; the handshake packets (UDP dport WG_PORT,
# client -> server via the router) are dropped on the router's forward hook, so
# the peer's latest-handshake stays 0 while the probe pushes tx with no rx.

SCENARIO_ID="F07"

scenario_inject() {
  nsx "$NS_R" nft add table inet pwlab
  # Chain name avoids nft's reserved 'fwd' statement keyword.
  nsx "$NS_R" nft add chain inet pwlab fwdchain '{ type filter hook forward priority 0; policy accept; }'
  nsx "$NS_R" nft add rule inet pwlab fwdchain udp dport "$WG_PORT" drop
  # Give any existing handshake time to expire / ensure none completes.
  sleep 1
}

scenario_target() {
  printf '%s' "$TARGET"
}
