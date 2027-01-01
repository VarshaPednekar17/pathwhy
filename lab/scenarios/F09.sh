#!/usr/bin/env bash
# lab/scenarios/F09.sh — path-MTU black hole on the non-VPN path. Expected:
# mtu / PMTU_BLACKHOLE.
#
# F09 uses the underlay (non-VPN) path: the target is the server's underlay
# address, reached client -> router -> server. The router's server-facing link is
# shrunk to MTU 1300 and the router drops the ICMP "fragmentation needed" replies
# it would otherwise send, so small packets (and the TCP handshake) get through
# but large ones vanish with no PMTU signal. TCP connect succeeds; the MTU stage
# is the fault — which is why pathwhy runs the MTU probe even on a good connect.

SCENARIO_ID="F09"

scenario_inject() {
  # Echo service on the server's UNDERLAY address (bypasses wg).
  nsx "$NS_S" python3 "$LAB_DIR/helpers/tcp_echo.py" "$SERVER_UL" "$SVC_PORT" "$PROC_MARKER" "$RUN_TOKEN" \
      >>"$STATE_DIR/echo_f09.log" 2>&1 &
  record_pid "$!"
  sleep 0.3

  # Small MTU on the router's server-facing link, and drop frag-needed replies.
  nsx "$NS_R" ip link set "$IF_RS_R" mtu 1300
  nsx "$NS_R" nft add table inet pwlab
  nsx "$NS_R" nft add chain inet pwlab out '{ type filter hook output priority 0; policy accept; }'
  nsx "$NS_R" nft add rule inet pwlab out icmp type destination-unreachable drop
}

scenario_target() {
  printf '%s:%s' "$SERVER_UL" "$SVC_PORT"
}
