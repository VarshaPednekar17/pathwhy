#!/usr/bin/env bash
# lab/scenarios/F08.sh — a client output rule drops the target TCP port.
# Expected: nftables / NFT_DROP.
#
# WireGuard is healthy (the rule is TCP, not the wg UDP port), so nftables is the
# earliest fault. Without --trace pathwhy reports this at `likely` from a static
# ruleset match, which the scorer accepts.

SCENARIO_ID="F08"

scenario_inject() {
  nsx "$NS_C" nft add table inet pwlab
  nsx "$NS_C" nft add chain inet pwlab out '{ type filter hook output priority 0; policy accept; }'
  nsx "$NS_C" nft add rule inet pwlab out tcp dport "$SVC_PORT" drop
}

scenario_target() {
  printf '%s' "$TARGET"
}
