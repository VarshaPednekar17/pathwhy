#!/usr/bin/env bash
# lab/scenarios/C03.sh — healthy control: a firewall rule drops a DIFFERENT port.
# Expected: ok.
#
# The output chain drops tcp dport 9999, which does not match the target's port.
# Catches an nftables collector that flags any drop rule regardless of the match.

SCENARIO_ID="C03"

scenario_inject() {
  nsx "$NS_C" nft add table inet pwlab
  nsx "$NS_C" nft add chain inet pwlab out '{ type filter hook output priority 0; policy accept; }'
  nsx "$NS_C" nft add rule inet pwlab out tcp dport 9999 drop
}

scenario_target() {
  printf '%s' "$TARGET"
}
