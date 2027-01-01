#!/usr/bin/env bash
# lab/scenarios/F05.sh — route fault: an ip rule sends the target to a
# blackhole table. Expected: route / ROUTE_BLACKHOLE.
#
# The rule matches the service address at a higher priority than the main
# table, so `ip route get` for the target resolves to the blackhole default.

SCENARIO_ID="F05"

scenario_inject() {
  nsx "$NS_C" ip route add blackhole default table 100
  nsx "$NS_C" ip rule add to "$WG_SERVICE/32" lookup 100 priority 1000
}

scenario_target() {
  printf '%s' "$TARGET"
}
