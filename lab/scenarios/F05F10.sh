#!/usr/bin/env bash
# lab/scenarios/F05F10.sh — compound: a blackhole route for the target AND no
# listener on the chosen port. Two faults at once; the EARLIEST on the path wins.
# Expected: route / ROUTE_BLACKHOLE (the route is broken before TCP is reached).
#
# The blackhole rule matches the service address at any port, so the closed port
# is never actually probed — routing dead-ends first. This checks that pathwhy
# reports the earliest fault, not the most obvious symptom.

SCENARIO_ID="F05F10"

scenario_inject() {
  # F05: send the target address to a blackhole table.
  nsx "$NS_C" ip route add blackhole default table 100
  nsx "$NS_C" ip rule add to "$WG_SERVICE/32" lookup 100 priority 1000
  # F10 is realised purely by targeting a closed port (see scenario_target).
}

scenario_target() {
  # A port with no listener, on the same (now blackholed) address.
  local p=$(( SVC_PORT + 1 ))
  (( p > 65535 )) && p=$(( SVC_PORT - 1 ))
  printf '%s:%s' "$TARGET_HOST" "$p"
}
