#!/usr/bin/env bash
# lab/scenarios/C05.sh — healthy control: a blackhole route for an UNRELATED
# subnet. The target is unaffected and must still return ok. This catches an
# engine that flags any blackhole it sees rather than the one on the target path.

SCENARIO_ID="C05"

scenario_inject() {
  # TEST-NET-2 (198.51.100.0/24) never overlaps the randomized lab addresses.
  nsx "$NS_C" ip route add blackhole 198.51.100.0/24
}

scenario_target() {
  printf '%s' "$TARGET"
}
