#!/usr/bin/env bash
# lab/scenarios/C01.sh — healthy control: a clean path.
#
# A scenario provides two hooks, called by run.sh after build_topology:
#   scenario_inject   — apply the fault (no-op for a clean control)
#   scenario_target   — echo the HOST:PORT to hand to `pathwhy check`
#
# The EXPECTED result lives in lab/expected.yaml (key C01.*), never here and
# never read by the binary. C01 expects verdict "ok".

SCENARIO_ID="C01"

scenario_inject() {
  : # clean path — inject nothing
}

scenario_target() {
  printf '%s' "$TARGET"
}
