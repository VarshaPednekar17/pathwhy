#!/usr/bin/env bash
# lab/scenarios/F10.sh — nothing listens on the port. Expected: tcp / TCP_REFUSED.
#
# The topology's echo service listens on WG_SERVICE:SVC_PORT. We point the target
# at a neighbouring TCP port with no listener: the server's kernel answers the
# SYN with a RST, so the client sees ECONNREFUSED. The path below TCP is healthy,
# which is the point — the failure is purely "no service on this port".

SCENARIO_ID="F10"

scenario_inject() {
  : # no system change; the closed port is selected in scenario_target
}

scenario_target() {
  local p=$(( SVC_PORT + 1 ))
  (( p > 65535 )) && p=$(( SVC_PORT - 1 ))
  printf '%s:%s' "$TARGET_HOST" "$p"
}
