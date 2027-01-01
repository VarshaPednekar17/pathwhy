#!/usr/bin/env bash
# lab/scenarios/C04.sh — healthy control: a second WireGuard peer with no
# handshake, unused by the target. Expected: ok.
#
# The live peer still covers the service address and has handshook; the extra
# dead peer covers an unrelated range. Catches a wireguard collector that flags
# WG_NO_HANDSHAKE for any peer rather than the one that carries the target.

SCENARIO_ID="C04"

scenario_inject() {
  local deadpub
  deadpub="$(wg genkey | wg pubkey)"   # ephemeral; never written to disk
  nsx "$NS_C" wg set wg0 peer "$deadpub" allowed-ips "10.77.0.0/24"
}

scenario_target() {
  printf '%s' "$TARGET"
}
