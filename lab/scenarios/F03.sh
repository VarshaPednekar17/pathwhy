#!/usr/bin/env bash
# lab/scenarios/F03.sh — resolv.conf names an unreachable DNS server.
# Expected: dns / DNS_SERVER_UNREACHABLE.
#
# No hosts entry for the target, so resolution must use DNS; the only nameserver
# is 192.0.2.53 (TEST-NET-1), which has no route from the client. Every direct
# query to it is unreachable, so pathwhy reports the server, not a guess about
# the target.

SCENARIO_ID="F03"

scenario_inject() {
  printf 'hosts: files dns\n'                 > "/etc/netns/$NS_C/nsswitch.conf"
  printf '127.0.0.1 localhost\n'              > "/etc/netns/$NS_C/hosts"   # no target entry
  printf 'nameserver 192.0.2.53\n'            > "/etc/netns/$NS_C/resolv.conf"
}

scenario_target() {
  printf '%s' "$TARGET"
}
