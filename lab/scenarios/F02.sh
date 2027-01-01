#!/usr/bin/env bash
# lab/scenarios/F02.sh — a stale /etc/hosts entry shadows a working DNS answer.
# Expected: dns / DNS_HOSTS_OVERRIDE.
#
# A real DNS server (the sentinel, on the server over wg) answers the target
# name with its CORRECT address. The client's hosts file is rewritten to pin the
# same name to a wrong, stale address, and nsswitch keeps files before dns. The
# application therefore uses the stale address; pathwhy compares hosts against
# the live DNS answer, sees they differ, and names the hosts entry.

SCENARIO_ID="F02"

scenario_inject() {
  # DNS server returns the real service address.
  start_dns_server "$NS_S" "$WG_SERVER" "$TARGET_HOST" "$WG_SERVICE"

  # Client: files before dns, a STALE hosts entry, resolver pointed at the server.
  printf 'hosts: files dns\n'                         > "/etc/netns/$NS_C/nsswitch.conf"
  printf '127.0.0.1 localhost\n192.0.2.77 %s\n' "$TARGET_HOST" \
                                                      > "/etc/netns/$NS_C/hosts"
  printf 'nameserver %s\n' "$WG_SERVER"               > "/etc/netns/$NS_C/resolv.conf"
}

scenario_target() {
  printf '%s' "$TARGET"
}
