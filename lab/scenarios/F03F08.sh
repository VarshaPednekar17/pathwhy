#!/usr/bin/env bash
# lab/scenarios/F03F08.sh — compound: an unreachable DNS server AND a firewall
# rule that drops the target TCP port. The EARLIEST fault on the path wins.
# Expected: dns / DNS_SERVER_UNREACHABLE (resolution fails before the firewall
# ever matters).
#
# Because the name cannot be resolved, pathwhy never reaches the nftables stage,
# so the drop rule is a buried symptom, not the root cause.

SCENARIO_ID="F03F08"

scenario_inject() {
  # F03: no hosts entry, and the only nameserver is unreachable TEST-NET-1.
  printf 'hosts: files dns\n'    > "/etc/netns/$NS_C/nsswitch.conf"
  printf '127.0.0.1 localhost\n' > "/etc/netns/$NS_C/hosts"
  printf 'nameserver 192.0.2.53\n' > "/etc/netns/$NS_C/resolv.conf"
  # F08: a client output rule drops the target TCP port (never reached).
  nsx "$NS_C" nft add table inet pwlab
  nsx "$NS_C" nft add chain inet pwlab out '{ type filter hook output priority 0; policy accept; }'
  nsx "$NS_C" nft add rule inet pwlab out tcp dport "$SVC_PORT" drop
}

scenario_target() {
  printf '%s' "$TARGET"
}
