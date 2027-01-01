#!/usr/bin/env bash
# lab/scenarios/F04.sh — split-DNS misroute: the wg link lacks the corp routing
# domain in systemd-resolved, so corp-name queries go to the default (public)
# server, which cannot resolve them. Expected: dns / DNS_SPLIT_MISROUTE.
#
# WHY THIS SKIPS BY DEFAULT (docs/deviations.md, RESOLVED-01):
#   Detecting a split-DNS misroute requires reading systemd-resolved's per-link
#   domains over the *system* D-Bus bus. That bus is NOT network-namespaced, so
#   pathwhy running inside the client netns talks to the HOST's resolved, not a
#   resolved scoped to the lab's links. There is no way to present a per-link
#   split-DNS configuration to the in-netns probe through the netns boundary.
#
#   Per spec §0 we do not weaken the lab or fake a pass to paper over this. The
#   DNS_SPLIT_MISROUTE detection is instead proven by a recorded resolved fixture
#   in internal/collect/resolve (TestF04SplitMisroute / TestSplitRoutedIsNotMisroute)
#   — which the spec explicitly sanctions ("A recorded D-Bus fixture is useful
#   for unit tests").
#
#   Set PWLAB_RESOLVED=1 only on a host you have specifically prepared so that
#   the probe's resolved view reflects the lab links (e.g. running the probe in a
#   mount+uts+net namespace with a private dbus and a dedicated resolved whose
#   links match). Absent that, this scenario skips rather than lie.

SCENARIO_ID="F04"

scenario_inject() {
  if [[ "${PWLAB_RESOLVED:-0}" != "1" ]]; then
    scenario_skip "systemd-resolved is not drivable per-netns (RESOLVED-01); DNS_SPLIT_MISROUTE is covered by the recorded-fixture unit test"
    return
  fi

  # Best-effort setup for a prepared resolved-capable host: a corp DNS server on
  # the wg link that resolves the corp name, and a default server that does not.
  # The operator's harness is responsible for binding these to resolved links,
  # with the wg link deliberately MISSING the ~corp.example routing domain.
  start_dns_server "$NS_S" "$WG_SERVER"  "$TARGET_HOST" "$WG_SERVICE"   # corp server (wg link)
  start_dns_server "$NS_R" "$ROUTER_CL"  "unused.invalid" "192.0.2.1"    # default server: NXDOMAIN for corp
  printf 'hosts: files resolve dns\n'         > "/etc/netns/$NS_C/nsswitch.conf"
  printf '127.0.0.1 localhost\n'              > "/etc/netns/$NS_C/hosts"
}

scenario_target() {
  printf '%s' "$TARGET"
}
