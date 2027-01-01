#!/usr/bin/env bash
# lab/scenarios/F01.sh — https_proxy points to a dead address.
# Expected: proxy / PROXY_UNREACHABLE.
#
# The target is probed on port 443 so the https scheme selects https_proxy. The
# proxy address 192.0.2.1 (TEST-NET-1) has no route from the client, so the proxy
# reachability probe fails and the proxy is the root cause — the target itself is
# never reached.
#
# pathwhy sources proxy vars from its own environment when SUDO_UID is unset (it
# otherwise walks to the user's shell, which doesn't carry the lab's injection).
# We set the var and unset SUDO_UID on run.sh's shell, which the `ip netns exec
# pathwhy` child inherits. The credentials here exist to prove redaction: they
# must not appear in the scored output.

SCENARIO_ID="F01"

scenario_inject() {
  export https_proxy="http://user:labsecret@192.0.2.1:8080"
  unset SUDO_UID
}

scenario_target() {
  printf '%s:443' "$TARGET_HOST"
}
