#!/usr/bin/env bash
# lab/scenarios/C02.sh — healthy control: a dead proxy is set, but no_proxy
# covers the target, so the proxy does not apply and the direct path works.
# Expected: ok.
#
# Uses all_proxy (applies to the target's real service port) so that WITHOUT the
# no_proxy exemption the proxy would apply; no_proxy=lab.test exempts the target
# host (svc-*.lab.test), so pathwhy probes the target directly — which succeeds.
# Catches an engine that ignores no_proxy. Credentials here test redaction.

SCENARIO_ID="C02"

scenario_inject() {
  export all_proxy="http://user:labsecret@192.0.2.1:8080"
  export no_proxy="lab.test"
  unset SUDO_UID
}

scenario_target() {
  printf '%s' "$TARGET"
}
