#!/usr/bin/env bash
# lab/lib/selftest.sh — unit tests for the lab's pure helper functions.
#
# Runs WITHOUT root and WITHOUT creating any namespaces: it exercises only the
# name-parsing and stale-detection logic that decides what cleanup is allowed to
# touch. This is the proof that stale-sweep is scoped strictly to pathwhy-owned
# namespaces. Run: bash lab/lib/selftest.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$HERE/common.sh"

fails=0
ok()   { printf '  ok   %s\n' "$1"; }
bad()  { printf '  FAIL %s\n' "$1"; fails=$((fails + 1)); }

# pwlab_owner_of_name: recognizes our names, rejects everything else.
check_owner() { # name expect_rc expect_owner
  local name="$1" want_rc="$2" want_owner="${3:-}" got_owner rc
  set +e; got_owner="$(pwlab_owner_of_name "$name")"; rc=$?; set -e
  if [[ "$rc" == "$want_rc" && "$got_owner" == "$want_owner" ]]; then
    ok "owner_of($name) -> rc=$rc owner='$got_owner'"
  else
    bad "owner_of($name) -> rc=$rc owner='$got_owner' (want rc=$want_rc owner='$want_owner')"
  fi
}

echo "pwlab_owner_of_name:"
check_owner "pwlab_12345_a1b2c3d4_c" 0 "12345"
check_owner "pwlab_9_00ff00ff_s"     0 "9"
check_owner "pwlab_12345_a1b2_r"     0 "12345"   # token length is flexible hex
check_owner "docker0"                1 ""
check_owner "pwlab_abc_deadbeef_c"   1 ""         # non-numeric pid
check_owner "pwlab_12345_xyz_c"      1 ""         # non-hex token
check_owner "pwlab_12345_deadbeef_x" 1 ""         # bad role
check_owner "my_pwlab_12345_de_c"    1 ""         # not anchored at start
check_owner "wg0"                    1 ""

# pwlab_name_is_stale: stale only when ours-by-prefix, not current, owner dead.
echo "pwlab_name_is_stale (PWLAB_FAKE_ALIVE='777'):"
check_stale() { # name current_pid expect_rc label
  local name="$1" cur="$2" want="$3" label="$4" rc
  set +e; PWLAB_FAKE_ALIVE="777" pwlab_name_is_stale "$name" "$cur"; rc=$?; set -e
  if [[ "$rc" == "$want" ]]; then ok "$label (rc=$rc)"; else bad "$label (rc=$rc want=$want)"; fi
}
# rc=0 means "stale, ours to clean"; rc=1 means "leave it alone".
check_stale "pwlab_555_deadbeef_c" 100 0 "dead owner 555 -> stale"
check_stale "pwlab_777_deadbeef_c" 100 1 "live owner 777 -> keep"
check_stale "pwlab_100_deadbeef_c" 100 1 "our own pid -> keep"
check_stale "docker0"              100 1 "foreign ns -> never touched"
check_stale "br-abcdef123456"      100 1 "foreign bridge ns -> never touched"

echo
if [[ $fails -eq 0 ]]; then
  echo "selftest: all passed"
else
  echo "selftest: $fails FAILED"
  exit 1
fi
