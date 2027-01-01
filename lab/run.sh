#!/usr/bin/env bash
# lab/run.sh — run one fault-lab scenario end to end.
#
#   sudo lab/run.sh C01 [--repeat N] [--keep] [--seed N]
#
# Per iteration: sweep stale pwlab state, build a randomized topology, inject the
# scenario's fault, run `pathwhy check --json` inside the client namespace, score
# the output against lab/expected.yaml, tear everything down (always, via trap),
# and assert no pathwhy-owned namespaces leak. Summarizes at the end and writes
# lab/report.json.
#
# MUST be run as root, in a DISPOSABLE VM or CI runner. It changes network state.
#
# NOTE (milestone 1): the pathwhy engine is not built yet, so `check` does not
# emit a verdict. This harness therefore validates TEARDOWN HYGIENE (the Task 1
# done-check). Scoring C01 PASS needs the engine (Task 3+); until then the score
# line reports "engine not ready" while the harness itself stays green.

set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$LAB_DIR/.." && pwd)"
export LAB_DIR REPO_DIR

# shellcheck source=lib/common.sh
source "$LAB_DIR/lib/common.sh"
# shellcheck source=lib/topology.sh
source "$LAB_DIR/lib/topology.sh"

# --- args --------------------------------------------------------------------

CASE=""
REPEAT=1
KEEP=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repeat) REPEAT="$2"; shift 2 ;;
    --keep)   KEEP=1; shift ;;
    --seed)   export LAB_SEED="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    -*) die "unknown flag: $1" ;;
    *)  [[ -z "$CASE" ]] || die "only one scenario id allowed"; CASE="$1"; shift ;;
  esac
done
[[ -n "$CASE" ]] || die "usage: sudo lab/run.sh <CASE> [--repeat N] [--keep] [--seed N]"

SCENARIO_FILE="$LAB_DIR/scenarios/$CASE.sh"
[[ -f "$SCENARIO_FILE" ]] || die "no scenario file for '$CASE' ($SCENARIO_FILE)"

# --- preconditions -----------------------------------------------------------

require_root
require_cmds ip wg nft python3 awk
require_wireguard_module

# Locate (or build) the pathwhy binary.
if [[ -n "${PATHWHY_BIN:-}" ]]; then
  [[ -x "$PATHWHY_BIN" ]] || die "PATHWHY_BIN=$PATHWHY_BIN is not executable"
else
  require_cmds go
  PATHWHY_BIN="$LAB_DIR/.bin/pathwhy"
  mkdir -p "$LAB_DIR/.bin"
  log "building pathwhy -> $PATHWHY_BIN"
  ( cd "$REPO_DIR" && CGO_ENABLED=0 go build -o "$PATHWHY_BIN" ./cmd/pathwhy )
fi

# Build the scorer once.
SCORE_BIN="$LAB_DIR/.bin/score"
( cd "$REPO_DIR" && CGO_ENABLED=0 go build -o "$SCORE_BIN" ./lab/score )

# --- per-iteration trap ------------------------------------------------------
# cleanup_run is scoped to the current run's OWNER_PID/token (see common.sh).

on_exit() {
  local rc=$?
  [[ "$KEEP" -eq 1 ]] || cleanup_run
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- run one iteration -------------------------------------------------------

REPORT="$LAB_DIR/report.json"
declare -a RESULTS=()
harness_fail=0
score_pass=0
score_skip=0

run_once() {
  local i="$1"
  log "=== $CASE iteration $i/$REPEAT ==="

  sweep_stale
  lab_seed_init
  lab_init

  # Build topology + inject this scenario's fault.
  build_topology
  # shellcheck source=/dev/null
  source "$SCENARIO_FILE"
  [[ "${SCENARIO_ID:-}" == "$CASE" ]] || die "scenario file id mismatch"
  SCENARIO_SKIP=""
  scenario_inject

  # A scenario may skip when its environment cannot host the fault (never fakes).
  if [[ -n "$SCENARIO_SKIP" ]]; then
    log "SKIP $CASE: $SCENARIO_SKIP"
    RESULTS+=("{\"case\":\"$CASE\",\"skipped\":true,\"reason\":\"$SCENARIO_SKIP\"}")
    score_skip=$((score_skip + 1))
    cleanup_run
    assert_no_leftovers || { harness_fail=$((harness_fail + 1)); warn "HARNESS FAIL: leftover namespaces in iteration $i"; }
    return
  fi

  local target; target="$(scenario_target)"

  # Probe from inside the client namespace.
  local result_json="$STATE_DIR/result.json"
  local pexit=0
  nsx "$NS_C" "$PATHWHY_BIN" check "$target" --json >"$result_json" 2>"$STATE_DIR/pathwhy.err" || pexit=$?
  log "pathwhy exit=$pexit"

  # Score (never fatal to the harness).
  local sline
  if sline="$("$SCORE_BIN" -expected "$LAB_DIR/expected.yaml" -case "$CASE" \
        -result "$result_json" -exit "$pexit" 2>>"$STATE_DIR/score.err")"; then
    score_pass=$((score_pass + 1))
  fi
  RESULTS+=("$sline")

  # Teardown for this iteration and assert hygiene.
  cleanup_run
  if ! assert_no_leftovers; then
    harness_fail=$((harness_fail + 1))
    warn "HARNESS FAIL: leftover namespaces in iteration $i"
  fi
}

for ((i = 1; i <= REPEAT; i++)); do
  run_once "$i"
done

# Disable the EXIT trap's cleanup: every iteration already cleaned up.
trap - EXIT INT TERM

# --- report ------------------------------------------------------------------

{
  printf '{\n  "case": "%s",\n  "repeat": %d,\n' "$CASE" "$REPEAT"
  printf '  "harness_clean": %s,\n' "$([[ $harness_fail -eq 0 ]] && echo true || echo false)"
  printf '  "score_pass": %d,\n  "score_skip": %d,\n  "results": [\n' "$score_pass" "$score_skip"
  for idx in "${!RESULTS[@]}"; do
    printf '    %s%s\n' "${RESULTS[$idx]}" "$([[ $idx -lt $((${#RESULTS[@]} - 1)) ]] && echo , || echo '')"
  done
  printf '  ]\n}\n'
} > "$REPORT"

log "report -> $REPORT"
log "harness: $([[ $harness_fail -eq 0 ]] && echo "CLEAN ($REPEAT/$REPEAT no leftovers)" || echo "FAIL ($harness_fail iterations leaked)")"
log "scoring: $score_pass/$REPEAT passed$([[ $score_skip -gt 0 ]] && echo " ($score_skip skipped)" || echo '')"

# Exit status reflects the Task 1 done-check: teardown hygiene.
[[ $harness_fail -eq 0 ]] || exit 1
exit 0
