#!/usr/bin/env bash
# lab/lib/common.sh — shared infrastructure for the pathwhy fault lab.
#
# Sourced by lab/run.sh. Provides: logging, requirement checks, seeded
# randomization, per-run state, and (the important part) cleanup that is
# STRICTLY SCOPED to pathwhy-owned namespaces and processes.
#
# Ownership model
# ---------------
# Everything the lab creates is tagged with a fixed prefix and the owning
# run.sh PID:
#
#     namespaces:  pwlab_<ownerpid>_<token>_<role>   (role = c | r | s)
#     state dir:   ${STATE_ROOT}/<ownerpid>_<token>/
#     child procs: started with the token in argv, PIDs recorded in state dir
#
# Cleanup and the startup stale-sweep only ever touch names matching the
# `pwlab_` prefix AND parse out the owner PID; a namespace whose owner PID is
# still alive and is not us is left alone. We never enumerate or delete a
# namespace that does not match our prefix. This is the guardrail: the lab
# cannot clobber unrelated network namespaces on the machine.

set -euo pipefail

# --- constants ---------------------------------------------------------------

readonly NS_PREFIX="pwlab"
readonly STATE_ROOT="${PATHWHY_LAB_STATE:-/run/pathwhy-lab}"
# A process is one of ours only if its argv contains this marker plus our token.
readonly PROC_MARKER="PWLAB_CHILD"

# Populated by lab_init / randomize_params.
OWNER_PID=""
RUN_TOKEN=""
STATE_DIR=""
SEED=""

# --- logging -----------------------------------------------------------------

log()  { printf '[lab] %s\n' "$*" >&2; }
warn() { printf '[lab] WARN: %s\n' "$*" >&2; }
die()  { printf '[lab] FATAL: %s\n' "$*" >&2; exit 3; }

# --- requirements ------------------------------------------------------------

require_root() {
  [[ "$(id -u)" -eq 0 ]] || die "the lab needs root (it creates namespaces and changes network state). Run in a disposable VM."
}

require_cmds() {
  local missing=()
  local c
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || missing+=("$c")
  done
  [[ ${#missing[@]} -eq 0 ]] || die "missing required tools: ${missing[*]}"
}

require_wireguard_module() {
  # Remove a probe link left by an earlier crash (root ns, our distinct name).
  ip link del dev pwlab_wgprobe 2>/dev/null || true
  # wg may be usable if the module is builtin or autoloads; probe gently.
  if ip link add dev pwlab_wgprobe type wireguard 2>/dev/null; then
    ip link del dev pwlab_wgprobe 2>/dev/null || true
    return 0
  fi
  modprobe wireguard 2>/dev/null || true
  if ip link add dev pwlab_wgprobe type wireguard 2>/dev/null; then
    ip link del dev pwlab_wgprobe 2>/dev/null || true
    return 0
  fi
  die "WireGuard is not available (kernel module missing). See docs/deviations.md (CI-ENV-01)."
}

# scenario_skip REASON — a scenario calls this from scenario_inject when its
# environment cannot host the fault (e.g. systemd-resolved is not drivable inside
# a netns; see docs/deviations.md RESOLVED-01). run.sh records the iteration as
# skipped rather than scoring it, so a missing capability never silently fails or
# fakes a pass. REASON must contain no double quotes.
scenario_skip() { SCENARIO_SKIP="$1"; }

# --- seeded randomization ----------------------------------------------------
# One seed drives every random choice so a run is reproducible from its log.

lab_seed_init() {
  if [[ -n "${LAB_SEED:-}" ]]; then
    SEED="$LAB_SEED"
  else
    SEED="$(( (RANDOM << 15) ^ RANDOM ^ $$ ))"
  fi
  RANDOM="$SEED"
  log "seed=$SEED  (re-run with LAB_SEED=$SEED to reproduce)"
}

# rand_range LO HI -> integer in [LO,HI]
rand_range() { local lo=$1 hi=$2; echo $(( lo + RANDOM % (hi - lo + 1) )); }
# short random hex token
rand_token() { printf '%04x%04x' "$(( RANDOM & 0xffff ))" "$(( RANDOM & 0xffff ))"; }

# --- naming (pure helpers, unit-tested by selftest.sh) -----------------------

# ns_name ROLE -> the namespace name for this run's role (c|r|s)
ns_name() { printf '%s_%s_%s_%s' "$NS_PREFIX" "$OWNER_PID" "$RUN_TOKEN" "$1"; }

# pwlab_owner_of_name NAME -> echoes the owner PID if NAME is a pwlab namespace,
# else echoes nothing and returns 1. Strictly anchored to the prefix.
pwlab_owner_of_name() {
  local name="$1"
  if [[ "$name" =~ ^${NS_PREFIX}_([0-9]+)_[0-9a-f]+_[crs]$ ]]; then
    printf '%s' "${BASH_REMATCH[1]}"
    return 0
  fi
  return 1
}

# pwlab_name_is_stale NAME CURRENT_PID -> 0 (stale, ours to clean) when NAME is a
# pwlab namespace whose owner PID is not CURRENT_PID and is no longer alive.
# Returns 1 otherwise (not ours, or owned by a live run). Pure except for the
# /proc liveness check, which is injected via a second arg in tests.
pwlab_name_is_stale() {
  local name="$1" current_pid="$2" owner
  owner="$(pwlab_owner_of_name "$name")" || return 1   # not a pwlab name
  [[ "$owner" == "$current_pid" ]] && return 1          # our own live run
  # Liveness override for tests: PWLAB_FAKE_ALIVE is a space list of "alive" pids.
  if [[ -n "${PWLAB_FAKE_ALIVE+x}" ]]; then
    case " $PWLAB_FAKE_ALIVE " in *" $owner "*) return 1 ;; *) return 0 ;; esac
  fi
  kill -0 "$owner" 2>/dev/null && return 1              # owner still running
  return 0
}

# --- per-run state -----------------------------------------------------------

lab_init() {
  OWNER_PID="$$"
  RUN_TOKEN="$(rand_token)"
  STATE_DIR="${STATE_ROOT}/${OWNER_PID}_${RUN_TOKEN}"
  mkdir -p "$STATE_DIR"
  : > "$STATE_DIR/pids"
  : > "$STATE_DIR/netns"
  : > "$STATE_DIR/etcns"
}

# record_ns NAME — remember a namespace we created
record_ns() { echo "$1" >> "$STATE_DIR/netns"; }
# record_pid PID — remember a child process we started
record_pid() { echo "$1" >> "$STATE_DIR/pids"; }
# record_etcns NS — remember an /etc/netns/<ns> dir we created
record_etcns() { echo "$1" >> "$STATE_DIR/etcns"; }

# --- cleanup (scoped) --------------------------------------------------------

# kill_recorded_children — kill only PIDs we recorded, and only if their argv
# still carries our marker+token (guards against PID reuse).
kill_recorded_children() {
  [[ -f "$STATE_DIR/pids" ]] || return 0
  local pid cmdline
  while read -r pid; do
    [[ -n "$pid" ]] || continue
    kill -0 "$pid" 2>/dev/null || continue
    cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    case "$cmdline" in
      *"$PROC_MARKER"*"$RUN_TOKEN"*) kill "$pid" 2>/dev/null || true ;;
      *) : ;;  # not ours anymore (PID reused); leave it
    esac
  done < "$STATE_DIR/pids"
}

# delete_recorded_namespaces — delete only namespaces we recorded, each
# re-checked against the pwlab prefix before deletion.
delete_recorded_namespaces() {
  [[ -f "$STATE_DIR/netns" ]] || return 0
  local ns
  while read -r ns; do
    [[ -n "$ns" ]] || continue
    pwlab_owner_of_name "$ns" >/dev/null || { warn "refusing to delete non-pwlab ns '$ns'"; continue; }
    ip netns del "$ns" 2>/dev/null || true
  done < "$STATE_DIR/netns"
}

# remove_recorded_etcns — remove only /etc/netns/<ns> dirs we created.
remove_recorded_etcns() {
  [[ -f "$STATE_DIR/etcns" ]] || return 0
  local ns
  while read -r ns; do
    [[ -n "$ns" ]] || continue
    pwlab_owner_of_name "$ns" >/dev/null || continue
    rm -rf -- "/etc/netns/$ns" 2>/dev/null || true
  done < "$STATE_DIR/etcns"
}

# cleanup_run — full teardown of the current run. Safe to call repeatedly.
cleanup_run() {
  kill_recorded_children
  delete_recorded_namespaces
  remove_recorded_etcns
  [[ -n "$STATE_DIR" ]] && rm -rf -- "$STATE_DIR" 2>/dev/null || true
}

# assert_no_leftovers — fail loudly if any namespace for THIS owner remains.
# Scoped to our owner PID; does not inspect other runs' namespaces.
assert_no_leftovers() {
  local leftover
  leftover="$(ip netns list 2>/dev/null | awk '{print $1}' \
    | grep -E "^${NS_PREFIX}_${OWNER_PID}_" || true)"
  if [[ -n "$leftover" ]]; then
    warn "leftover namespaces after teardown:"
    printf '  %s\n' $leftover >&2
    return 1
  fi
  return 0
}

# sweep_stale — on startup, remove pwlab namespaces whose owning run is dead.
# Strictly scoped: only names matching the pwlab prefix, only dead owners.
sweep_stale() {
  local ns owner
  while read -r ns; do
    [[ -n "$ns" ]] || continue
    if pwlab_name_is_stale "$ns" "$$"; then
      owner="$(pwlab_owner_of_name "$ns")"
      log "sweeping stale namespace '$ns' (dead owner pid $owner)"
      ip netns del "$ns" 2>/dev/null || true
      rm -rf -- "/etc/netns/$ns" 2>/dev/null || true
    fi
  done < <(ip netns list 2>/dev/null | awk '{print $1}')

  # Stale state dirs (and their leftover child PIDs), same ownership rules.
  [[ -d "$STATE_ROOT" ]] || return 0
  local d base opid token
  for d in "$STATE_ROOT"/*_*; do
    [[ -d "$d" ]] || continue
    base="$(basename "$d")"
    opid="${base%%_*}"; token="${base##*_}"
    [[ "$opid" =~ ^[0-9]+$ ]] || continue
    [[ "$opid" == "$$" ]] && continue
    kill -0 "$opid" 2>/dev/null && continue   # owner alive; leave it
    # kill any still-running recorded children that are verifiably ours
    if [[ -f "$d/pids" ]]; then
      local pid cmdline
      while read -r pid; do
        [[ -n "$pid" ]] || continue
        kill -0 "$pid" 2>/dev/null || continue
        cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
        case "$cmdline" in
          *"$PROC_MARKER"*"$token"*) log "sweeping stale child pid $pid"; kill "$pid" 2>/dev/null || true ;;
        esac
      done < "$d/pids"
    fi
    rm -rf -- "$d" 2>/dev/null || true
  done
}
