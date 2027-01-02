#!/usr/bin/env bash
# lab/integration/trace_live.sh — validate the live `--trace` nftables path on a
# real kernel (docs/deviations.md NFT-TRACE-01). It builds the fault-lab topology,
# injects the F08 firewall drop, and runs `pathwhy check --trace` inside the
# client namespace, asserting that the live `nft monitor trace` upgrades the
# nftables finding to `confirmed` and leaves no trace table behind.
#
# Needs root, the WireGuard module, and a Go toolchain; run in a disposable
# container or VM. It never weakens the check.

set -uo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(cd "$LAB_DIR/.." && pwd)"
export LAB_DIR REPO_DIR
cd "$REPO_DIR"

# shellcheck source=../lib/common.sh
source "$LAB_DIR/lib/common.sh"
# shellcheck source=../lib/topology.sh
source "$LAB_DIR/lib/topology.sh"

require_root
require_cmds ip wg nft python3 go
require_wireguard_module

PATHWHY_BIN="${PATHWHY_BIN:-$LAB_DIR/.bin/pathwhy}"
if [[ ! -x "$PATHWHY_BIN" ]]; then
	mkdir -p "$LAB_DIR/.bin"
	( cd "$REPO_DIR" && CGO_ENABLED=0 go build -o "$PATHWHY_BIN" ./cmd/pathwhy ) || die "build failed"
fi

export OWNER_PID=$$
trap 'cleanup_run 2>/dev/null' EXIT

lab_seed_init
lab_init
build_topology
# shellcheck source=../scenarios/F08.sh
source "$LAB_DIR/scenarios/F08.sh"
scenario_inject
target="$(scenario_target)"

# A BROKEN verdict exits non-zero by design; the sourced lab libs set `-e`, so
# capture the report without letting that expected status abort the script.
out="$(nsx "$NS_C" "$PATHWHY_BIN" check "$target" --trace 2>/dev/null)" || true
printf '%s\n' "$out"

rc=0
if ! printf '%s' "$out" | grep -qiE 'nftables.*\[confirmed\]|\[confirmed\].*NFT_DROP|BROKEN at nftables \[confirmed\]'; then
	echo "FAIL: --trace did not upgrade the nftables finding to confirmed"
	rc=1
fi
if ! printf '%s' "$out" | grep -qi 'trace'; then
	echo "FAIL: no live-trace evidence in the output"
	rc=1
fi
if nsx "$NS_C" nft list tables 2>/dev/null | grep -qi pathwhy_trace; then
	echo "FAIL: a pathwhy_trace table was left behind"
	rc=1
fi

[ "$rc" -eq 0 ] && echo "trace-live: --trace confirmed the drop and left no trace table"
exit "$rc"
