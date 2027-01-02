#!/usr/bin/env bash
# scripts/build-release.sh — build static pathwhy binaries for linux/amd64 and
# linux/arm64. No CGo, trimmed and stripped, so the result is a single portable
# executable that runs on fresh Debian, Ubuntu and Fedora without shared libs.
#
#   scripts/build-release.sh [OUTDIR]   (default: ./dist)
set -euo pipefail

OUTDIR="${1:-dist}"
mkdir -p "$OUTDIR"

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w -X main.version=$VERSION -X main.commit=$COMMIT -X main.date=$DATE"

for arch in amd64 arm64; do
  out="$OUTDIR/pathwhy-linux-$arch"
  echo "building $out ($VERSION)"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
    go build -trimpath -ldflags="$LDFLAGS" -o "$out" ./cmd/pathwhy
  # Fail loudly if CGo ever sneaks back in and makes the binary dynamic.
  if file "$out" | grep -q "dynamically linked"; then
    echo "ERROR: $out is dynamically linked; a static build is required" >&2
    exit 1
  fi
done

# Checksums so downloaders can verify the binaries (sha256sum -c SHA256SUMS).
( cd "$OUTDIR" && sha256sum pathwhy-linux-* > SHA256SUMS )

echo "done:"
ls -lh "$OUTDIR"/pathwhy-linux-*
echo "--- SHA256SUMS ---"
cat "$OUTDIR/SHA256SUMS"
