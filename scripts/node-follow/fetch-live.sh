#!/bin/sh
# Stable caller path; the live polling/reorg/proof algorithm is Tempolang.
# Usage and environment: tests/node/fetch_live/reference.sh (test oracle).
# Linux x86-64 only, as seed/tlc and the syscall adapter. No shell fallback.
set -eu
R=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
# Resolve the compiler before building; preserve the caller's working dir,
# TLC (the WITNESS compiler), and all inherited wrapper environment values.
C=$(command -v "${TL0C:-$R/seed/tlc}")
# Hash the complete build inputs, not git HEAD or mtimes (worktrees may be dirty).
K=$(
  sha256sum "$C" "$R/build-fetch-live.sh" "$R/scripts/build0.sh" \
    "$R/src-tl/rt.tl" "$R/src-tl/sys.tl" "$R/src-tl/fetch_live/config.tl" \
    "$R/src-tl/fetch_live/bytes.tl" "$R/src-tl/fetch_live/linux.tl" "$R/src-tl/fetch_live/live.tl" \
    "$R/src-tl/drivers/fetch_live.tl"
)
K=$(printf '%s\n' "$K" | sha256sum)
K=${K%% *}
B=$R/target/fetch-live/$K
if [ ! -x "$B" ]; then
  mkdir -p "$R/target/fetch-live"
  T=$(mktemp -d "$R/target/fetch-live/.build.XXXXXXXX")
  trap 'rm -rf "$T"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  /bin/sh "$R/build-fetch-live.sh" "$C" "$T/fetch-live"
  mv -f "$T/fetch-live" "$B"
  rm -rf "$T"
  trap - EXIT INT TERM
fi
# Root follows this script, never an inherited stale checkout override.
FETCH_LIVE_ROOT=$R
export FETCH_LIVE_ROOT
exec "$B" "$@"
