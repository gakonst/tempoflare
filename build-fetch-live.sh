#!/bin/sh
# Build the Linux x86-64 live fetcher; caller cwd and output path are preserved.
# usage: ./build-fetch-live.sh <stdin-build0 compiler> <output>
set -eu
TLC=$1; OUT=$2
R=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TL0C="$TLC" /bin/sh "$R/scripts/build0.sh" -o "$OUT" \
  "$R/src-tl/rt.tl" "$R/src-tl/sys.tl" "$R/src-tl/fetch_live/config.tl" \
  "$R/src-tl/fetch_live/bytes.tl" "$R/src-tl/fetch_live/linux.tl" "$R/src-tl/fetch_live/live.tl" \
  "$R/src-tl/drivers/fetch_live.tl"
