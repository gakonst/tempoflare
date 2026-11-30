#!/bin/sh
# stdin-build0 compiler contract, not the file-list TLC wrapper.
set -eu
C=$1; OUT=$2
R=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TL0C=$C /bin/sh "$R/scripts/build0.sh" -o "$OUT" \
  "$R/src-tl/rt.tl" "$R/src-tl/sys.tl" \
  "$R/src-tl/fetch_live/bytes.tl" "$R/src-tl/mixnet_follow/checked.tl" \
  "$R/src-tl/mixnet_follow/process.tl" "$R/src-tl/mixnet_follow/follow.tl" \
  "$R/src-tl/drivers/mixnet_follow.tl"
