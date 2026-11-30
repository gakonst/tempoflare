#!/bin/sh
# Content-keyed TL bootstrap only; orchestration is src-tl/mixnet_follow.
set -eu
R=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
C=$(command -v "${TL0C:-$R/seed/tlc}")
K=$(
  sha256sum "$C" "$R/build-mixnet-follow.sh" "$R/scripts/build0.sh" \
    "$R/src-tl/rt.tl" "$R/src-tl/sys.tl" \
    "$R/src-tl/fetch_live/bytes.tl" "$R/src-tl/mixnet_follow/checked.tl" \
    "$R/src-tl/mixnet_follow/process.tl" "$R/src-tl/mixnet_follow/follow.tl" \
    "$R/src-tl/drivers/mixnet_follow.tl"
)
K=$(printf '%s\n' "$K" | sha256sum); K=${K%% *}
B=$R/target/mixnet-follow/$K
if [ ! -x "$B" ]; then
  mkdir -p "$R/target/mixnet-follow"
  T=$(mktemp -d "$R/target/mixnet-follow/.build.XXXXXXXX")
  trap 'rm -rf "$T"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  /bin/sh "$R/build-mixnet-follow.sh" "$C" "$T/follow"
  mv -f "$T/follow" "$B"
  rm -rf "$T"; trap - EXIT INT TERM
fi
MIXNET_FOLLOW_ROOT=$R; export MIXNET_FOLLOW_ROOT
exec "$B" "$@"
