#!/bin/sh
# Local entry only: keep explicit root GO and external resource supervision.
# Default CI invokes the same body through tests/node/mixnet_follow/run.sh.
set -eu
[ "${MF_ROOT_GO:-}" = 1 ] || { echo 'requires explicit root GO' >&2; exit 64; }
R=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
exec /bin/sh "$R/tests/mixnet/follow/run.sh" "$@"
