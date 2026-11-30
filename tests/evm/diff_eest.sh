#!/usr/bin/env bash
# execution-spec-tests state tests (they carry Osaka and EIP-7702 cases, which
# the ethereum/tests tarball run.sh fetches lacks), fetched once and pinned:
#   tests/evm/diff_eest.sh fetch          prints the state_tests directory
#   FORK=Osaka tests/evm/diff_eest.sh run  tests/evm/run.sh over it (args: subdirs, default all)
#   FORKS=Osaka tests/evm/diff_eest.sh diff the differential (tests/evm/diff.sh st) over it
# Environment as run.sh / diff.sh; EVMTESTS (default ~/.cache/tl-exec/evmtests).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
EVMTESTS=${EVMTESTS:-$HOME/.cache/tl-exec/evmtests}
EEST_VERSION=v5.4.0
# stable stops at Prague; develop adds Osaka (and later) post entries.
EEST_SET=${EEST_SET:-develop}
case "$EEST_SET" in
    stable) EEST_SHA256=92cf1b47ad12fb27163261fc3c1cea5df72439cab507983d06b56c94f8741909 ;;
    develop) EEST_SHA256=3e2b02d49fe903eda4fd8caca5cbf0d139c470e97e1de9a85299b1b034f97099 ;;
    *) echo "EEST_SET is stable or develop" >&2; exit 2 ;;
esac
EEST_URL=https://github.com/ethereum/execution-spec-tests/releases/download/$EEST_VERSION/fixtures_$EEST_SET.tar.gz
dir=$EVMTESTS/eest-$EEST_VERSION-$EEST_SET

fetch() {
    [ -d "$dir/fixtures/state_tests" ] && return 0
    # an earlier stable-only layout
    if [ "$EEST_SET" = stable ] && [ -d "$EVMTESTS/eest-$EEST_VERSION/fixtures/state_tests" ]; then dir=$EVMTESTS/eest-$EEST_VERSION; return 0; fi
    mkdir -p "$dir"
    local tgz=$dir/fixtures_$EEST_SET.tar.gz
    [ -f "$tgz" ] || curl -fsSL "$EEST_URL" -o "$tgz"
    echo "$EEST_SHA256  $tgz" | sha256sum -c --quiet - || { echo "EEST fixtures sha256 mismatch: $tgz" >&2; exit 2; }
    tar xzf "$tgz" -C "$dir"
}

cmd=${1:-run}
[ $# -gt 0 ] && shift
fetch
st=$dir/fixtures/state_tests
case "$cmd" in
    fetch) echo "$st" ;;
    run)
        if [ $# -eq 0 ]; then set -- "$st"; else set -- "${@/#/$st/}"; fi
        FORK=${FORK:-Osaka} tests/evm/run.sh "$@" ;;
    diff)
        if [ $# -eq 0 ]; then set -- "$st"; else set -- "${@/#/$st/}"; fi
        FORKS=${FORKS:-Osaka} tests/evm/diff.sh st "$@" ;;
    *) echo "usage: tests/evm/diff_eest.sh fetch|run|diff [subdir ...]" >&2; exit 2 ;;
esac
