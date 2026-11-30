#!/usr/bin/env bash
# The execution-spec-tests (EEST v5.4.0) state tests at several forks, in one go:
#   tests/evm/eest.sh [subdir ...]      default: every state test (heavy: use a box)
# Builds the statetest binary once (or takes one), then runs tests/evm/diff_eest.sh
# run per fork and prints "EEST <fork> <pass>/<total>", every failing case and
# "EEST total <pass>/<total>" over the forks; the run line of scripts/run-id.sh
# comes first. CI runs it in full (.github/workflows/eest.yml).
# Environment:
#   FORKS="Cancun Prague Osaka"   the forks to run
#   PREBUILT=path   use this statetest binary (no compiler needed: on a box,
#                   ship tests/evm/{eest,diff_eest,run}.sh and the binary)
#   REV=git-rev     build the binary from that revision (a temporary worktree)
#                   instead of the working tree
#   JOBS            parallel files (default: nproc); TIMEOUT per file (default 60)
#   OUTROOT=dir     per-fork outputs land in $OUTROOT/<fork> (default a mktemp dir)
#   EEST_SET, EVMTESTS as diff_eest.sh
# Exits 1 when any case fails, times out or crashes.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
FORKS=${FORKS:-Cancun Prague Osaka}
export JOBS=${JOBS:-$(nproc)}
export TIMEOUT=${TIMEOUT:-60}
OUTROOT=${OUTROOT:-$(mktemp -d /tmp/tl-eest.XXXXXX)}
mkdir -p "$OUTROOT"
sh scripts/run-id.sh "$OUTROOT/runs.txt"
BIN=$OUTROOT/statetest.bin

if [ -n "${PREBUILT:-}" ]; then
    cp "$PREBUILT" "$BIN"
elif [ -n "${REV:-}" ]; then
    wt=$(mktemp -d /tmp/tl-eest-wt.XXXXXX)
    git worktree add --detach "$wt" "$REV" > /dev/null
    trap 'git worktree remove --force "$wt" > /dev/null 2>&1 || true' EXIT
    (cd "$wt" && TL0C=${TL0C:-$wt/seed/tlc} scripts/build0.sh -o "$BIN" \
        $(tests/evm/files.sh src-tl/exec/drivers/statetest.tl) > /dev/null)
    echo "built $(git rev-parse --short "$REV") -> $BIN"
else
    TL0C=${TL0C:-$root/seed/tlc} scripts/build0.sh -o "$BIN" \
        $(tests/evm/files.sh src-tl/exec/drivers/statetest.tl) > /dev/null
fi

tests/evm/diff_eest.sh fetch > /dev/null
bad=0
summary=
pass=0; total=0
for fork in $FORKS; do
    out=$OUTROOT/$fork
    rm -rf "$out"
    OUT=$out FORK=$fork PREBUILT=$BIN tests/evm/diff_eest.sh run "$@" > "$OUTROOT/$fork.log"
    tot=$(sed -n 's/^TOTAL [^ ]* \([0-9]*\/[0-9]*\) passing.*/\1/p' "$OUTROOT/$fork.log")
    line="EEST $fork $tot"
    summary+="$line"$'\n'
    echo "$line"
    if grep '^FAIL ' "$out/cases.txt"; then bad=1; fi
    if awk '$4 != "ok" { print "BROKEN", $4, $5; f = 1 } END { exit !f }' "$out/files.txt"; then bad=1; fi
    [ -n "$tot" ] || { tot=0/0; bad=1; }
    [ "${tot%/*}" = "${tot#*/}" ] || bad=1
    pass=$((pass + ${tot%/*})); total=$((total + ${tot#*/}))
done
echo "EEST total $pass/$total"
printf '%s(details in %s)\n' "$summary" "$OUTROOT"
exit $bad
