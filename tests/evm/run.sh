#!/usr/bin/env bash
# tl-exec GeneralStateTests runner.
#   tests/evm/run.sh [DIR|FILE ...]     default: tests/evm/fixtures (vendored smoke subset)
#   tests/evm/run.sh all                 the whole GeneralStateTests tree (fetched once)
# Environment:
#   FORK=Cancun|Prague|Osaka   (default Cancun)
#   TL0C=the tl0 compiler (default seed/tlc)
#   EVMTESTS=dir holding GeneralStateTests/ (default ~/.cache/tl-exec/evmtests)
#   STUB=1     build against tests/evm/stub_evm.tl (loader test; automatic when
#              src-tl/exec/evm.tl is absent)
#   PREBUILT=path  use this statetest binary instead of building one
#   JOBS=3     parallel files; TIMEOUT=20 seconds per file (60 with WASM=1)
#   WASM=1     build the statetest for wasm (TL_TARGET=wasm, a 1 GiB arena)
#              and run it under node (tests/wasm/run.mjs)
#   OUT=dir    keeps per-file outputs (default a fresh mktemp dir); every case
#              line lands in $OUT/cases.txt
# A file that times out or crashes counts all of its cases as failing.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
FORK=${FORK:-Cancun}
JOBS=${JOBS:-3}
WASM=${WASM:-0}
if [ "$WASM" = 1 ]; then TIMEOUT=${TIMEOUT:-60}; else TIMEOUT=${TIMEOUT:-20}; fi
EVMTESTS=${EVMTESTS:-$HOME/.cache/tl-exec/evmtests}
FIXTURES_URL=https://github.com/ethereum/tests/raw/develop/fixtures_general_state_tests.tgz
FIXTURES_SHA256=82bc3cb1c23f48b2b8a2b3d9cb5d9b96ddf6c31683f75368173bee3b25a24274

# The compiler: $TL0C (default seed/tlc), through scripts/build0.sh.
TL0C=${TL0C:-$root/seed/tlc}
export TL0C
b0() { local o=$1; shift; scripts/build0.sh -o "$o" "$@" > /dev/null; }

OUT=${OUT:-$(mktemp -d /tmp/tl-exec-st.XXXXXX)}
mkdir -p "$OUT/files"
BIN=$OUT/statetest

x=src-tl/exec
if [ -n "${PREBUILT:-}" ]; then
    cp "$PREBUILT" "$BIN"
elif [ "${STUB:-0}" = 1 ] || [ ! -f $x/evm.tl ]; then
    echo "note: building against tests/evm/stub_evm.tl (every tx rejected)"
    b0 "$BIN" src-tl/rt.tl $x/span.tl $x/abi.tl $x/word.tl tests/evm/stub_evm.tl src-tl/lib/json.tl $x/statetest.tl $x/drivers/statetest.tl
elif [ "$WASM" = 1 ]; then
    TL_TARGET=wasm TL_WASM_ARENA=${TL_WASM_ARENA:-1024} b0 "$BIN.wasm" $(tests/evm/files.sh $x/drivers/statetest.tl)
    printf '#!/bin/sh\nexec node %s/tests/wasm/run.mjs %s "$@"\n' "$root" "$BIN.wasm" > "$BIN"
    chmod +x "$BIN"
else
    b0 "$BIN" $(tests/evm/files.sh $x/drivers/statetest.tl)
fi

fetch() {
    [ -d "$EVMTESTS/GeneralStateTests" ] && return 0
    mkdir -p "$EVMTESTS"
    local tgz=$EVMTESTS/gst.tgz
    [ -f "$tgz" ] || curl -fsSL "$FIXTURES_URL" -o "$tgz"
    echo "$FIXTURES_SHA256  $tgz" | sha256sum -c --quiet - || { echo "fixtures sha256 mismatch: $tgz" >&2; exit 2; }
    tar xzf "$tgz" -C "$EVMTESTS"
}

if [ $# -eq 0 ]; then
    set -- tests/evm/fixtures
elif [ "$1" = all ]; then
    fetch
    set -- "$EVMTESTS/GeneralStateTests"
fi

# One file: runs it, writes "<dir> <pass> <cases> <status> <file>" to its .res.
one() {
    local f=$1 key out n pass st
    key=$(printf '%s' "$f" | sha1sum | cut -c1-16)
    out=$OUT/files/$key
    n=$("$BIN" "$FORK" count < "$f" 2>/dev/null | sed -n 's/^COUNT //p')
    n=${n:-0}
    st=ok
    if timeout "$TIMEOUT" "$BIN" "$FORK" < "$f" > "$out.txt" 2>&1; then :; else
        case $? in 124) st=timeout ;; *) st=crash ;; esac
    fi
    pass=$(sed -n 's/^TOTAL \([0-9]*\) .*/\1/p' "$out.txt")
    if [ "$st" != ok ] || [ -z "$pass" ]; then
        [ "$st" = ok ] && st=crash
        pass=0
    fi
    printf '%s %s %s %s %s\n' "$(dirname "$f")" "$pass" "$n" "$st" "$f" > "$out.res"
}
export -f one
export BIN FORK OUT TIMEOUT

find "$@" -name '*.json' -type f | sort | xargs -r -P "$JOBS" -I{} bash -c 'one "$1"' _ {}

cat "$OUT"/files/*.txt 2>/dev/null | grep -E '^(PASS|FAIL|SKIP) ' > "$OUT/cases.txt" || true
cat "$OUT"/files/*.res > "$OUT/files.txt"
awk -v fork="$FORK" -v out="$OUT" '
    { p[$1] += $2; n[$1] += $3; tp += $2; tn += $3; if ($4 != "ok") { bad[$1]++; tb++ } }
    END {
        for (d in n) printf "%s %d/%d%s\n", d, p[d], n[d], (bad[d] ? sprintf(" (%d files timed out or crashed)", bad[d]) : "") | "sort"
        close("sort")
        printf "TOTAL %s %d/%d passing%s (details in %s)\n", fork, tp, tn, (tb ? sprintf(", %d files timed out or crashed", tb) : ""), out
    }' "$OUT/files.txt"
