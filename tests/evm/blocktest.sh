#!/usr/bin/env bash
# execution-spec-tests blockchain tests (the fixtures_develop tarball
# tests/evm/diff_eest.sh pins) through tl-exec's block importer
# (src-tl/exec/blocktest.tl): every block's RLP is decoded, its header
# checked against the parent, executed (system calls, transactions,
# withdrawals, requests) and its roots compared; blocks marked
# expectException must be rejected.
#   tests/evm/blocktest.sh [subdir ...]   default: every blockchain test (heavy: use a box)
#   tests/evm/blocktest.sh smoke           the vendored subset CI runs (tests/evm/blockchain),
#                                         with every test's mutants (blocktest.tl)
# Prints "EEST-BC <network> <pass>/<total>" per network and every failing
# test; exits 1 on any FAIL, crash or timeout. Networks tl-exec has no rules
# for (Frontier through Shanghai) are SKIP lines, not failures.
# Environment:
#   PREBUILT=path   use this blocktest binary (no compiler needed)
#   JOBS            parallel files (default: nproc); TIMEOUT per file (default 900)
#   OUT=dir         per-file outputs (default a mktemp dir)
#   EVMTESTS        fixture cache (default ~/.cache/tl-exec/evmtests)
#   STREAM=1        run each file straight out of the tarball (no unpacking, one at a time)
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
JOBS=${JOBS:-$(nproc)}
TIMEOUT=${TIMEOUT:-900}
EVMTESTS=${EVMTESTS:-$HOME/.cache/tl-exec/evmtests}
OUT=${OUT:-$(mktemp -d /tmp/tl-eest-bc.XXXXXX)}
mkdir -p "$OUT/files"
BIN=$OUT/blocktest
if [ -n "${PREBUILT:-}" ]; then
    cp "$PREBUILT" "$BIN"
else
    TL0C=${TL0C:-$root/seed/tlc} scripts/build0.sh -o "$BIN" \
        $(tests/evm/files.sh src-tl/exec/blocktest.tl src-tl/exec/drivers/blocktest.tl) > /dev/null
fi
MODE=
[ "${1:-}" = smoke ] && MODE=mutants
export BIN OUT TIMEOUT MODE

# One fixture file on stdin, named $2 (its key is $1): its lines land in
# $OUT/files/<key>.txt, a crash or timeout as "BROKEN <status> <name>".
# MODE=mutants (smoke) runs every test's mutants too.
run1() {
    local o=$OUT/files/$1.txt st=ok
    if timeout "$TIMEOUT" "$BIN" $MODE > "$o" 2>&1; then :; else
        case $? in 124) st=timeout ;; *) st=crash ;; esac
    fi
    grep -q '^TOTAL ' "$o" || st=crash
    [ "$st" = ok ] || echo "BROKEN $st $2" >> "$o"
}
one() {
    run1 "$(printf '%s' "$1" | sha1sum | cut -c1-16)" "$1" < "$1"
}
export -f run1 one

if [ "${1:-}" = smoke ]; then
    find tests/evm/blockchain -name '*.json' | sort | xargs -r -P "$JOBS" -I{} bash -c 'one "$1"' _ {}
else
    ver=$(sed -n 's/^EEST_VERSION=//p' tests/evm/diff_eest.sh)
    sum=$(sed -n 's/^ *develop) EEST_SHA256=\([0-9a-f]*\).*/\1/p' tests/evm/diff_eest.sh)
    dir=$EVMTESTS/eest-$ver-develop
    tgz=$dir/fixtures_develop.tar.gz
    if [ ! -f "$tgz" ]; then
        mkdir -p "$dir"
        curl -fsSL "https://github.com/ethereum/execution-spec-tests/releases/download/$ver/fixtures_develop.tar.gz" -o "$tgz"
    fi
    echo "$sum  $tgz" | sha256sum -c --quiet - || { echo "EEST fixtures sha256 mismatch: $tgz" >&2; exit 2; }
    pats=()
    if [ $# -eq 0 ]; then pats=('fixtures/blockchain_tests/*'); else for s in "$@"; do pats+=("fixtures/blockchain_tests/$s/*"); done; fi
    if [ "${STREAM:-0}" = 1 ]; then
        tar xzf "$tgz" --wildcards "${pats[@]}" \
            --to-command='bash -c '\''run1 "$(printf "%s" "$TAR_FILENAME" | sha1sum | cut -c1-16)" "$TAR_FILENAME"'\'''
    else
        bt=$dir/fixtures/blockchain_tests
        [ -d "$bt" ] || tar xzf "$tgz" -C "$dir" --wildcards 'fixtures/blockchain_tests/*'
        if [ $# -eq 0 ]; then set -- "$bt"; else set -- "${@/#/$bt/}"; fi
        find "$@" -name '*.json' | sort | xargs -r -P "$JOBS" -I{} bash -c 'one "$1"' _ {}
    fi
fi

cat "$OUT"/files/*.txt > "$OUT/all.txt"
awk '$1 == "PASS" || $1 == "FAIL" || $1 == "SKIP" { k[$2] = 1; n[$1 " " $2]++ }
     END { for (f in k) printf "EEST-BC %s %d/%d%s\n", f, n["PASS " f], n["PASS " f] + n["FAIL " f], (n["SKIP " f] ? " skip " n["SKIP " f] : "") }' "$OUT/all.txt" | sort
p=$(grep -c '^PASS ' "$OUT/all.txt" || true)
fl=$(grep -c '^FAIL ' "$OUT/all.txt" || true)
sk=$(grep -c '^SKIP ' "$OUT/all.txt" || true)
mk=$(awk '$1 == "MUTANTS" { split($2, a, "/"); k += a[1]; t += a[2] } END { if (t) printf " mutants %d/%d", k, t }' "$OUT/all.txt")
echo "EEST-BC TOTAL pass $p fail $fl skip $sk$mk (details in $OUT)"
if grep '^FAIL \|^BROKEN ' "$OUT/all.txt"; then exit 1; fi
[ "$p" -gt 0 ] || { echo "no test ran"; exit 1; }
exit 0
