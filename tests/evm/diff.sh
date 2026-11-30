#!/usr/bin/env bash
# tl-exec differential: the tl0 EVM (src-tl/exec) against Tempo's EVM
# (oracle/evm-ref, evm2 + tempo-evm at tempo's pinned revision), case by case.
#   tests/evm/diff.sh st [DIR|FILE ...|all]   GeneralStateTests (default: tests/evm/fixtures)
#   tests/evm/diff.sh random                  random cases from drivers/diffgen.tl
# Both sides read the same line protocol (drivers/statedump.tl proto / diffgen)
# and print a canonical dump; drivers/diff.tl compares them and classifies the
# first divergence of each case. Tempo forks run the Osaka post entries; tl0
# has no Tempo semantics yet, so their divergences count as tempo-<class>.
# Environment:
#   FORKS="Cancun Prague Osaka T0 T15"   forks to run (any of Cancun Prague Osaka Genesis T0..T15)
#   TL0C=the tl0 compiler (default seed/tlc, as tests/evm/run.sh)
#   REF=reference binary (default oracle/target/release/tl-evm-ref;
#       BUILD_REF=1 builds it with cargo first: only on the box runner)
#   JOBS=4 TIMEOUT=60 (seconds per file and side)
#   SEEDS=8 COUNT=500   random mode: seeds 1..SEEDS, COUNT cases each, per fork
#   OUT=dir             per-file outputs; DIFF lines land in $OUT/diffs.txt
#   FEES=1              Tempo-fork fee settlement: keep fees (statedump proto
#       FORK fee / diffgen ... fee), add tests/evm/genesis/tempo_fee.txt (pathUSD,
#       fee manager, TIP-403, DEX, nonce manager) to every Tempo-fork case, and
#       run the tl0 side built with the node's handler.tl and node precompiles
#       (drivers/diff_fee.tl) instead of tempo_iface_stub.tl
#   NODE=dir            tree whose node FEES=1 builds with (default this one)
#   EVMTESTS=dir        holding GeneralStateTests/ (run.sh fetches it for "all")
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
mode=${1:-st}
[ $# -gt 0 ] && shift
FORKS=${FORKS:-Cancun Prague Osaka T0 T15}
JOBS=${JOBS:-4}
TIMEOUT=${TIMEOUT:-60}
SEEDS=${SEEDS:-8}
COUNT=${COUNT:-500}
EVMTESTS=${EVMTESTS:-$HOME/.cache/tl-exec/evmtests}
REF=${REF:-$root/oracle/target/release/tl-evm-ref}

# The tl side builds with the seed (scripts/build0.sh, $TL0C default seed/tlc).
TL0C=${TL0C:-$root/seed/tlc}
export TL0C
b0() { local o=$1; shift; scripts/build0.sh -o "$o" "$@" > /dev/null; }
if [ "${BUILD_REF:-0}" = 1 ]; then
    cargo build --release -q --manifest-path oracle/Cargo.toml -p tl-evm-ref
fi
[ -x "$REF" ] || { echo "no reference binary at $REF (build oracle/evm-ref on the box, or set REF)" >&2; exit 2; }

OUT=${OUT:-$(mktemp -d /tmp/tl-exec-diff.XXXXXX)}
mkdir -p "$OUT/files"
x=src-tl/exec
FEES=${FEES:-0}
b0 "$OUT/statedump" $(tests/evm/files.sh $x/dump.tl $x/drivers/diff_nofee.tl $x/drivers/statedump.tl)
b0 "$OUT/diff" $(tests/evm/files.sh $x/drivers/diff.tl)
b0 "$OUT/diffgen" $(tests/evm/files.sh src-tl/crypto/secp256k1_sign.tl $x/dump.tl $x/drivers/diff_nofee.tl $x/drivers/diffgen.tl)
RUNNER=$OUT/statedump
FEEARG=
if [ "$FEES" = 1 ]; then
    tests/evm/diff_fee_build.sh "$TL0C" "$OUT/statedump_fee" >/dev/null
    RUNNER=$OUT/statedump_fee
    FEEARG=fee
fi

# One unit: "<fork> st <file>" or "<fork> random <seed>"; writes $key.res
# (keeps .tl/.ref dumps of units that diverge).
one() {
    local fork=$1 kind=$2 arg=$3 key b
    key=$(printf '%s %s %s' "$fork" "$kind" "$arg" | sha1sum | cut -c1-16)
    b=$OUT/files/$key
    if [ "$kind" = st ]; then
        timeout "$TIMEOUT" "$OUT/statedump" proto "$fork" $FEEARG < "$arg" > "$b.raw" 2>/dev/null || { echo "ERROR proto $fork $arg" > "$b.res"; return 0; }
    else
        "$OUT/diffgen" "$arg" "$COUNT" "$fork" $FEEARG > "$b.raw"
    fi
    case "$FEEARG:$fork" in
        fee:T*|fee:Genesis) awk -v g="$GENESIS" '{ print } $1 == "fork" { while ((getline l < g) > 0) print l; close(g) }' "$b.raw" > "$b.proto" ;;
        *) mv "$b.raw" "$b.proto" ;;
    esac
    rm -f "$b.raw"
    local tst=ok rst=ok
    timeout "$TIMEOUT" "$RUNNER" run < "$b.proto" > "$b.tl" 2>/dev/null || tst=$?
    timeout "$TIMEOUT" "$REF" < "$b.proto" > "$b.ref" 2>"$b.referr" || rst=$?
    {
        echo "UNIT $fork $kind $arg tl=$tst ref=$rst"
        if [ "$tst" = ok ] && [ "$rst" = ok ]; then
            { cat "$b.tl"; echo ====; cat "$b.ref"; } | "$OUT/diff" | sed "s|^|$fork |"
        else
            echo "$fork CASES $(grep -c '^run' "$b.proto" || true) SAME 0 DIFF 0 SKIPPED"
        fi
    } > "$b.res"
    if grep -q ' DIFF [1-9]' "$b.res"; then
        echo "$arg" > "$b.name"
    else
        rm -f "$b.tl" "$b.ref" "$b.proto"
    fi
}
export -f one
GENESIS=$root/tests/evm/genesis/tempo_fee.txt
export OUT REF TIMEOUT COUNT RUNNER FEEARG GENESIS

units=$OUT/units.txt
: > "$units"
if [ "$mode" = st ]; then
    if [ $# -eq 0 ]; then
        set -- tests/evm/fixtures
    elif [ "$1" = all ]; then
        [ -d "$EVMTESTS/GeneralStateTests" ] || { echo "no $EVMTESTS/GeneralStateTests (run tests/evm/run.sh all once to fetch it)" >&2; exit 2; }
        set -- "$EVMTESTS/GeneralStateTests"
    fi
    files=$(find "$@" -name '*.json' -type f | sort)
    for f in $FORKS; do
        for p in $files; do echo "$f st $p"; done
    done >> "$units"
elif [ "$mode" = random ]; then
    for f in $FORKS; do
        for s in $(seq 1 "$SEEDS"); do echo "$f random $s"; done
    done >> "$units"
else
    echo "usage: tests/evm/diff.sh st [DIR|FILE ...|all] | random" >&2
    exit 2
fi

xargs -r -P "$JOBS" -L 1 bash -c 'one "$@"' _ < "$units"

cat "$OUT"/files/*.res > "$OUT/all.txt"
grep -E '^[^ ]+ (DIFF|MISMATCH) ' "$OUT/all.txt" > "$OUT/diffs.txt" || true
grep -E '^ERROR|tl=[^o]|ref=[^o]' "$OUT/all.txt" > "$OUT/errors.txt" || true
awk -v out="$OUT" -v mode="$mode" '
    $2 == "CASES" { c[$1] += $3; s[$1] += $5; d[$1] += $7; if ($8 == "SKIPPED") sk[$1] += $3 }
    $2 == "CLASS" { k[$1 " " $3] += $4 }
    END {
        for (f in c) printf "%s %s: %d cases, %d same, %d diverge%s\n", mode, f, c[f], s[f], d[f], (sk[f] ? sprintf(", %d not compared (a side timed out or crashed)", sk[f]) : "") | "sort"
        close("sort")
        for (x in k) printf "  %s %d\n", x, k[x] | "sort"
        close("sort")
        printf "details: %s/diffs.txt, errors: %s/errors.txt\n", out, out
    }' "$OUT/all.txt"
wc -l < "$OUT/errors.txt" | sed 's/^/error units: /'
