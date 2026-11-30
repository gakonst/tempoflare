#!/bin/sh
# Standalone static-lane addition: run only after the heavy-lane owner gives
# GO. Builds production gen0, then compiles and executes its emitted read,
# over the shared storage stub with error 77 and separately OOG (2).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$ROOT"
D=tests/gen0
S=src-tl
TL0C=${TL0C:-$ROOT/seed/tlc}
T=$(mktemp -d "${TMPDIR:-/tmp}/tlgen0-read.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
for f in rt sys u256 num lex parse prover check flow errs lin aara costw gen0 drivers/gen0; do
    cat "$S/$f.tl"; printf '\n\034'
done > "$T/gen0.src"
"$TL0C" build0 < "$T/gen0.src" > "$T/gen0" 2> "$T/gen0.err" || {
    cat "$T/gen0.err" >&2; exit 1;
}
chmod +x "$T/gen0"
# Pin original production bytes, not an expectation re-recorded by the test.
"$T/gen0" examples/precompiles/storage_credits.tl tlg_storage_credits > "$T/credits.tl"
cmp "$T/credits.tl" src-tl/node/pc_lg_storage_credits.tl
if [ -n "${GEN0_BASELINE:-}" ]; then
    # Every pre-existing native fixture, including the newer host/migration
    # shapes, must emit exactly the same bytes under the frozen baseline.
    for name in packed packed_abi cond acct acct_write input_host migrate_batch arr ev rb; do
        "$GEN0_BASELINE" "$D/$name.tl" tlold > "$T/old.tl"
        "$T/gen0" "$D/$name.tl" tlold > "$T/new.tl"
        # P_rev's out-of-gas check aside (rev_norm.sh)
        sh "$D/rev_norm.sh" < "$T/old.tl" > "$T/old.n.tl"
        sh "$D/rev_norm.sh" < "$T/new.tl" | cmp "$T/old.n.tl" -
    done
fi
"$T/gen0" "$D/typed_read.tl" tlrda > "$T/read.tl"
for error in 77 2; do
    # Only the shared stub's injected status changes: the generated read and
    # all byte/count expectations are the same in both native executions.
    sed "s/const T_IO_ERROR = 77;/const T_IO_ERROR = $error;/" "$D/stub.tl" > "$T/stub.tl"
    for f in "$S/rt.tl" "$S/sys.tl" "$S/exec/word.tl" "$S/node/pc_lg.tl" \
        "$T/read.tl" "$T/stub.tl" "$D/drive_typed_read.tl"; do
        cat "$f"; printf '\n'
    done > "$T/native.src"
    "$TL0C" build0 < "$T/native.src" > "$T/native" 2> "$T/native.err" || {
        cat "$T/native.err" >&2; exit 1;
    }
    chmod +x "$T/native"
    "$T/native" > "$T/actual" || { cat "$T/actual" >&2; exit 1; }
    # Driver's fixed expectation: success exit and zero failed assertions.
    [ ! -s "$T/actual" ] || { cat "$T/actual" >&2; exit 1; }
    echo "PASS typed read native: exact20, numeric keys, fresh loads, error $error, no output on failure"
done
for bad in "$D"/bad_typed_read_*.tl; do
    if "$T/gen0" "$bad" tlbad > "$T/bad.out" 2> "$T/bad.err"; then
        echo "FAIL accepted $bad" >&2; exit 1
    else
        status=$?
        [ "$status" -eq 4 ] || {
            echo "FAIL $bad: exit $status, wanted binding rejection 4" >&2; exit 1;
        }
    fi
    echo "PASS rejects $bad"
done
