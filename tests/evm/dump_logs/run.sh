#!/bin/sh
# Real EVM LOG0/LOG4, top/child reverts and cross-case reset through the
# plain dump hook. Compare every field, including log records, to the real
# Rust oracle supplied by the caller; never record checked-in references.
set -eu
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$ROOT"
TLC=$1
REF=$2
OUT=$3
[ -x "$TLC" ] && [ -x "$REF" ]
mkdir "$OUT"
TL0C=$TLC sh scripts/build0.sh -o "$OUT/sd" $(bash tests/evm/files.sh src-tl/exec/dump.tl src-tl/exec/drivers/diff_nofee.tl src-tl/exec/drivers/statedump.tl)
TL0C=$TLC sh scripts/build0.sh -o "$OUT/dcmp" $(bash tests/evm/files.sh src-tl/exec/drivers/diff.tl)
"$OUT/sd" run < tests/evm/dump_logs/controls.txt > "$OUT/actual"
"$REF" < tests/evm/dump_logs/controls.txt > "$OUT/reference"
printf 'logs 1\nlogs 1\nlogs 0\nlogs 1\nlogs 0\n' > "$OUT/counts-expected"
grep '^logs ' "$OUT/actual" > "$OUT/counts-actual"
cmp "$OUT/counts-expected" "$OUT/counts-actual"
{ cat "$OUT/actual"; echo ====; cat "$OUT/reference"; } > "$OUT/compare"
"$OUT/dcmp" logs all < "$OUT/compare" > "$OUT/diffs"
cat "$OUT/diffs"
[ "$(tail -1 "$OUT/diffs")" = 'CASES 5 SAME 5 DIFF 0' ]
