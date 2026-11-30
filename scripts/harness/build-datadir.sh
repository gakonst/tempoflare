#!/bin/sh
# Builds the tempolang datadir tool (src-tl/store/drivers/datadir_tool.tl)
# with the seed compiler (tlc build0), over datadir v2 (store/v2.tl through
# store/v2_eng.tl's eng_* API, the parallel import store/v2_import.tl).
# (Datadir v1, the tool over store/eng.tl, was deleted; V2=1 is accepted
# and changes nothing.)
# Usage: sh scripts/harness/build-datadir.sh [out]   (default target/datadir_tool)
set -eu
cd "$(dirname "$0")/../.."
OUT=${1:-target/datadir_tool}
mkdir -p "$(dirname "$OUT")"
TLC=${TLC:-tests/store/tlc}
S=src-tl
T=$S/store
E="$T/mpt_mem.tl $T/pages.tl $T/v2_index.tl $T/v2.tl $T/v2_root.tl $T/v2_delta.tl $T/v2_file.tl $T/v2_import.tl $T/v2_eng.tl"
# shellcheck disable=SC2086
"$TLC" build0 $S/rt.tl $S/lib/layout.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/rlp.tl \
  $S/store/mpt.tl $S/store/state_root.tl $E $S/store/datadir.tl $S/store/datadir_import.tl \
  $S/store/drivers/datadir_tool.tl -o "$OUT"
