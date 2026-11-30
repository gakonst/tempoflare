#!/bin/sh
# Builds a refinement checker (src-tl/tests/NAME.files, as scripts/test.sh's
# drivers build) with $TL0C (default seed/tlc) into OUT, from the tree this
# script is in (tests/bugrev's copies run it in their own tree).
# Usage: sh tests/refck/build.sh NAME OUT
set -eu
cd "$(dirname "$0")/../.."
TL0C=${TL0C:-seed/tlc}
NAME=$1
OUT=$2
case $OUT in /*) ;; *) OUT=$OLDPWD/$OUT ;; esac
for f in $(bash scripts/list.sh "src-tl/tests/$NAME.files"); do cat "src-tl/$f"; printf '\n\034'; done > "$OUT.src"
"$TL0C" build0 < "$OUT.src" > "$OUT.tmp"
rm -f "$OUT.src"
chmod +x "$OUT.tmp"
mv -f "$OUT.tmp" "$OUT"
