#!/bin/sh
# The wasm compiler front for runners that take a TLC (tests/crypto/run.sh
# TLC, tests/crypto/*/run.sh TLC, ...): tlc.sh build0 FILES... -o OUT, as
# tests/crypto/tlc.sh, but OUT is a launcher that runs OUT.wasm (tlc build0
# wasm) under node with tests/wasm/run.mjs, so a lane's vectors run under
# wasm unchanged:
#
#   tests/crypto/run.sh $PWD/tests/wasm/tlc.sh
#
# TL0C as tests/crypto/tlc.sh; TL_WASM_MEM and TL_WASM_ARENA pass through.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
[ "${1:-}" = build0 ] || { echo "usage: tlc.sh build0 FILES... -o OUT" >&2; exit 2; }
shift
files=
out=
while [ $# -gt 0 ]; do
  if [ "$1" = -o ]; then out=$2; shift 2; else files="$files $1"; shift; fi
done
[ -n "$out" ] || { echo "tlc.sh: no -o" >&2; exit 2; }
tl0c=${TL0C:-$root/seed/tlc}
for f in $files; do cat "$f"; printf '\n\034'; done | "$tl0c" build0 wasm > "$out.wasm.tmp.$$" || { rm -f "$out.wasm.tmp.$$"; echo "tlc.sh: $tl0c rejected$files" >&2; exit 1; }
mv "$out.wasm.tmp.$$" "$out.wasm"
case $out in /*) w=$out.wasm ;; *) w=$PWD/$out.wasm ;; esac
printf '#!/bin/sh\nexec node %s/tests/wasm/run.mjs %s "$@"\n' "$root" "$w" > "$out.tmp.$$"
chmod +x "$out.tmp.$$"
mv "$out.tmp.$$" "$out"
