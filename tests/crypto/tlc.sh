#!/bin/sh
# tl0 compiler front for the crypto runners: tlc.sh build0 FILES... -o OUT.
# Uses $TL0C when set (a seed-style tl0c: program on stdin, ELF on stdout),
# else seed/tlc (tlc's build0: the same stdin-to-ELF contract).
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
# KEEP_SRC=FILE: also the program tl0c reads, in FILE (tests/bugrev/run.sh)
if [ -n "${KEEP_SRC:-}" ]; then for f in $files; do cat "$f"; printf '\n\034'; done > "$KEEP_SRC"; fi
for f in $files; do cat "$f"; printf '\n\034'; done | "$tl0c" build0 > "$out.tmp.$$" || { rm -f "$out.tmp.$$"; echo "tlc.sh: $tl0c rejected$files" >&2; exit 1; }
chmod +x "$out.tmp.$$"
mv "$out.tmp.$$" "$out"
# TL_SYMS=1: also OUT.syms, the functions' addresses (tlc build0 syms) for
# scripts/prof.sh
if [ "${TL_SYMS:-}" = 1 ]; then
  for f in $files; do cat "$f"; printf '\n\034'; done | "$tl0c" build0 syms > "$out.syms"
fi
