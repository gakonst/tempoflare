#!/bin/sh
# Stage0-style front end for the self-hosted tl0c seed, so tl-exec's scripts
# can build with it: TLC=tests/evm/seedc.sh TL0C=<seed/tlc> tests/evm/run.sh
#   seedc.sh build0 a.tl b.tl ... -o out
# The seed reads one program on stdin (each file's text, a newline, then the
# file separator byte 0x1c) and writes a static ELF to stdout.
set -eu
[ "${1:-}" = build0 ] || { echo "seedc.sh: only build0 is supported" >&2; exit 2; }
shift
: "${TL0C:?set TL0C to the seed compiler}"
out=; files=
while [ $# -gt 0 ]; do
    case $1 in
        -o) out=$2; shift 2 ;;
        *) files="$files $1"; shift ;;
    esac
done
[ -n "$out" ] || { echo "seedc.sh: -o out required" >&2; exit 2; }
tmp="$out.tmp.$$"
if ! for f in $files; do cat "$f"; printf '\n\034'; done | "$TL0C" build0 > "$tmp"; then
    rm -f "$tmp"; echo "seedc.sh: $TL0C rejected the program" >&2; exit 1
fi
chmod +x "$tmp"; mv "$tmp" "$out"
