#!/bin/sh
# Build a tl0 program with the seed, no Rust and no cargo:
#
#   scripts/build0.sh -o out a.tl b.tl ...
#
# The compiler is $TL0C (default seed/tlc, the committed stage1 ELF of
# tl0c). It reads one program on stdin, each file's text followed by a
# newline and the file separator byte 0x1c (which scopes priv items to
# their file, src-tl/tl0c/scope.tl) in the order given, and
# writes a static x86-64 ELF to stdout, exiting 1 on a compile error.
# Code layout: tlc build0 reads TL_ALIGN_FN, TL_ALIGN_LOOP (function entries
# and loop heads aligned to 0 or a power of two up to 4096 bytes) and
# TL_TEXT_PAD (bytes of NOPs ahead of the code) from the environment
# (src-tl/tl0c/target_zen4.tl, "code layout"); unset, the ELF is the
# default layout's. Every build script that runs tlc build0 passes them on
# (scripts/bench-box/layout-ab.sh sets them per arm).
# Target: TL_TARGET=wasm writes a WebAssembly module instead (tlc build0
# wasm, tl0c/wasm.tl; run it with node tests/wasm/run.mjs), TL_TARGET=wasm-tf
# one for the Cloudflare host's ABI (TEMPOFLARE.md); TL_WASM_MEM and
# TL_WASM_ARENA (MiB) size its static memory.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
tl0c=${TL0C:-$root/seed/tlc}
out=
sub=
case ${TL_TARGET:-} in
    ''|x86) ;;
    wasm) sub=wasm ;;
    wasm-tf) sub=wasm-tf ;;
    *) echo "build0: TL_TARGET is x86, wasm or wasm-tf" >&2; exit 2 ;;
esac
if [ "${1:-}" = "-o" ] && [ $# -ge 3 ]; then
    out=$2
    shift 2
else
    echo "usage: scripts/build0.sh -o out a.tl b.tl ..." >&2
    exit 2
fi
for f in "$@"; do
    [ -f "$f" ] || { echo "build0: no such file: $f" >&2; exit 2; }
done
tmp="$out.tmp.$$"
if ! for f in "$@"; do cat "$f"; printf '\n\034'; done | "$tl0c" build0 $sub > "$tmp"; then
    rm -f "$tmp"
    echo "build0: $tl0c rejected $*" >&2
    exit 1
fi
chmod +x "$tmp"
mv "$tmp" "$out"
