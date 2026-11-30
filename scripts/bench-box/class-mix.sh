#!/bin/sh
# Static instruction-class mix of a tl0 program, priced with tl0c's machine
# description (no box, no counters): every function's instruction count,
# model CPI (sum of target_zen4.tl's TZ_C_* issue costs over its decoded
# instructions, unweighted by execution), the static path's cyc/ins from
# tlc build0 insns, and its three largest TZ_K_* classes; then the whole
# program's mix. scripts/bench-box/model-check.sh weights the same pricing
# by perf samples.
# usage: scripts/bench-box/class-mix.sh <bin> <bin.syms> [out dir] [bin.insns]
#        (from the repository root; syms from tlc build0 syms, e.g.
#        TL_SYMS=1 tests/crypto/tlc.sh; MD picks the machine description,
#        default src-tl/tl0c/target_zen4.tl)
set -eu
BIN=$1; SYMS=$2; O=${3:-.}; INS=${4:-}
MD=${MD:-src-tl/tl0c/target_zen4.tl}
mkdir -p "$O"
LO=$(awk 'NR == 1 { print $1 }' "$SYMS"); HI=$(awk 'END { print $1 }' "$SYMS")
objdump -D -b binary -m i386:x86-64 --adjust-vma=0x400000 --start-address=0x$LO \
  --stop-address=$(printf '0x%x' $((0x$HI + 0x10000))) "$BIN" 2> /dev/null \
  | awk -v md="$MD" -v syms="$SYMS" -v insns="$INS" -v out="$O" -f "$(dirname "$0")/zen4-model.awk"
sort -t "$(printf '\t')" -k2,2nr "$O/mix.tsv" -o "$O/mix.tsv"
echo "class-mix: $O/mix.tsv" >&2
