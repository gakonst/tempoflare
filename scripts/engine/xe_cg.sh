#!/bin/sh
# The xe hot loops' instructions per operation, tl0 next to C, and the tl0
# overhead by class (docs/engine/xe_codegen_gap.md):
#
#   sh scripts/engine/xe_cg.sh            counts, then the class tables
#   SHOW=1 sh scripts/engine/xe_cg.sh     also one annotated iteration of each
#
# bal (w=16, hot=20000, pf8) and probe (cell=32, 1M accounts, pf16) from
# xe_sys.sh's programs (src-tl/xe/drivers/xe_sysbench.tl, scripts/engine/
# xe_sys.c), built so only one mode runs (MODE 99: none; the run less the
# none run is the loop alone); xe_tx from xe_kern.sh's program (parts=7
# less parts=0, and a single-step trace from one xe_tx entry to the next).
# Counts are user-mode instructions (perf_event_open), deterministic for a
# given binary and input, so any x86-64 Linux box with perf events gives the
# same figures. TL0C picks the compiler (default seed/tlc), CC the C
# compiler (gcc -O2 -march=native). NT transfers and queries (1048576).
set -eu
cd "$(dirname "$0")/../.."
D=scripts/engine/xe_cg
T=${TMPDIR:-/tmp}/xecg.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
TL0C=${TL0C:-seed/tlc}
NT=${NT:-1048576}
${CC:-gcc} -O2 -w -o "$T/icount" $D/icount.c
${CC:-gcc} -O2 -w -o "$T/steptrace" $D/steptrace.c
tlb() { # tlb OUT FILES...: the ELF and OUT.syms
    o=$1; shift
    TL0C=$TL0C sh scripts/build0.sh -o "$o" "$@"
    for f in "$@"; do cat "$f"; printf '\n\034'; done | "$TL0C" build0 syms > "$o.syms"
}
for M in 99 8 16; do
    sed -e "s/let err = xb_prun(t, tb, mask, a, ab, cell, q, qb, nq, mode);/let err = 0; if mode == $M { err = xb_prun(t, tb, mask, a, ab, cell, q, qb, nq, mode); }/" \
        -e "s/c = xb_brun128(tk, fe, cb, w, x, xb, nt, mode);/if mode == $M { c = xb_brun128(tk, fe, cb, w, x, xb, nt, mode); }/" \
        src-tl/xe/drivers/xe_sysbench.tl > "$T/sb$M.tl"
    tlb "$T/tl$M" src-tl/rt.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_ring.tl src-tl/xe/drivers/xe_ringbench.tl "$T/sb$M.tl"
    sed -e "s/u64 err = prun(t, mask, a, cell, q, nq, modes\[m\]);/u64 err = modes[m] != $M ? 0 : prun(t, mask, a, cell, q, nq, modes[m]);/" \
        -e "s/u64 c = w == 8 ? brun8(tk, fe, x, nt, modes\[m\]) : brun128(tk, fe, w, x, nt, modes\[m\]);/u64 c = modes[m] != $M ? 0 : w == 8 ? brun8(tk, fe, x, nt, modes[m]) : brun128(tk, fe, w, x, nt, modes[m]);/" \
        scripts/engine/xe_sys.c > "$T/c$M.c"
    ${CC:-gcc} -O2 -march=native -o "$T/c$M" "$T/c$M.c"
done
grep -q "mode == 8 { c = xb_brun128" "$T/sb8.tl" && grep -q "modes\[m\] != 8 ? 0 : w == 8" "$T/c8.c" || { echo "xe_cg: the driver patterns no longer match xe_sysbench.tl / xe_sys.c"; exit 1; }
ins() { "$T/icount" "$@" 2>&1 >/dev/null | sed -n 's/.*instructions_u=\([0-9]*\).*/\1/p'; }
per() { echo "$1 $2 $3" | awk '{ printf "%.1f", ($1 - $2) / $3 }'; }
head=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
echo "xe_cg head=$head tl0c=$TL0C cc=\"$(${CC:-gcc} --version | head -1)\" nt=$NT"
for L in tl c; do
    a=$(ins "$T/${L}99" bal 1048576 0 16 "$NT" 20000 1); b=$(ins "$T/${L}8" bal 1048576 0 16 "$NT" 20000 1)
    echo "xe_cg bench=bal w=16 hot=20000 mode=pf8 lang=$L ins_op=$(per "$b" "$a" "$NT")"
done
for L in tl c; do
    a=$(ins "$T/${L}99" probe 1048576 0 32 "$NT" 1); b=$(ins "$T/${L}16" probe 1048576 0 32 "$NT" 1)
    echo "xe_cg bench=probe cell=32 size=1M mode=pf16 lang=$L ins_op=$(per "$b" "$a" "$NT")"
done
K="src-tl/rt.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_rec.tl src-tl/xe/xe_kern.tl src-tl/xe/drivers/xe_kernbench.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl"
tlb "$T/xkb" $K
a=$(ins "$T/xkb" 0 "$NT" 20000 8 0 0 1 1); b=$(ins "$T/xkb" 0 "$NT" 20000 8 7 0 1 1)
echo "xe_cg bench=kernel accounts=20000 pf=8 parts=7-0 lang=tl ins_tx=$(per "$b" "$a" "$NT")"
# the traces: from a function's entry (its loop's head found by classify.py), or entry to entry
addr() { awk -v f="$2" '$2 == f { print $1 }' "$1.syms" | sed 's/^0*//'; }
show=-1
[ "${SHOW:-0}" = 1 ] && show=5
"$T/steptrace" "$(addr "$T/tl8" xb_brun128)" 1 20000 "$T/tl8" bal 1048576 0 16 "$NT" 20000 1 > "$T/tr_bal"
python3 $D/classify.py "$T/tl8" "$T/tl8.syms" "$T/tr_bal" auto --show $show
"$T/steptrace" "$(addr "$T/tl16" xb_prun)" 1 60000 "$T/tl16" probe 1048576 0 32 "$NT" 1 > "$T/tr_probe"
python3 $D/classify.py "$T/tl16" "$T/tl16.syms" "$T/tr_probe" auto --show $show
x=$(addr "$T/xkb" xe_tx)
"$T/steptrace" "$x" 20000 80000 "$T/xkb" 0 100000 20000 8 7 0 1 1 > "$T/tr_tx"
python3 $D/classify.py "$T/xkb" "$T/xkb.syms" "$T/tr_tx" "$x" --show $show
