#!/bin/sh
# ev_run's fused pairs (src-tl/exec/drivers/evm_fuse.tl: fused against
# unfused on random programs at every gas limit, and fixed vectors; and
# drivers/evm_pac.tl, the JUMPDEST map with its marks), then
# each mutant below is applied to a temporary copy of src-tl/exec/evm.tl and
# the driver, rebuilt against it, must fail: a fused op that skips its gas,
# a jump that takes a fused mark as a JUMPDEST, a fused jump to a value that
# is not a JUMPDEST, a JUMPDEST landed on without its gas, pairs fused
# past the stack limit, and a comparison fused into PUSH + JUMPI (ev_fcj)
# (or AND/OR into it, zero or not) that skips the pair's gas or the JUMPDEST's, falls through to the wrong
# pc, or takes a DUP before the JUMPI for a PUSH; and an op run in the same
# step after a JUMPDEST, a jump that lands, a JUMPI not taken or a folded
# PUSH1 PUSH1 SHL without its gas or stack check, a landing at the wrong
# stack height, or the fold's carry into the next limb.
#   sh tests/evm/fuse.sh        TL0C selects the compiler (default seed/tlc)
set -u
cd "$(dirname "$0")/../.."
TL0C=${TL0C:-seed/tlc}
T=${TMPDIR:-/tmp}/tl-evm-fuse.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
E=src-tl/exec/evm.tl
build() {   # build OUT EVM [DRIVER]
    for f in $(tests/evm/files.sh ${3:-src-tl/exec/drivers/evm_fuse.tl}); do
        [ "$f" = $E ] && f=$2
        cat "$f"; printf '\n\034'
    done | "$TL0C" build0 > "$1" && chmod +x "$1"
}
build "$T/ok" $E || { echo "evm_fuse: build failed"; exit 1; }
out=$("$T/ok" 2>&1) || { echo "evm_fuse FAIL: $out" | head -5; exit 1; }
echo "$out"
# the JUMPDEST map with its fused marks against a reference walk
# (src-tl/exec/drivers/evm_pac.tl)
build "$T/pac" $E src-tl/exec/drivers/evm_pac.tl || { echo "evm_pac: build failed"; exit 1; }
"$T/pac" > "$T/pac.out" 2>&1 || { echo "evm_pac FAIL: $(head -3 "$T/pac.out")"; exit 1; }
cat "$T/pac.out"
fail=0
mutant() {  # mutant NAME K FROM TO: FROM's K-th occurrence (one line each) becomes TO
    awk -v k="$2" -v a="$3" -v b="$4" 'index($0, a) && ++c == k { i = index($0, a); $0 = substr($0, 1, i - 1) b substr($0, i + length(a)) } { print }' $E > "$T/m.tl"
    if cmp -s $E "$T/m.tl"; then echo "mutant $1: no change (stale)"; fail=1; return; fi
    if ! build "$T/m" "$T/m.tl"; then echo "mutant $1: does not build"; fail=1; return; fi
    if "$T/m" > /dev/null 2>&1; then echo "mutant $1: NOT caught"; fail=1; else echo "mutant $1: caught"; fi
}
mutant dup_gas 1 'cf_gas = wsub(cf_gas, td2 & EV_M32);' ''
mutant push_gas 1 'cf_gas = wsub(cf_gas, tf2 & EV_M32);' ''
mutant mark_as_dest 1 'if load8(jd + xj1) != 1 {' 'if load8(jd + xj1) == 0 {'
mutant fused_dest 1 'if d < n && ev_ld8(jd, n, d) == 1 {' 'if d < n {'
mutant fused_landing_gas 1 'cf_gas = wsub(cf_gas, jgj1);' ''
mutant jump_landing_gas 1 'cf_gas = wsub(cf_gas, jgj2);' ''
mutant push_bound 1 's2 <= (tf2 >> 40)' '1 == 1'
mutant dup_bound 1 '|| sd > (td2 >> 40)' ''
mutant cmp_jump_gas 1 'cf_gas = gas - g;' ''
mutant cmp_jump_fall 1 'cf_pc = q + n + 2;' 'cf_pc = q + n + 1;'
mutant cmp_jump_landing_gas 1 'cf_gas = gas2 - gj;' ''
mutant and_jump 1 '| (load64(a + 16) & load64(b + 16)) | (load64(a + 24) & load64(b + 24))) != 0;' '| (load64(a + 16) & load64(b + 16)) | (load64(a + 24) & load64(b + 24))) == 0;'
mutant or_jump 1 '| load64(a + 16) | load64(b + 16) | load64(a + 24) | load64(b + 24)) != 0;' '| load64(a + 16) | load64(b + 16) | load64(a + 24) | load64(b + 24)) == 0;'
mutant cmp_jump_dup 1 'let o1 = load8(cb + 8 + q);' 'let o1 = load8(cb + 8 + q); if o1 == 0x80 { o1 = 0x60; }'
mutant jumpdest_next_gas 1 'cf_gas = wsub(cf_gas, tj & EV_M32);' ''
mutant jumpi_next_gas 1 'cf_gas = wsub(cf_gas, tnn & EV_M32);' ''
mutant jump_next_gas 1 'cf_gas = wsub(cf_gas, tx & EV_M32);' ''
mutant shl_fold_next_gas 1 'cf_gas = wsub(cf_gas, t5 & EV_M32);' ''
mutant fused_jumpi_next_gas 1 'cf_gas = wsub(cf_gas, tq & EV_M32);' ''
mutant fused_jump_next_gas 1 'cf_gas = wsub(cf_gas, ty & EV_M32);' ''
mutant jumpdest_next_bound 1 'sp >= ((tj >> 32) & 255)' '1 == 1'
mutant jumpi_next_bound 1 'sn >= ((tnn >> 32) & 255)' '1 == 1'
mutant fused_jumpi_next_bound 1 'sq >= ((tq >> 32) & 255)' '1 == 1'
mutant jump_next_sp 1 'let sx = cf_sp;' 'let sx = wadd(cf_sp, 1);'   # the first landing's sp
mutant shl_fold_gas 1 'cf_gas = wsub(cf_gas, gf);' ''
mutant shl_fold_carry 1 'sa >> (64 - ks)' 'sa >> (63 - ks)'
exit $fail
