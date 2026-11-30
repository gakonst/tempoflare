#!/bin/sh
# xe's admission (src-tl/xe/xe_adm.tl, docs/engine/xe_intake.md section 5):
# the property test's canaries and the bench driver. The property runs
# themselves are src-tl/tests/xe_adm.run (GROUP=drivers); here each canary
# (a mutant of xe_adm.tl) must make the property test fail, and the bench
# driver (scripts/engine/xe_adm_bench.sh) must build and admit every
# transaction of a short run.
#   tests/xe/adm.sh        (TL0C: the compiler, default seed/tlc)
set -u
cd "$(dirname "$0")/../.."
T=$(mktemp -d "${TMPDIR:-/tmp}/xetest.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
TLC=tests/crypto/tlc.sh
L="src-tl/rt.tl src-tl/sys.tl src-tl/xe/xe_rec.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_mem.tl src-tl/xe/xe_aix.tl"
fail=0
# canary NAME SED: xe_adm.tl edited by SED must fail the property test
canary() {
  sed "$2" src-tl/xe/xe_adm.tl > "$T/$1.tl"
  if cmp -s "$T/$1.tl" src-tl/xe/xe_adm.tl; then echo "FAIL canary $1: the edit did not apply"; fail=1; return; fi
  if ! sh $TLC build0 $L "$T/$1.tl" src-tl/drivers/xe_adm_test.tl -o "$T/$1" > "$T/$1.log" 2>&1; then
    echo "FAIL canary $1: build: $(tail -n 2 "$T/$1.log")"; fail=1; return
  fi
  # shellcheck disable=SC2086
  if "$T/$1" ${3:-1 30000} > "$T/$1.out" 2>&1; then echo "FAIL canary $1: not caught"; fail=1; else echo "canary $1 caught"; fi
}
canary noshift '0,/        if d >= g {/s//        if g == 0 {/'
canary window 's/    if vb - now > XAD_EXPIRY {/    if vb - now > XAD_EXPIRY + 1 {/'
canary nodebit 's/    xad_dsub(dk, xad_nlo\[ref\], xad_nhi\[ref\]);/    xad_dsub(dk, 0, 0);/'
canary order 's/    xad_rdq\[xad_rt \& xad_qmk \& XAD_PMK\] = ref;/    xad_rdq[xad_rt \& xad_qmk \& XAD_PMK] = ref ^ 1;/'
canary hot 's/    if hot == 0 {/    if 1 == 0 {/'
canary colfirst 's/    xad_ntk = n + 1;/    xad_ntk = n;/'
canary colnone 's/            hot = 0;                        \/\/ no kernel column: the general tier/            hot = 1;/'
canary fee 's/        return (lo + XAD_FEEDIV - 1) \/ XAD_FEEDIV;/        return lo \/ XAD_FEEDIV;/'
# a transaction with no account index (XAI_SLOW, XR_NOIDX) kept hot
canary noix 's/    if noix == 0 {/    if 1 == 1 {/'
# the lowered caps' run (xat_caps): a capped shift that clears its last cell instead of leaving a tombstone
canary notomb '0,/        xad_pt\[2 \* i + 1\] = XAD_TOMB;/s//        xad_pt[2 * i + 1] = 0;/' '8 20000 2'
# the bench driver
if sh $TLC build0 $L src-tl/xe/xe_adm.tl src-tl/drivers/xe_adm_bench.tl -o "$T/bench" > "$T/bench.log" 2>&1 && "$T/bench" 20000 256 100 4000 1 > "$T/bench.out" 2>&1; then
  echo "bench ok: $(cat "$T/bench.out")"
else
  echo "FAIL bench: $(tail -n 2 "$T/bench.log" "$T/bench.out" | tr '\n' ' ')"; fail=1
fi
[ $fail = 0 ] && echo "xe ok"
exit $fail
