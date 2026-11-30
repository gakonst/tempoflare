#!/bin/sh
# General-tier footprints (src-tl/tests/xe_fp.tl, whose own run is
# src-tl/tests/xe_fp.run in GROUP=xe's drivers): its reference,
# tests/xe/fp_ref.txt (node/import.tl's imp_fp_call for each call the test
# makes), must equal what imp_fp_call gives now (src-tl/tests/xe_fp_ref.tl,
# built with the follower's sources, which link it, on the calls the test
# prints with nothing on stdin); then canaries: each mutant of xe_adm.tl or
# xe_fp.tl must make the test fail (admission's slots, the kids' flag byte,
# and the kids' lifecycle: a seal that frees nothing, an unsealed block's
# kids never freed, a reclaim below the watermark).
# usage: tests/xe/fp.sh <tlc>   (from the repository root)
# UPDATE=1 rewrites tests/xe/fp_ref.txt (after a reviewed change to the
# footprint functions or to the test's calls)
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
fail() { echo "xe_fp: FAIL $*"; exit 1; }
LIST=$(sh scripts/list.sh src-tl/tests/xe_fp.files | sed 's|^|src-tl/|')
# build <out> <xe_adm.tl> <xe_fp.tl>: the test with those two files
build() {
  L=$(echo "$LIST" | sed -e "s|^src-tl/xe/xe_adm.tl$|$2|" -e "s|^src-tl/xe/xe_fp.tl$|$3|")
  # shellcheck disable=SC2086
  sh "$TLC" build0 $L -o "$1" > "$1.log" 2>&1
}
build "$OUT/fp" src-tl/xe/xe_adm.tl src-tl/xe/xe_fp.tl || fail "build: $(tail -n 2 "$OUT/fp.log")"
DRIVER="src-tl/tests/xe_fp_ref.tl" sh scripts/node-follow/build.sh "$TLC" "$OUT/ref" > "$OUT/ref.log" 2>&1 || fail "reference build: $(tail -n 2 "$OUT/ref.log")"
"$OUT/fp" < /dev/null > "$OUT/q.txt" || fail "the test's calls"
"$OUT/ref" < "$OUT/q.txt" > "$OUT/f.txt" || fail "imp_fp_call on the test's calls"
if [ -n "${UPDATE:-}" ]; then cp "$OUT/f.txt" tests/xe/fp_ref.txt; fi
cmp -s "$OUT/f.txt" tests/xe/fp_ref.txt || fail "tests/xe/fp_ref.txt differs from imp_fp_call's entries now (UPDATE=1 rewrites it)"
echo "xe_fp: reference current ($(wc -l < tests/xe/fp_ref.txt) calls)"
"$OUT/fp" < tests/xe/fp_ref.txt > "$OUT/out" 2>&1 || { tail -n 3 "$OUT/out"; fail "run"; }
grep -q '^xe_fp ok ' "$OUT/out" || fail "no ok line: $(tail -n 2 "$OUT/out")"
cat "$OUT/out"
# canary NAME FILE SED: FILE (src-tl/xe/xe_adm.tl or xe_fp.tl) edited by SED must fail
canary() {
  sed "$3" "src-tl/xe/$2" > "$OUT/$2"
  if cmp -s "$OUT/$2" "src-tl/xe/$2"; then fail "canary $1: the edit did not apply"; fi
  a=src-tl/xe/xe_adm.tl; f=src-tl/xe/xe_fp.tl
  case $2 in xe_adm.tl) a=$OUT/$2 ;; *) f=$OUT/$2 ;; esac
  build "$OUT/c_$1" "$a" "$f" || fail "canary $1: build: $(tail -n 2 "$OUT/c_$1.log")"
  if "$OUT/c_$1" < tests/xe/fp_ref.txt > "$OUT/c_$1.out" 2>&1; then fail "canary $1: not caught"; fi
  echo "canary $1 caught: $(tail -n 1 "$OUT/c_$1.out")"
}
canary norelease xe_adm.tl 's/^            xad_nfp = k + 1;/            xad_nfp = k;/'
canary value xe_adm.tl 's/    if q == XAD_NONE || xad_hk != 0 || xad_hl != 0 {/    if q == XAD_NONE || xad_hk != 0 {/'
canary short xe_adm.tl 's/    while w < 16 \* m \&\& w < 128 fuel 128 {/    while w < 16 * m - 1 \&\& w < 128 fuel 128 {/'
canary flags xe_fp.tl 's/            xfp_kid\[k + i\] = load64(kb + 8 \* i);/            xfp_kid[k + i] = load64(kb + 8 * i) \& 4294967295;/'
canary nofree xe_fp.tl 's/        if kid != 0 \&\& xk_free(o, kid, f) == 0 {/        if kid != 0 {/'
canary unsealed xe_fp.tl 's/^        xfp_keep(o, xfp_flast);/        xfp_flast = xfp_flast;/'
canary back xe_fp.tl 's/    let got = xk_reclaim(o, w);/    let got = xk_reclaim(o, num);/'
echo "xe_fp: ok"
