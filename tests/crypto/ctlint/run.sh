#!/bin/sh
# Constant time, three ways: ctlint (crypto/ctlint.tl) on the source of the
# ct_ and ct-entry functions; cttaint (crypto/cttaint.tl, run by ctx86) on
# every function a declared secret reaches, whatever its name; ctx86
# (crypto/ctx86.tl) on the machine code of both. Every rule fires on its
# planted file, and every program that links the crypto library is clean.
# usage: tests/crypto/ctlint/run.sh [TLC]   (VAL=0 skips the node's whole
# programs and the ratchet, which take ~40 s)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
tlc=${1:-$root/tests/crypto/tlc.sh}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$root/src-tl"
"$tlc" build0 rt.tl crypto/ctlint.tl -o "$out/ctlint" >/dev/null
"$out/ctlint" < "$here/bad.tl" > "$out/bad.txt" && { echo "ctlint: bad.tl passed"; exit 1; }
if ! cmp -s "$out/bad.txt" "$here/bad.expected"; then
  diff "$out/bad.txt" "$here/bad.expected" || true
  echo "ctlint: FAIL (bad.tl)"
  exit 1
fi
cat crypto/*.tl | "$out/ctlint" > "$out/src.txt" || { cat "$out/src.txt"; echo "ctlint: FAIL (src-tl/crypto)"; exit 1; }
sum=$(tail -n 1 "$out/src.txt")
# the machine code and the secrets' reach: ctx86 (with cttaint) on its
# planted bugs and on every program of crypto_ctx86.run
"$tlc" build0 $(cat "$here/ctx86.files") -o "$out/ctx86" >/dev/null
cd "$root"
"$out/ctx86" tests/crypto/ctlint/x86bad.files > "$out/x86bad.txt" 2>&1 && { echo "ctx86: x86bad passed"; exit 1; }
cmp -s "$out/x86bad.txt" "$here/x86bad.expected" || { diff "$out/x86bad.txt" "$here/x86bad.expected"; echo "ctx86: FAIL (x86bad)"; exit 1; }
"$out/ctx86" tests/crypto/ctlint/cttbad.files > "$out/cttbad.txt" 2>&1 && { echo "cttaint: cttbad passed"; exit 1; }
cmp -s "$out/cttbad.txt" "$here/cttbad.expected" || { diff "$out/cttbad.txt" "$here/cttbad.expected"; echo "cttaint: FAIL (cttbad)"; exit 1; }
# the scratch state's planted reads (a stale state, a kill on one path, a
# partial or breakable overwrite, a read through a parameter): each caught,
# the killed ones clean
"$out/ctx86" tests/crypto/ctlint/ctsbad.files > "$out/ctsbad.txt" 2>&1 && { echo "cttaint: ctsbad passed"; exit 1; }
cmp -s "$out/ctsbad.txt" "$here/ctsbad.expected" || { diff "$out/ctsbad.txt" "$here/ctsbad.expected"; echo "cttaint: FAIL (ctsbad)"; exit 1; }
# the @slots regions' planted reads (a read before the overwrite, one slot
# or limb of a region overwritten, one if arm only, a region's part): each
# caught, the regions overwritten through slot parameters clean
"$out/ctx86" tests/crypto/ctlint/ctslot.files > "$out/ctslot.txt" 2>&1 && { echo "cttaint: ctslot passed"; exit 1; }
cmp -s "$out/ctslot.txt" "$here/ctslot.expected" || { diff "$out/ctslot.txt" "$here/ctslot.expected"; echo "cttaint: FAIL (ctslot)"; exit 1; }
nx=0 tn=0 ts=0 tx=0 te=0 tr=0 tu=0
# one program's summary line into the totals
tally() {
  s=$(tail -n 1 "$1" | sed 's/^cttaint [^:]*: //')
  tn=$((tn + $(echo "$s" | sed 's/ fn handle.*//')))
  ts=$((ts + $(echo "$s" | sed 's/.*, \([0-9]*\) proven at source.*/\1/')))
  tx=$((tx + $(echo "$s" | sed 's/.*, \([0-9]*\) proven at x86.*/\1/')))
  te=$((te + $(echo "$s" | sed 's/.*, \([0-9]*\) declassify, \([0-9]*\) trusted.*/\1 + \2/')))
  tr=$((tr + $(echo "$s" | sed -n 's/.*( *[0-9]* kills, *\([0-9]*\) reset.*/\1/p')))
  tu=$((tu + $(echo "$s" | sed 's/.* jumps, \([0-9]*\) unattributed.*/\1/')))
  nx=$((nx + 1))
}
for l in $(grep -v '^[#!]' src-tl/tests/crypto_ctx86.run); do
  "$out/ctx86" "$l" > "$out/x.txt" 2>&1 || { grep -v '^ctx86 .*: [0-9]* ct_ \|^cttaint [^:]*: ' "$out/x.txt"; tail -n 1 "$out/x.txt"; echo "ctx86: FAIL ($l)"; exit 1; }
  tally "$out/x.txt"
done
n19=$nx
# every conditional jump of a secret-handling function goes to a label a
# cost event names (an if, loop, && or ||): none unattributed
[ "$tu" = 0 ] || { echo "ctx86: FAIL ($tu conditional jumps no cost event names)"; exit 1; }
# the node's whole programs, their // ct- lines kept: the validator
# (scripts/node-devnet/build-validator.sh KEEP_SRC), the validator over xe
# (STATE_FILES=xe) and the follower (scripts/node-follow/build.sh, its
# program caught from a stand-in compiler): every function a declared secret
# reaches proven at source and x86, as in the programs above; the
# validator's jumps no cost event names (each a violation) within their
# ratchet
if [ "${VAL:-1}" != 0 ]; then
  printf '#!/bin/sh\ncat > /dev/null\n' > "$out/notlc"; chmod +x "$out/notlc"
  cat > "$out/cap" <<'EOF'
#!/bin/sh
[ "$1" = build0 ] || exit 1
shift; f=
while [ $# -gt 0 ]; do case $1 in -o) shift 2 ;; *) f="$f $1"; shift ;; esac; done
for x in $f; do cat "$x"; printf '\n\034'; done > "$CAP"
exit 1
EOF
  chmod +x "$out/cap"
  KEEP_SRC="$out/val.tl" sh scripts/node-devnet/build-validator.sh "$out/notlc" "$out/val.bin" > "$out/vb.txt" 2>&1 || { echo "cttaint (validator): its program did not build: $(tail -n 1 "$out/vb.txt")"; exit 1; }
  KEEP_SRC="$out/vxe.tl" STATE_FILES=xe sh scripts/node-devnet/build-validator.sh "$out/notlc" "$out/vxe.bin" > "$out/vb.txt" 2>&1 || { echo "cttaint (validator_xe): its program did not build: $(tail -n 1 "$out/vb.txt")"; exit 1; }
  CAP="$out/fol.tl" sh scripts/node-follow/build.sh "$out/cap" "$out/fol.bin" > "$out/vb.txt" 2>&1 || :
  [ -s "$out/fol.tl" ] || { echo "cttaint (follower): its program was not caught: $(tail -n 1 "$out/vb.txt")"; exit 1; }
  wu=$(sed -n 's/^Ratchet: x86 unattributed jumps <= \([0-9]*\) in the validator.*/\1/p' "$root/docs/ARCHITECTURE.md")
  [ -n "$wu" ] || { echo "ctx86: FAIL (no 'Ratchet: x86 unattributed jumps <= N in the validator' line in docs/ARCHITECTURE.md)"; exit 1; }
  for b in val vxe fol; do
    echo "$out/$b.tl" > "$out/$b.list"
    "$out/ctx86" "$out/$b.list" > "$out/$b.txt" 2>&1
    rc=$?
    vu=$(tail -n 1 "$out/$b.txt" | sed -n 's/.* jumps, \([0-9]*\) unattributed.*/\1/p')
    nv=$(grep -c '^cttaint: ' "$out/$b.txt" || :)
    nj=$(grep -c 'no if, loop' "$out/$b.txt" || :)
    # a failure is only the unattributed jumps the ratchet allows
    if [ "$rc" != 0 ] && { [ "$nv" != 0 ] || [ "$nj" -gt "$wu" ] || [ -z "$vu" ]; }; then
      grep '^cttaint: \|^ctx86 .*: [a-z_0-9]*+' "$out/$b.txt" | head -n 20; tail -n 1 "$out/$b.txt"; echo "cttaint: FAIL (the $b program)"; exit 1
    fi
    [ -n "$vu" ] && [ "$vu" -le "$wu" ] || { echo "ctx86: FAIL ($b: $vu conditional jumps no cost event names > the ratchet's $wu)"; grep 'no if, loop' "$out/$b.txt" | head -20; exit 1; }
    tu=0
    tally "$out/$b.txt"
    echo "cttaint ($b): $(tail -n 1 "$out/$b.txt" | sed 's/^cttaint [^:]*: //')"
  done
fi
echo "ctx86: x86bad caught (4 planted); $nx programs' ct_ code branches only to the trap and loop exits, 0 unattributed jumps in the $n19 of crypto_ctx86.run"
echo "cttaint: cttbad caught (10 planted), ctsbad (5 planted), ctslot (5 planted); $nx programs ($n19 of crypto_ctx86.run, the node's validator, validator_xe and follower): $tn functions handle a secret, $ts proven constant time at source, $tx at x86, $((te + tr)) escapes (declassify + trusted + reset)"
# the ratchet (docs/ARCHITECTURE.md): the functions the declared secrets
# reach in these programs, every one proven at source and at x86
want=$(sed -n 's/^Ratchet: constant time >= \([0-9]*\) secret-handling functions.*/\1/p' "$root/docs/ARCHITECTURE.md")
[ -n "$want" ] || { echo "cttaint: FAIL (no 'Ratchet: constant time >= N' line in docs/ARCHITECTURE.md)"; exit 1; }
if [ "${VAL:-1}" != 0 ]; then
  [ "$tn" -ge "$want" ] || { echo "cttaint: FAIL ($tn functions handle a secret < the ratchet's $want: a declared secret was dropped?)"; exit 1; }
fi
[ "$ts" = "$tn" ] && [ "$tx" = "$tn" ] || { echo "cttaint: FAIL (not every secret-handling function proven)"; exit 1; }
echo "ctlint: all 10 rules fire on bad.tl ($(tail -n 1 "$here/bad.expected" | cut -d' ' -f2-) as expected); src-tl/crypto/*.tl clean (${sum#ctlint: })"
