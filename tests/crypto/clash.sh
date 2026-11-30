#!/bin/sh
# Global-name clash check for the crypto libraries. tl0 programs are
# concatenations with one global namespace, and build0 rejects duplicates, so
# a crypto global that another src-tl library also defines breaks every
# program linking both (bls12381_fp.tl's 'pl' vs node/codec.tl did).
# (1) every crypto library links together in one program; (2) no top-level
# var/const/fn/struct name of a crypto library is defined by any other
# library under src-tl/ (drivers, tests, programs with main and the node's
# crypto stubs and the bench-backend
# benchmark are skipped).  usage: tests/crypto/clash.sh [TLC]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tlc=${1:-$here/tlc.sh}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$root/src-tl"
# programs (ctlint, ctx86) and ctx86's pass over tl0c's tables (cttaint)
# excluded
libs=$(grep -L '^fn main()' crypto/*.tl | grep -vx 'crypto/cttaint.tl')
printf 'fn main() -> u64 {\n    return 0;\n}\n' > "$out/main.tl"
"$tlc" build0 rt.tl x86.tl x86dec.tl $libs "$out/main.tl" -o "$out/all" >/dev/null 2> "$out/err" || { cat "$out/err"; echo "clash: crypto libraries do not link together"; exit 1; }
names() { awk 'match($0,/^(var|const|fn|struct) +[A-Za-z_][A-Za-z0-9_]*/){s=substr($0,RSTART,RLENGTH); sub(/^(var|const|fn|struct) +/,"",s); print s}' "$@"; }
names $libs | sort -u > "$out/crypto"
bad=0
for f in $(find . -name '*.tl' -not -path './crypto/*' -not -path '*/drivers/*' -not -path '*/tests/*' -not -name 'crypto_stub*' -not -path './bench-backend*' | sort); do
  grep -q '^fn main()' "$f" && continue
  # xd_byte: x86dec.tl's byte source, defined once by each program that
  # links the decoder (tl0c/cost.tl over its code, crypto/jit_bound.tl over
  # a page copy)
  names "$f" | sort -u | comm -12 - "$out/crypto" | grep -vx 'xd_byte' > "$out/hit" || :
  if [ -s "$out/hit" ]; then
    case $f in ./rt.tl|./x86.tl) ;; *) sed "s|^|clash: ${f#./} also defines |" "$out/hit"; bad=1 ;; esac
  fi
done
[ $bad = 0 ] || exit 1
echo "clash: $(wc -l < "$out/crypto") crypto globals link together and collide with no other src-tl library"
