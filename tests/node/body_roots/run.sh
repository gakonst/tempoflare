#!/bin/sh
# The validator's body checks (node/import.tl imp_body, which node/voter.tl
# vt_apply runs on every block a validator imports, a peer's or a stored
# one, before executing it) over crafted blocks: the validator
# (scripts/node-devnet/build-validator.sh) built with STATE_FILES=full, xe
# and disk3 catches up on tests/node/val_full's mixed devnet run
# (mix.txt.gz, its genesis, validator 4's test key and share) cut at one
# block, which craft.py rewrites:
#   block 423 (8 transactions): as it is (caught up), then the body changed
#   and the header kept (so the hash is the block's): one signature byte of
#   a transaction flipped, two transactions swapped, one appended again,
#   one dropped, all dropped; block 84 (none) with a transaction added: each
#   refused with tx_root (21);
#   a withdrawal in the body (the header's root the empty list's), no
#   withdrawals list at all: wd_root (22);
#   the header changed, the body kept (craft.py recomputes the hash): its
#   transactions root (21), its withdrawals root (22);
#   a withdrawal in the body and the root of its list in the header (blocks
#   423 and 84): wd_root (22), as tempo refuses any block with withdrawals
#   (crates/evm/src/block.rs apply_pre_execution_changes).
# Then the full build with a transactions root that cannot be computed
# (imp_list_root returns IfRes.Unavailable for a list of more than seven
# transactions, as a trie implementation that fails would): block 423 as it
# is must be refused (21), not imported without its root checked, while
# block 84 and every block before 423 still import.
# usage: tests/node/body_roots/run.sh <tlc>   (from the repository root; tlc:
#        a stdin build0 like seed/tlc, used as TL0C when TL0C is unset)
# env: BODY_BUILDS (default "full xe disk3"), KEEP=1 keeps the work dir.
# Needs python3. Prints one line per case and
# "body_roots cases=<n> pass=<p> fail=<f>"; exits 1 on any failure.
set -eu
TLC=$1
TL0C=${TL0C:-$TLC}
case $TL0C in /*) ;; *) TL0C=$PWD/$TL0C ;; esac
D=tests/node/val_full
B=tests/node/body_roots
OUT=$(mktemp -d)
trap '[ "${KEEP:-0}" = 1 ] && echo "work dir $OUT" || rm -rf "$OUT"' EXIT
gzip -dc $D/mix.txt.gz > "$OUT/mix.txt"
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
KEY=$(cat $D/signing.key.hex)
BUILDS=${BODY_BUILDS:-full xe disk3}
for b in $BUILDS; do
  STATE_FILES=$b sh scripts/node-devnet/build-validator.sh "$TL0C" "$OUT/val_$b" > /dev/null
done
case " $BUILDS " in *" disk3 "*)
  # disk3 starts from a datadir v2 imported from the same genesis (a
  # one-pair dump that rewrites a genesis slot with its own value, as
  # tests/node/state_disk3/split_smoke.sh makes it)
  sh scripts/harness/build-datadir.sh "$OUT/dt2" > /dev/null
  awk '/^B 1 /{exit} {print}' "$OUT/mix.txt" > "$OUT/g.lines"
  python3 -I - "$OUT/g.lines" "$OUT/one.bin" << 'EOF'
import struct, sys
l = [x for x in open(sys.argv[1]) if x.startswith("S ")][0].split()
h = lambda s: bytes.fromhex(s[2:] if s.startswith("0x") else s)
open(sys.argv[2], "wb").write(b"TEMPOSB\0" + struct.pack(">HH", 1, 0) + h(l[1]) + struct.pack(">Q", 1) + h(l[2]).rjust(32, b"\0") + h(l[3]).rjust(32, b"\0"))
EOF
  TL_V2_BUCKET=16 "$OUT/dt2" import "$OUT/a.v2" "$OUT/one.bin" < "$OUT/g.lines" > "$OUT/imp.out"
  ;;
esac
# the injected build: a copy of the tree whose imp_list_root returns
# IF_UNAVAILABLE for a list of more than seven transactions (block 423, the
# run's first with eight)
INJ=0
case " $BUILDS " in *" full "*)
  mkdir -p "$OUT/tree"
  cp -r src-tl scripts "$OUT/tree/"
  awk '/^[^/]*fn imp_list_root\(/ {f = 1}
    {print}
    f && $0 == "    let n = pool_l(lst);" {print "    if is_tx == 1 && n > 7 {"; print "        trie_root(out32);"; print "        return IfRes.Unavailable;"; print "    }"; f = 0}' \
    src-tl/node/import.tl > "$OUT/tree/src-tl/node/import.tl"
  if [ "$(grep -c 'return IfRes.Unavailable;' "$OUT/tree/src-tl/node/import.tl")" -gt "$(grep -c 'return IfRes.Unavailable;' src-tl/node/import.tl)" ]; then
    (cd "$OUT/tree" && STATE_FILES=full sh scripts/node-devnet/build-validator.sh "$TL0C" "$OUT/val_inj" > /dev/null)
    INJ=1
  else
    echo "injection: imp_list_root not found"; exit 1
  fi
  ;;
esac
cases=0; pass=0; fail=0
PORT=$((20000 + $$ % 20000))
# one case: build, block, craft.py case, expected (ok or a code)
one() { b=$1; n=$2; c=$3; want=$4
  cases=$((cases + 1))
  python3 -I $B/craft.py "$OUT/mix.txt" "$n" "$c" > "$OUT/case.txt" || { echo "$b $n $c: FAIL (craft.py)"; fail=$((fail + 1)); return; }
  set -- "$OUT/genesis.json" 0
  if [ "$b" = disk3 ]; then
    # a fresh copy of the datadir, and a journal (its block store anchors it)
    rm -rf "$OUT/c.v2" "$OUT/j3" "$OUT/j3".*
    cp -r "$OUT/a.v2" "$OUT/c.v2"
    awk -v f="F $OUT/c.v2" '/^B 1 /{print f} {print}' "$OUT/case.txt" > "$OUT/case3.txt"
    mv "$OUT/case3.txt" "$OUT/case.txt"
    set -- "$@" "$OUT/j3"
  fi
  TL_SPLITVAL=0 TL_V3_RT_MIB=64 timeout 300 "$OUT/val_$b" $PORT "$KEY" $D/signing.share "$@" < "$OUT/case.txt" > "$OUT/o" 2> "$OUT/e" || :
  h=$(awk -v n="$n" '$1 == "B" && $2 == n {print substr($3, 3)}' "$OUT/case.txt")
  got=$(grep -E '^node: (caught up to|catch-up failed at) ' "$OUT/o" | tr '\n' ' ' || :)
  r=FAIL
  if [ "$want" = ok ]; then
    if grep -q "^node: caught up to $n $h\$" "$OUT/o"; then r=ok; fi
  elif grep -q "^node: catch-up failed at $n code $want\$" "$OUT/o" && ! grep -q "^node: caught up to $n " "$OUT/o"; then
    r=ok
  fi
  if [ $r = ok ]; then pass=$((pass + 1)); else fail=$((fail + 1)); fi
  echo "$b $n $c: $r (want $want; $got)"
}
for b in $BUILDS; do
  one $b 423 base ok
  for c in tx_byte tx_swap tx_append tx_drop tx_empty hdr_tx; do one $b 423 $c 21; done
  one $b 84 tx_add 21
  for c in wd_add wd_missing hdr_wd wd_match; do one $b 423 $c 22; done
  one $b 84 wd_match 22
done
if [ $INJ = 1 ]; then
  one inj 422 base ok
  one inj 423 base 21
fi
echo "body_roots cases=$cases pass=$pass fail=$fail"
[ $fail = 0 ]
