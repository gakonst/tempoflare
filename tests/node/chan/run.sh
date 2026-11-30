#!/bin/sh
# TIP20ChannelReserve open boundary mutants (pc_chan.tl ch_open = tempo
# crates/precompiles/src/tip20_channel_reserve/mod.rs open: ChannelAlreadyExists
# when channel_states[id] has a deposit, system_transfer_from /
# channel_reserve_transfer InsufficientBalance when the payer's balance is
# below the deposit).
# usage: tests/node/chan/run.sh <tlc> [extra vector files...]   (repo root)
# Builds the import driver with pc_chan.tl's CH_CODEBUG = 1 (one
# "CO <block> <token> <payer> <state slot> <balance slot> <deposit> <balance>"
# line per open that reaches the existence check (balance: the payer's
# token balance at the open, after the fee and earlier transactions), "COR <block> <selector>" per
# reverted open), runs it over tests/node/vectors/presto_chopen_*.txt.gz,
# tests/node/chan/presto_chopen_multi.txt.gz (ten opens by one payer, fees
# paid by one sponsor, in one block) and the extra files, requires every unmutated file to import with gas and
# receipts matching and no reverted open, and for the first MAXC opens per
# file rewrites the block's prestate (S lines; added when the trace lacks
# the slot):
#   ex: the channel state slot with deposit 1 must revert ChannelAlreadyExists;
#   lo: the payer's prestate balance lowered so that the balance at the open
#       is deposit - 1 must revert InsufficientBalance;
#   eq: lowered so that it is exactly the deposit must not revert.
# lo/eq run only when the prestate carries the balance slot.
# Same env seams as check.sh. Prints one line per case and
# "chan cases=<n> pass=<p> fail=<f>"; exit 1 on any failure.
set -eu
TLC=$1; shift
S=src-tl
D=tests/node
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
MAXC=${MAXC:-3}
sed 's/^const CH_CODEBUG = 0;/const CH_CODEBUG = 1;/' $S/node/pc_chan.tl > "$OUT/pc_chan.tl"
grep -q '^const CH_CODEBUG = 1;' "$OUT/pc_chan.tl" || { echo "CH_CODEBUG const not found"; exit 1; }
PC_FILES=$(for f in $S/node/pc*.tl; do case $f in */pc_chan.tl) echo "$OUT/pc_chan.tl";; *) echo "$f";; esac; done | tr '\n' ' ')
export PC_FILES
. "$S/node/sources.sh" > /dev/null
case " $HOOKS " in *" $OUT/pc_chan.tl "*) ;; *) echo "pc_chan.tl not in the build"; exit 1;; esac
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
V="$S/node/vectors.tl"
SIG="$S/node/sighash.tl $S/node/authhash.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$OUT/import" > /dev/null
files=""
for gz in $D/vectors/presto_chopen_*.txt.gz $D/chan/presto_chopen_multi.txt.gz; do n=$(basename "$gz" .txt.gz); gzip -dc "$gz" > "$OUT/$n.txt"; files="$files $OUT/$n.txt"; done
for f in "$@"; do files="$files $f"; done
E_EXISTS=0ec0f149
E_BAL=832f98b5
cases=0; pass=0; fail=0
for f in $files; do
  n=$(basename "$f" .txt)
  "$OUT/import" < "$f" > "$OUT/base.log" 2>&1 || { echo "FAIL $n: import exited $?"; fail=$((fail+1)); continue; }
  sum=$(grep '^blocks=' "$OUT/base.log" | tr ' ' '\n' | grep -E '^(executed|gas_ok|receipts_ok)=' | tr '\n' ' ')
  nb=$(grep -c '^B ' "$f")
  if [ "$sum" != "executed=$nb gas_ok=$nb receipts_ok=$nb " ] || grep -q '^COR ' "$OUT/base.log"; then
    echo "FAIL $n base: $sum $(grep -m1 '^COR ' "$OUT/base.log" || true)"; fail=$((fail+1)); continue
  fi
  echo "$n: $(grep -c '^CO ' "$OUT/base.log") opens, $sum"
  chain=$(grep -m1 '^C ' "$f" || true)
  grep '^CO ' "$OUT/base.log" | head -n "$MAXC" > "$OUT/picks"
  i=0
  while read -r _ blk tok payer sslot bslot dep now; do
    i=$((i+1))
    awk -v b="$blk" '/^B /{s=($2==b)} s' "$f" > "$OUT/blk.txt"
    bal=$(grep -i -m1 "^S 0x$tok $bslot " "$OUT/blk.txt" | awk '{print $4}' || true)
    for mode in ex lo eq; do
      if [ $mode != ex ] && [ -z "$bal" ]; then echo "skip $n $blk open=$i $mode: no S line for the balance slot"; continue; fi
      case $mode in
        ex) a=0x4d50500000000000000000000000000000000000; k=$sslot; v=0000000000000000000000000000000000000001000000000000000000000000; want=$E_EXISTS;;
        lo) a=0x$tok; k=$bslot; v=$(python3 -c "print('%064x' % (int('$bal',16)-int('$now',16)+int('$dep',16)-1))"); want=$E_BAL;;
        eq) a=0x$tok; k=$bslot; v=$(python3 -c "print('%064x' % (int('$bal',16)-int('$now',16)+int('$dep',16)))"); want=none;;
      esac
      { if [ -n "$chain" ]; then echo "$chain"; fi
        awk -v a="$a" -v k="$k" -v v="$v" '
          $1=="S" && tolower($2)==a && $3==k { $4=v; done=1 }
          $1=="R" && !done { print "S " a " " k " " v; done=1 }
          { print }' "$OUT/blk.txt"; } > "$OUT/mut.txt"
      "$OUT/import" < "$OUT/mut.txt" > "$OUT/mut.log" 2>&1 || true
      cases=$((cases+1))
      # the i-th open of the block decides
      got=$(awk -v i="$i" '/^CO /{c++} /^COR /{if (c==i) {print $3; exit}}' "$OUT/mut.log")
      if [ $mode = eq ]; then
        if [ -z "$got" ]; then ok=1; else ok=0; fi
      else
        if [ "$got" = "$want" ]; then ok=1; else ok=0; fi
      fi
      if [ $ok = 1 ]; then pass=$((pass+1)); r=ok; else fail=$((fail+1)); r=FAIL; fi
      pb=none; if [ -n "$bal" ]; then pb=$(python3 -c "print(int('$bal',16))"); fi
      echo "$r $n $blk open=$i $mode payer=$payer token=$tok deposit=$(python3 -c "print(int('$dep',16))") prestate_balance=$pb balance_at_open=$(python3 -c "print(int('$now',16))") set=$(python3 -c "print(int('$v',16))"): want=$want got=${got:-none}"
    done
  done < "$OUT/picks"
done
echo "chan cases=$cases pass=$pass fail=$fail"
[ $fail = 0 ]
