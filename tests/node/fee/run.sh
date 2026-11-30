#!/bin/sh
# Fee-payer balance check (handler.tl hd_fee_check = tempo
# crates/evm/src/handler/config.rs resolve_fee_context: FeeTokenNotTip20,
# FeeTokenNotUsdCurrency, InsufficientFeeTokenBalance when
# balance(fee_token, fee_payer) < ceil(gas_limit * max_fee_per_gas / 1e12)).
# usage: tests/node/fee/run.sh <tlc> [extra vector files...]   (repo root)
# Builds the import driver with handler.tl's HD_FCDEBUG = 1 (one
# "FC <block> <payer> <token> <balance> <slot> <type> <sponsored> <max_fee>" line per
# check), runs it over tests/node/vectors/*.txt.gz plus the extra files
# (e.g. ~/node-vectors/mw600.txt), and for the first fee check of up to
# MAXC blocks per file (one per tx type and sponsorship first, then any) cuts that block
# out and rewrites the payer's prestate balance slot (its S line) to
# max_fee and to max_fee - 1:
#   eq: balance == the sum of the payer's max_fee in that token over the
#       block must not be rejected as tx_invalid;
#   lo: balance == max_fee - 1 must be rejected (reject <n> executed
#       tx_invalid), or, from T13, resolve to another fallback token;
#   pz: the token's paused slot (12) set to 1 must be rejected
#       (FeeTokenPaused in collect_fee_pre_tx);
#   cur: the token's currency slot (4) set to "EUR" must be rejected
#       (FeeTokenNotUsdCurrency) or resolve to another token.
# pz/cur run only when the block's prestate carries that slot.
# Also requires every unmutated vector to import with no reject line.
# Same env seams as check.sh (CRYPTO_DIR, STORE_DIR, EXEC_DIR, ...).
# Prints one line per case and "fee cases=<n> pass=<p> fail=<f>"; exit 1 on
# any failure.
set -eu
TLC=$1; shift
S=src-tl
D=tests/node
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
MAXC=${MAXC:-6}
sed 's/^const HD_FCDEBUG = 0;/const HD_FCDEBUG = 1;/' $S/node/handler.tl > "$OUT/handler.tl"
grep -q '^const HD_FCDEBUG = 1;' "$OUT/handler.tl" || { echo "HD_FCDEBUG const not found"; exit 1; }
# sources.sh's handler list, with handler.tl replaced by the debug copy.
HF=$(unset HANDLER_FILES; . "$S/node/sources.sh" > /dev/null; echo $HANDLER_FILES)
export HANDLER_FILES=$(echo " $HF " | sed "s| $S/node/handler.tl | $OUT/handler.tl |")
. "$S/node/sources.sh" > /dev/null
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
V="$S/node/vectors.tl"
SIG="$S/node/sighash.tl $S/node/authhash.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$OUT/import" > /dev/null
files=""
for gz in $D/vectors/*.txt.gz; do n=$(basename "$gz" .txt.gz); gzip -dc "$gz" > "$OUT/$n.txt"; files="$files $OUT/$n.txt"; done
for f in "$@"; do files="$files $f"; done
cases=0; pass=0; fail=0
Z=0000000000000000000000000000000000000000000000000000000000000000
ONE=0000000000000000000000000000000000000000000000000000000000000001
P4=0000000000000000000000000000000000000000000000000000000000000004
P12=000000000000000000000000000000000000000000000000000000000000000c
EUR=4555520000000000000000000000000000000000000000000000000000000006
for f in $files; do
  n=$(basename "$f" .txt)
  "$OUT/import" < "$f" > "$OUT/base.log" 2>&1 || { echo "$n: import exited $?"; fail=$((fail+1)); continue; }
  if grep -q '^reject ' "$OUT/base.log"; then echo "$n: base rejects:"; grep '^reject ' "$OUT/base.log" | head -3; fail=$((fail+1)); fi
  echo "$n: $(grep -c '^FC ' "$OUT/base.log" || true) fee checks, $(grep '^blocks=' "$OUT/base.log" | tr ' ' '\n' | grep -E '^(blocks|executed|matched|gas_ok|receipts_ok)=' | tr '\n' ' ')"
  awk -v maxc="$MAXC" '
    /^LCB$/ { s = 1 } /^LCE$/ { s = 0; next } s { next }
    /^FC / { if (!($2 in seen)) { seen[$2]=1; nb++; L[nb]=$0 } }
    END {
      k=0
      for (i=1;i<=nb;i++) { split(L[i],a," "); key=a[7] "/" a[8]; if (!(key in got) && k<maxc) { got[key]=1; pick[i]=1; k++ } }
      for (i=1;i<=nb && k<maxc;i++) if (!(i in pick)) { pick[i]=1; k++ }
      for (i=1;i<=nb;i++) if (i in pick) print L[i]
    }' "$OUT/base.log" > "$OUT/picks"
  chain=$(grep -m1 '^C ' "$f" || true)
  while read -r _ blk payer tok bal slot ty sp maxf; do
    awk -v b="$blk" '/^B /{s=($2==b)} s' "$f" > "$OUT/blk.txt"
    line=$(grep -i -m1 "^S 0x$tok $slot " "$OUT/blk.txt" || true)
    if [ -z "$line" ]; then echo "skip $n $blk: no S line for $tok $slot"; continue; fi
    sv=$(echo "$line" | awk '{print $4}')
    if [ "$sv" != "$bal" ]; then echo "skip $n $blk: S value $sv != FC balance $bal"; continue; fi
    lo=$(python3 -c "print('%064x' % max(int('$maxf',16)-1,0))")
    # eq covers every fee this payer pays in the block in this token (a
    # sponsor can pay for several of its transactions)
    eqv=$(awk -v b="$blk" -v p="$payer" -v t="$tok" '/^LCB$/{s=1} /^LCE$/{s=0; next} !s && $1=="FC" && $2==b && $3==p && $4==t {print $9}' "$OUT/base.log" |
      python3 -c "import sys; print('%064x' % sum(int(l,16) for l in sys.stdin if l.strip()))")
    for mode in eq lo pz cur; do
      if [ $mode != eq ] && [ "$maxf" = "$Z" ]; then continue; fi
      k=$slot; v=$bal
      case $mode in
        eq) v=$eqv;;
        lo) v=$lo;;
        pz) k=$P12; v=$ONE;;
        cur) k=$P4; v=$EUR;;
      esac
      if [ $mode = pz ] || [ $mode = cur ]; then
        grep -qi "^S 0x$tok $k " "$OUT/blk.txt" || { echo "skip $n $blk $mode: no S line for slot $k"; continue; }
      fi
      { if [ -n "$chain" ]; then echo "$chain"; fi; awk -v t="0x$tok" -v k="$k" -v v="$v" '$1=="S" && tolower($2)==t && $3==k {$4=v} {print}' "$OUT/blk.txt"; } > "$OUT/mut.txt"
      "$OUT/import" < "$OUT/mut.txt" > "$OUT/mut.log" 2>&1 || true
      cases=$((cases+1))
      rej=$(grep -m1 "^reject $blk " "$OUT/mut.log" || true)
      ftok=$(grep -m1 '^FC ' "$OUT/mut.log" | awk '{print $4}' || true)
      ok=0
      if [ $mode = eq ]; then
        case "$rej" in *tx_invalid*) why="rejected: $rej";; *) ok=1; why="not rejected as tx_invalid";; esac
      else
        case "$rej" in
          *tx_invalid*) ok=1; why="$rej";;
          *) if [ -n "$ftok" ] && [ "$ftok" != "$tok" ]; then ok=1; why="fallback token $ftok"; else why="not rejected"; fi;;
        esac
      fi
      if [ $ok = 1 ]; then pass=$((pass+1)); r=ok; else fail=$((fail+1)); r=FAIL; fi
      if [ $mode = eq ] || [ $mode = lo ]; then what="balance=$(python3 -c "print(int('$v',16))")"; elif [ $mode = pz ]; then what="paused=1"; else what="currency=EUR"; fi
      echo "$r $n $blk type=$ty sponsored=$sp $mode payer=$payer token=$tok max_fee=$(python3 -c "print(int('$maxf',16))") $what: $why"
    done
  done < "$OUT/picks"
done
echo "fee cases=$cases pass=$pass fail=$fail"
[ $fail = 0 ]
