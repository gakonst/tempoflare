#!/bin/sh
# TL_PX_SCHED (exec/par_ahead.tl, node/import.tl imp_px_sched): conflict
# groups decide which TL_PARX worker runs each transaction. The schedule may
# change how many records the committer reruns, never a root.
# usage: tests/node/par/sched.sh <tlc>   (from the repository root; tlc: a
#        stdin build0 like seed/tlc, used as TL0C when TL0C is unset)
#  1. the mixed devnet run (tests/node/val_full/mix.txt.gz) as a Y file,
#     TL_PARX=2 and 3 (unplaced), windows of 16 blocks, the committer
#     waiting for each record and not, with TL_PX_SCHED=1 (groups), 0
#     (owners by sender, as before) and 2 (groups spread round robin over
#     the workers, the worst placement): blk lines identical to the
#     sequential Y import, all_ok=1201; with the committer waiting every
#     transaction grouped (parx_sched=728) with 1 and 2, none with 0 (not
#     waiting, a loaded host's committer may pass every worker).
#  2. an adversarial chain (scripts/node-replay/synth.sh: every transaction
#     on an expiring nonce, so all of a block's transactions share the
#     nonce ring's pointer, paid to one merchant): sequential and
#     TL_PARX=3 with TL_PX_SCHED=0, 1, 2 give the same blk lines and
#     all_ok; the workers guess the pointer (TL_PAR_XPTR), so with 1 the
#     ring is no group (each transaction stays with its sender: parx_smax
#     under a tenth of the largest block) and the committer reruns no
#     record (TL_PARX_WAIT=1).
#  3. a mint/burn-heavy chain (synth.sh: 8 issuers, calls 30% transfers,
#     35% mints, 35% burns of pathUSD, the default envelopes: the issuers'
#     fees by the T13 fallback, some on expiring nonces): sequential and
#     TL_PARX=3 with TL_PX_SCHED=1 and 0 give the same blk lines and all_ok;
#     with 1 the total supply and the issuers' fee balances (delta windows)
#     no longer join the mints and burns into one group (parx_smax under a
#     third of the largest block's transactions) and the committer reruns
#     fewer records than with 0 (TL_PARX_WAIT=1).
#  4. canaries: TL_PAR_CANARY=1 (records replayed unchecked) with
#     TL_PX_SCHED=1 on the mixed run and with TL_PX_SCHED=2 on the
#     adversarial chain must break the chain, so the read checks, not the
#     schedule, keep the import right.
# Exits 1 on any failure.
set -eu
TLC=$1
export TL0C="${TL0C:-$TLC}"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
STATE_FILES=full CANARIES=1 sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$OUT/nf" > /dev/null
fail=0
blk() { grep '^blk ' "$1" | sed 's/ us=.*//'; }
sum() { grep -o "$1=[0-9]*" "$2" | tail -n 1 | cut -d= -f2; }
gzip -dc tests/node/val_full/mix.txt.gz > "$OUT/mix.txt"
awk '/^B [1-9]/ { exit } { print }' "$OUT/mix.txt" > "$OUT/gen.txt"
awk 'f && /^R / { print substr($2, 3) } /^B [1-9]/ { f = 1 }' "$OUT/mix.txt" | perl -ne 'chomp; print pack("H*", $_)' > "$OUT/mix.rlp"
{ cat "$OUT/gen.txt"; echo "Y $OUT/mix.rlp"; } > "$OUT/y.txt"
"$OUT/nf" < "$OUT/y.txt" > "$OUT/yseq" 2> /dev/null
blk "$OUT/yseq" > "$OUT/yseq.blk"
[ "$(sum all_ok "$OUT/yseq")" = 1201 ] || { echo "Y seq: all_ok is not 1201"; fail=1; }
for s in 1 0 2; do
  for p in 2 3; do
    for wt in 1 0; do
      TL_PARX=$p TL_PARX_WIN=16 TL_PARX_WAIT=$wt TL_PARX_PIN=0 TL_PX_SCHED=$s "$OUT/nf" < "$OUT/y.txt" > "$OUT/x" 2> /dev/null
      ok=$(sum all_ok "$OUT/x"); sc=$(sum parx_sched "$OUT/x")
      echo "mix sched=$s parx$p wait=$wt: all_ok=$ok parx_rep=$(sum parx_rep "$OUT/x") parx_inv=$(sum parx_inv "$OUT/x") parx_sched=$sc parx_sgrp=$(sum parx_sgrp "$OUT/x") parx_smax=$(sum parx_smax "$OUT/x")"
      blk "$OUT/x" | cmp -s "$OUT/yseq.blk" - || { echo "mix sched=$s parx$p wait=$wt: blk lines differ from sequential"; fail=1; }
      [ "$ok" = 1201 ] || { echo "mix sched=$s parx$p wait=$wt: all_ok is not 1201"; fail=1; }
      if [ $s = 0 ]; then [ "${sc:-0}" = 0 ] || { echo "mix sched=0: parx_sched=$sc"; fail=1; }
      elif [ $wt = 1 ]; then [ "${sc:-0}" = 728 ] || { echo "mix sched=$s wait=1: parx_sched=$sc, not 728"; fail=1; }; fi
    done
  done
done
TL_PARX=2 TL_PARX_WIN=64 TL_PARX_WAIT=1 TL_PARX_PIN=0 TL_PX_SCHED=1 TL_PAR_CANARY=1 "$OUT/nf" < "$OUT/y.txt" > "$OUT/xcan" 2> /dev/null || true
c=$(sum all_ok "$OUT/xcan")
if [ "${c:-0}" -lt 1201 ]; then echo "mix canary (sched=1): caught (all_ok=$c)"; else echo "mix canary (sched=1): NOT caught"; fail=1; fi
# the adversarial chain
BLOCKS=3 TXS=1500 ACCOUNTS=2048 MERCHANTS=1 HOT=100 HOTSEND=0 MIX="0 0 0 0 100 0" CALLS="100 0 0 0" CHECK=0 NF="$OUT/nf" \
  sh scripts/node-replay/synth.sh "$OUT/adv" > "$OUT/synth.log" 2>&1 || { echo "adversarial chain: synth failed: $(tail -2 "$OUT/synth.log")"; exit 1; }
N=$(sed -n 's/.* blocks=\([0-9]*\) .*/\1/p' "$OUT/adv/stats.txt")
mx=$(sed -n 's/.* max_txs=\([0-9]*\) .*/\1/p' "$OUT/adv/stats.txt")
adv() { # adv <out> [env...]
  o=$1; shift
  { cat "$OUT/adv/base.txt"; echo "Q 1000000000 1"; echo "U $OUT/adv/genesis.snap 4"; echo "Y $OUT/adv/chain.rlp 0 $N"; } | env "$@" "$OUT/nf" > "$o" 2> /dev/null || true
}
adv "$OUT/aseq" TL_PARX=0
blk "$OUT/aseq" > "$OUT/aseq.blk"
[ "$(sum all_ok "$OUT/aseq")" = "$N" ] || { echo "adversarial seq: all_ok is not $N"; fail=1; }
inv0=0; inv1=0; inv2=0
for s in 0 1 2; do
  adv "$OUT/a$s" TL_PARX=3 TL_PARX_PIN=0 TL_PARX_WAIT=1 TL_PX_SCHED=$s
  ok=$(sum all_ok "$OUT/a$s"); iv=$(sum parx_inv "$OUT/a$s")
  case $s in 0) inv0=${iv:-0};; 1) inv1=${iv:-0};; 2) inv2=${iv:-0};; esac
  echo "adversarial sched=$s: all_ok=$ok/$N parx_rep=$(sum parx_rep "$OUT/a$s") parx_inv=$iv parx_sgrp=$(sum parx_sgrp "$OUT/a$s") parx_smax=$(sum parx_smax "$OUT/a$s") max_txs=$mx"
  blk "$OUT/a$s" | cmp -s "$OUT/aseq.blk" - || { echo "adversarial sched=$s: blk lines differ from sequential"; fail=1; }
  [ "$ok" = "$N" ] || { echo "adversarial sched=$s: all_ok is not $N"; fail=1; }
done
[ $((10 * $(sum parx_smax "$OUT/a1"))) -lt "$mx" ] || { echo "adversarial: the ring is a group (parx_smax $(sum parx_smax "$OUT/a1"), max_txs $mx)"; fail=1; }
[ "$inv1" = 0 ] || { echo "adversarial: records refused (parx_inv sched=1 $inv1, 0 $inv0, 2 $inv2)"; fail=1; }
# the mint/burn chain
BLOCKS=3 TXS=1500 ACCOUNTS=8192 MERCHANTS=64 HOT=20 HOTSEND=0 CALLS="30 0 35 35" CHECK=0 NF="$OUT/nf" \
  sh scripts/node-replay/synth.sh "$OUT/mb" > "$OUT/synth-mb.log" 2>&1 || { echo "mint/burn chain: synth failed: $(tail -2 "$OUT/synth-mb.log")"; exit 1; }
MN=$(sed -n 's/.* blocks=\([0-9]*\) .*/\1/p' "$OUT/mb/stats.txt")
mmx=$(sed -n 's/.* max_txs=\([0-9]*\) .*/\1/p' "$OUT/mb/stats.txt")
mb() { # mb <out> [env...]
  o=$1; shift
  { cat "$OUT/mb/base.txt"; echo "Q 1000000000 1"; echo "U $OUT/mb/genesis.snap 4"; echo "Y $OUT/mb/chain.rlp 0 $MN"; } | env "$@" "$OUT/nf" > "$o" 2> /dev/null || true
}
mb "$OUT/mseq" TL_PARX=0
blk "$OUT/mseq" > "$OUT/mseq.blk"
[ "$(sum all_ok "$OUT/mseq")" = "$MN" ] || { echo "mint/burn seq: all_ok is not $MN"; fail=1; }
for s in 1 0; do
  mb "$OUT/m$s" TL_PARX=3 TL_PARX_PIN=0 TL_PARX_WAIT=1 TL_PX_SCHED=$s
  echo "mint/burn sched=$s: all_ok=$(sum all_ok "$OUT/m$s")/$MN parx_rep=$(sum parx_rep "$OUT/m$s") parx_inv=$(sum parx_inv "$OUT/m$s") parx_sgrp=$(sum parx_sgrp "$OUT/m$s") parx_smax=$(sum parx_smax "$OUT/m$s") max_txs=$mmx"
  blk "$OUT/m$s" | cmp -s "$OUT/mseq.blk" - || { echo "mint/burn sched=$s: blk lines differ from sequential"; fail=1; }
  [ "$(sum all_ok "$OUT/m$s")" = "$MN" ] || { echo "mint/burn sched=$s: all_ok is not $MN"; fail=1; }
done
[ $((3 * $(sum parx_smax "$OUT/m1"))) -lt "$mmx" ] || { echo "mint/burn: a group holds a third of a block or more (parx_smax $(sum parx_smax "$OUT/m1"), max_txs $mmx)"; fail=1; }
[ "$(sum parx_inv "$OUT/m1")" -lt "$(sum parx_inv "$OUT/m0")" ] || { echo "mint/burn: grouping did not cut reruns"; fail=1; }
adv "$OUT/acan" TL_PARX=3 TL_PARX_PIN=0 TL_PARX_WAIT=1 TL_PX_SCHED=2 TL_PAR_CANARY=1
c=$(sum all_ok "$OUT/acan")
if [ "${c:-0}" -lt "$N" ]; then echo "adversarial canary (sched=2): caught (all_ok=$c)"; else echo "adversarial canary (sched=2): NOT caught"; fail=1; fi
[ $fail = 0 ] && echo "par sched: ok"
exit $fail
