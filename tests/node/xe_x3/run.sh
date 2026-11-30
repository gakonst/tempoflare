#!/bin/sh
# TL_XE=3 (src-tl/xe/xe_x3.tl, docs/engine/xe_x3.md): the xe pipeline's
# leader runs each block's leading hot segment on the xe kernel over the
# selection's XR records, writes its final values into the node state and
# executes the rest (the general segment) through the pipeline's seam; the
# kernel's arenas stay a cache of the node state across blocks. The offline
# builder (scripts/node-build/bench.sh XE_PIPE=1 XE=3: a STATE_FILES=xe
# build proposing through src-tl/xe/xe_pipe.tl) builds each input three
# ways: TL_XE unset; TL_XE=3 with TL_XE3_ARRIVAL=1 (arrival order, the hot
# segment the leading run), whose chain (the funding lines, then B <n>
# <hash> and R <block RLP> per block: a block hash covers its state,
# receipts and transactions roots, bloom and gas) must be byte for byte
# TL_XE unset's; and TL_XE=3 (every hot transaction first, x3_order), whose
# chain the full validator must import with every root checked ("RESULT
# check all_ok=1", on the T15 genesis too: the validator runs the genesis's
# fork lines, as the builder does) and which must equal TL_XE unset's where
# every transaction runs hot; the
# kernel must have run (x3_hot > 0), and on the mixes the reordered blocks
# must run more of them hot than arrival order.
# Inputs (val_full's genesis unless named; 150 transactions a block):
#   txg    TXG=1, txgen's tip20 preset: every transaction hot (x3_gen=0)
#   mix    MIX "1 1 1 1 30 1": EIP-1559, protocol-nonce, 2D-nonce, fresh,
#          expiring (the fee token left to the call's) and fee-token
#          transfers among the same accounts, hot and general interleaved
#          in arrival order, so general transactions write the accounts
#          later hot segments read (x3_inv > 0: cells refreshed) and, in
#          arrival order, advance the nonce ring the kernel caches
#          (x3_ring > 0); some fail and are retried, so blocks are executed
#          more than once
#   memo   TXG=1 ZMIX "0 1 0 0": every call transferWithMemo
#   decoy  txg with NB_DECOY=3 (a decoy proposal on the same parent in
#          another view before every third block, never finalized): the
#          cache is dropped and filled again (x3_drop > 0)
#   cut    txg with a block gas limit of 2,000,000: the block ends inside
#          the hot segment (x3_cut > 0), the rest back to the queue
#   t15    TXG=1 ZMIX "45 55 0 0" on val_full's genesis with T14 and T15 at
#          time 0 (the scoreboard devnet's forks)
#   t15mix mix on that genesis
#   cap    mix with xe's account cap lowered (TL_XE_ACCTS=1024: xe_idx.tl's
#          table and the reverse map sized from it)
#   noacct txg with its senders and recipients holding only TIP-20 storage
#          (no account record: TL_NB_NOACCT=1, as txgen's bloat-dump holders)
#   evt, evf, evm  tests/node/xe_m1's rings that have come round
#          (drivers/node_build.tl TL_NB_RING: a wrapped ring of 3,000,000
#          slots, the cache filling the slots each block reaches;
#          evictions, the pointer's wrap, hashes in two slots; evf with a
#          live slot the kernel refuses, evm the mix)
#   rpl    evt with NB_DECOY=3 and replays (bench.sh REPLAY "40 900":
#          every 40th transaction again 900 lines, some 6 blocks, later
#          with its v byte rewritten: the same replay hash): each replay is
#          invalid on both paths; after a drop its hash is in the node's
#          seen table and not the cache's, so x3_ring_need must read it
#          and refuse it (x3_why 56 > 0)
#   r3, r3mix  txg and mix on a builder whose state roots go through r3
#          (FULL_R3=1, store/state_r3.tl, on with TL_FULL_R3=1; TL_XE3_R3E_N=7: the hot
#          segment's writes stream to r3 every 7 writes, xe_x3.tl
#          x3_r3_tick), every root checked by the validator's mpt_mem roots
#          (VR3=0), and its chains compared as above
# On every input the ring and seen fills read at most what the blocks'
# candidates can reach (x3_rfill_n <= 3 a transaction the kernel ran or
# refused, or that was not hot: x3_hot plus x3_why's counts, plus 2 a ring
# slot the general segment wrote): no fill of the whole ring.
# TL_XE=4 (src-tl/xe/xe_x4.tl, docs/engine/xe_shard_exec.md: the hot
# segment's receipts, bloom and receipts root built by a forked sealer, not
# the leader) on every input: its chain byte for byte TL_XE=3's, in both
# orders (so the validator's import of TL_XE=3's chain covers it), the
# sealer's transactions root equal to the seal's (TL_XE4_TXR=1: the run
# halts otherwise), the sealer used (x4_blk > 0), and on txg and mix the
# canary TL_XE4_CANARY=1 (the sealer's first hot receipt one gas higher)
# changes the chain; where no cache drop happens the ring is loaded once and
# exact (x4_cov > 0, x3_rfill_n 0), and on evf TL_XE4_CANARY=2 (coverage
# claimed without the load) changes the chain; on mix, the same with the sealer 3 ms late on every
# request (TL_XE4_LAG=3000: a block's FIN post reaches it before its HOT
# is read), in both orders.
# Canaries, each must change the mix chain in both orders: TL_XE3_CANARY=1
# (the general segment's refresh skipped) and TL_XE_CANARY=1 (one balance
# the kernel writes one higher); and rpl's in both orders: TL_XE3_CANARY=2
# (the candidates' seen entries not read: a replay runs hot).
# usage: tests/node/xe_x3/run.sh <tlc>   (from the repository root; tlc a
#        stdin build0 like seed/tlc, used as TL0C when TL0C is unset)
# env: W (a work dir to keep; default temporary), X3_ONLY (the inputs to run,
#      default all, in the order above)
set -eu
TLC=$1
TL0C=${TL0C:-$TLC}
export TL0C
if [ -n "${W:-}" ]; then mkdir -p "$W"; else W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; fi
fail=0
f() { echo "xe_x3: $*"; fail=1; }
kv() { echo "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -1; }
gzip -dc tests/node/val_full/genesis.json.gz | jq '.config.t14Time = 0 | .config.t15Time = 0' > "$W/genesis-t15.json"
for inp in ${X3_ONLY:-txg mix memo decoy cut t15 t15mix cap noacct evt evf evm rpl r3 r3mix}; do
  acc=800; per=2; txg=1; mix=1; zmix=; decoy=0; gl=4000000000; ring=0; live=0; noacct=0; accts=; bms=500; feed=0; rpl=; r3=0
  gen=tests/node/val_full/genesis.json.gz; check=1
  case $inp in
    txg) ;;
    mix) acc=600; per=3; txg=0; mix="1 1 1 1 30 1" ;;
    memo) zmix="0 1 0 0" ;;
    decoy) decoy=3 ;;
    cut) gl=2000000 ;;
    t15) zmix="45 55 0 0"; gen=$W/genesis-t15.json ;;
    t15mix) acc=600; per=3; txg=0; mix="1 1 1 1 30 1"; gen=$W/genesis-t15.json ;;
    noacct) noacct=1 ;;
    cap) acc=600; per=3; txg=0; mix="1 1 1 1 30 1"; accts=1024 ;;
    evt) acc=2000; per=4; ring=7000; bms=2000; feed=1500 ;;
    evf) acc=2000; per=4; ring=7000; live=1001; bms=2000; feed=1500 ;;
    evm) acc=2000; per=4; txg=0; mix="1 1 1 1 4 1"; ring=4000; bms=2000; feed=1500 ;;
    rpl) acc=2000; per=4; ring=7000; bms=2000; feed=1500; decoy=3; rpl="40 900" ;;
    r3) r3=1 ;;
    r3mix) acc=600; per=3; txg=0; mix="1 1 1 1 30 1"; r3=1 ;;
    *) f "unknown input $inp"; continue ;;
  esac
  export NB_MAXTX=150 NB_DECOY=$decoy TL_NB_RING=$ring TL_NB_RING_LIVE=$live TL_NB_NOACCT=$noacct
  if [ -n "$accts" ]; then export TL_XE_ACCTS=$accts; else unset TL_XE_ACCTS; fi
  # r3: the builder linked with r3's roots (its own binary: bench.sh's
  # -r3), the validator on its mpt_mem roots
  sfx=; fr3=0; vr3=
  if [ $r3 = 1 ]; then sfx=-r3; fr3=1; vr3=0; export TL_FULL_R3=1 TL_XE3_R3E_N=7; else unset TL_FULL_R3 TL_XE3_R3E_N; fi
  out=$(W=$W REPLAY="$rpl" ACCOUNTS=$acc PER=$per TXG=$txg MIX="$mix" ZMIX="$zmix" GAS_LIMIT=$gl BMS=$bms FEED=$feed RCW=0 SIGNERS=4 VALID=25 \
    GENESIS=$gen XE_PIPE=1 XE=3 CHECK=$check FULL_R3=$fr3 VR3=$vr3 CANARIES=1 TLC=tests/crypto/tlc.sh sh scripts/node-build/bench.sh 2>&1) || { f "$inp: bench failed: $(echo "$out" | tail -3)"; continue; }
  r=$(echo "$out" | grep '^RESULT blocks=' | head -1)
  [ $r3 = 0 ] || grep -q '^state_full: r3 roots' "$W/out" || f "$inp: the builder's roots did not go through r3"
  if [ $check = 1 ]; then echo "$out" | grep -q '^RESULT check all_ok=1 .* checker_r3=0$' || f "$inp: the validator (mpt_mem roots, checker_r3=0) did not import the TL_XE=3 chain: $(echo "$out" | grep '^RESULT check')"; fi
  echo "xe_x3: $inp: $(echo "$out" | grep '^RESULT check') x3_hot=$(kv x3_hot "$r") x3_gen=$(kv x3_gen "$r") x3_fill=$(kv x3_fill "$r") x3_inv=$(kv x3_inv "$r") x3_ring=$(kv x3_ring "$r") x3_drop=$(kv x3_drop "$r") x3_cut=$(kv x3_cut "$r") x3_rev=$(kv x3_rev "$r") ns/tx: fill=$(kv x3_fill_ns "$r") kernel=$(kv x3_k_ns "$r") emit=$(kv x3_emit_ns "$r") rest_us/block=$(kv x3_rest_us "$r") x3_why=$(kv x3_why "$r")"
  [ "$(kv all_built "$r")" = 1 ] && [ "$(kv left "$r")" = 0 ] || f "$inp: not every block built: $r"
  ht=$(kv x3_hot "$r"); [ -n "$ht" ] && [ "$ht" -gt 0 ] || f "$inp: the kernel ran no transaction"
  # the ring and seen fills read only what the blocks reach (x3_ring_need:
  # per candidate its ring slot, that slot's hash's seen entry and its own;
  # x3_ring_sync: per general ring slot the slot and its hash's entry)
  rf=$(kv x3_rfill_us "$r"); rn=$(kv x3_rfill_n "$r")
  if [ -z "$rf" ] || [ -z "$rn" ]; then f "$inp: no x3_rfill_us or x3_rfill_n: $r"; else
    nw=$(kv x3_why "$r" | tr ',' '\n' | awk -F: '{ n += $2 } END { print n + 0 }')
    lim=$(( 3 * ($(kv x3_hot "$r") + nw) + 2 * $(kv x3_ring "$r") ))
    echo "xe_x3: $inp: x3_rfill_us=$rf x3_rfill_n=$rn (at most $lim) x3_once_us=$(kv x3_once_us "$r") xpp_xns=$(kv xpp_xns "$r") xpp_xs_max=$(kv xpp_xs_max "$r")"
    [ "$rn" -le "$lim" ] || f "$inp: the ring and seen fills read $rn values, more than the blocks reach ($lim)"
  fi
  case $inp in
    txg|memo|t15|noacct|r3) [ "$(kv x3_gen "$r")" = 0 ] || f "$inp: x3_gen=$(kv x3_gen "$r"), every transaction should be hot" ;;
    mix|t15mix|cap|r3mix) v=$(kv x3_inv "$r"); [ -n "$v" ] && [ "$v" -gt 0 ] || f "$inp: x3_inv=$v (want > 0)" ;;
    decoy) v=$(kv x3_drop "$r"); [ -n "$v" ] && [ "$v" -gt 0 ] || f "$inp: x3_drop=$v (want > 0)" ;;
    cut) v=$(kv x3_cut "$r"); [ -n "$v" ] && [ "$v" -gt 0 ] || f "$inp: x3_cut=$v (want > 0)" ;;
    rpl) v=$(kv x3_why "$r" | tr ',' '\n' | sed -n 's/^56://p'); [ -n "$v" ] && [ "$v" -gt 0 ] || f "$inp: no replay refused (x3_why=$(kv x3_why "$r"))"
         v=$(kv x3_drop "$r"); [ -n "$v" ] && [ "$v" -gt 0 ] || f "$inp: x3_drop=$v (want > 0)" ;;
  esac
  nb=$(ls -td "$W"/bin-*/ | head -1)nb-xe-xepipe$sfx
  in=$(echo "$out" | sed -n 's/^bench: input //p' | tail -1)
  [ -s "$in" ] || { f "$inp: no input"; continue; }
  "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.a" || f "$inp: TL_XE unset chain run failed"
  TL_XE=3 TL_XE3_ARRIVAL=1 "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.b" || f "$inp: TL_XE=3 arrival-order chain run failed"
  TL_XE=3 "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.p" || f "$inp: TL_XE=3 chain run failed"
  [ -s "$W/$inp.a" ] || f "$inp: empty chain"
  if cmp -s "$W/$inp.a" "$W/$inp.b"; then echo "xe_x3: $inp: arrival order: chains identical ($(grep -c '^B ' "$W/$inp.a") blocks)"; else f "$inp: the TL_XE=3 TL_XE3_ARRIVAL=1 chain differs: $(cmp "$W/$inp.a" "$W/$inp.b" 2>&1 | head -1)"; fi
  if [ "$(kv x3_gen "$r")" = 0 ]; then
    cmp -s "$W/$inp.a" "$W/$inp.p" && echo "xe_x3: $inp: every transaction hot: chains identical" || f "$inp: every transaction hot, yet the TL_XE=3 chain differs"
  fi
  # TL_XE=4: the sealer's receipts; the chain is TL_XE=3's in both orders
  TL_XE=4 TL_XE4_TXR=1 "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" > "$W/$inp.q4" 2> /dev/null || f "$inp: TL_XE=4 chain run failed"
  grep '^[ASBR] ' "$W/$inp.q4" > "$W/$inp.q" || :
  x4b=$(grep '^RESULT blocks=' "$W/$inp.q4" | head -1 | tr ' ' '\n' | sed -n 's/^x4_blk=//p')
  if cmp -s "$W/$inp.p" "$W/$inp.q"; then echo "xe_x3: $inp: TL_XE=4: chain identical to TL_XE=3's (x4_blk=$x4b)"; else f "$inp: the TL_XE=4 chain differs from TL_XE=3's: $(cmp "$W/$inp.p" "$W/$inp.q" 2>&1 | head -1)"; fi
  [ -n "$x4b" ] && [ "$x4b" -gt 0 ] || f "$inp: TL_XE=4: the sealer sealed no block (x4_blk=$x4b)"
  # the ring loaded once and exact: no fill read where no cache drop happened
  x4r=$(grep '^RESULT blocks=' "$W/$inp.q4" | head -1)
  if [ "$decoy" = 0 ]; then
    [ "$(kv x4_cov "$x4r")" -gt 0 ] && [ "$(kv x3_rfill_n "$x4r")" = 0 ] && echo "xe_x3: $inp: TL_XE=4: ring covered (x4_cov=$(kv x4_cov "$x4r") x4_load_us=$(kv x4_load_us "$x4r"), no fill read)" || f "$inp: TL_XE=4: ring not covered (x4_cov=$(kv x4_cov "$x4r") x3_rfill_n=$(kv x3_rfill_n "$x4r"))"
  fi
  TL_XE=4 TL_XE4_TXR=1 TL_XE3_ARRIVAL=1 "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.qb" || f "$inp: TL_XE=4 arrival-order chain run failed"
  cmp -s "$W/$inp.b" "$W/$inp.qb" && echo "xe_x3: $inp: TL_XE=4 arrival order: chain identical" || f "$inp: the TL_XE=4 arrival-order chain differs"
  case $inp in
    txg|mix)
      TL_XE=4 TL_XE4_CANARY=1 "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.qc" || :
      if cmp -s "$W/$inp.p" "$W/$inp.qc"; then f "$inp: the canary TL_XE4_CANARY=1 did not change the chain"; else echo "xe_x3: $inp: canary TL_XE4_CANARY=1 caught"; fi ;;
  esac
  if [ "$inp" = evf ]; then
    # coverage claimed without the load: the live slot's seen entry is missed
    TL_XE=4 TL_XE4_CANARY=2 "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.qc" || :
    if cmp -s "$W/$inp.p" "$W/$inp.qc"; then f "$inp: the canary TL_XE4_CANARY=2 did not change the chain"; else echo "xe_x3: $inp: canary TL_XE4_CANARY=2 caught"; fi
  fi
  if [ "$inp" = mix ]; then
    # the sealer 3 ms late on every request: blocks' FIN posts reach it before their HOT is read
    TL_XE=4 TL_XE4_TXR=1 TL_XE4_LAG=3000 "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.ql" || f "$inp: TL_XE=4 TL_XE4_LAG chain run failed"
    cmp -s "$W/$inp.p" "$W/$inp.ql" && echo "xe_x3: $inp: TL_XE=4 with a late sealer: chain identical" || f "$inp: TL_XE=4 with a late sealer: the chain differs"
    TL_XE=4 TL_XE4_TXR=1 TL_XE4_LAG=3000 TL_XE3_ARRIVAL=1 "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.ql" || f "$inp: TL_XE=4 TL_XE4_LAG arrival-order chain run failed"
    cmp -s "$W/$inp.b" "$W/$inp.ql" && echo "xe_x3: $inp: TL_XE=4 with a late sealer, arrival order: chain identical" || f "$inp: TL_XE=4 with a late sealer, arrival order: the chain differs"
  fi
  if [ "$inp" = mix ] || [ "$inp" = t15mix ]; then
    ra=$(TL_XE=3 TL_XE3_ARRIVAL=1 "$nb" $bms $feed 0 0 0 0 0 1 0 < "$in" 2> /dev/null | grep '^RESULT blocks=')
    echo "xe_x3: $inp: arrival order: x3_hot=$(kv x3_hot "$ra") x3_gen=$(kv x3_gen "$ra") x3_fill=$(kv x3_fill "$ra") x3_inv=$(kv x3_inv "$ra") x3_ring=$(kv x3_ring "$ra") x3_why=$(kv x3_why "$ra")"
    [ "$(kv x3_hot "$r")" -gt "$(kv x3_hot "$ra")" ] || f "$inp: hot first ran $(kv x3_hot "$r") hot, arrival order $(kv x3_hot "$ra")"
    v=$(kv x3_ring "$ra"); [ -n "$v" ] && [ "$v" -gt 0 ] || f "$inp: arrival order x3_ring=$v (want > 0)"
  fi
  cans=
  case $inp in mix) cans="TL_XE3_CANARY=1 TL_XE_CANARY=1" ;; rpl) cans="TL_XE3_CANARY=2" ;; esac
  if [ -n "$cans" ]; then
    for c in $cans; do
      env TL_XE=3 TL_XE3_ARRIVAL=1 $c "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.c" || :
      if cmp -s "$W/$inp.a" "$W/$inp.c"; then f "$inp: the canary $c did not change the arrival-order chain"; else echo "xe_x3: $inp: arrival order: canary $c caught"; fi
      env TL_XE=3 $c "$nb" $bms $feed 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/$inp.c" || :
      if cmp -s "$W/$inp.p" "$W/$inp.c"; then f "$inp: the canary $c did not change the chain"; else echo "xe_x3: $inp: canary $c caught"; fi
    done
  fi
done
unset NB_MAXTX NB_DECOY TL_NB_RING TL_NB_RING_LIVE TL_NB_NOACCT TL_XE_ACCTS TL_FULL_R3 TL_XE3_R3E_N
[ $fail = 0 ] && echo "xe_x3: ok" || { echo "xe_x3: FAILED"; exit 1; }
