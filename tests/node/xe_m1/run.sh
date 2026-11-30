#!/bin/sh
# The xe kernel inside the offline builder (src-tl/xe/xe_nb.tl, TL_XE=1)
# against the builder without it: on the same signed input, the chain the
# builder prints (scripts/node-build/bench.sh's chain mode: the funding
# lines, then B <n> <hash> and R <block RLP> per block) must be byte for
# byte the same with TL_XE unset and with TL_XE=1. A block hash covers the
# state root, receipts root, transactions root, bloom and gas used, so the
# same lines are the same roots, receipts and seal. Inputs:
#   txg   TXG=1: txgen's tip20 preset as the scoreboard signs it (the fee
#         token named); every transaction xe's (xe_pass=0)
#   exp   MIX "0 0 0 0 1": 0x76 transfers on expiring nonces, the fee token
#         left to the call's; every transaction xe's (xe_pass=0)
#   mix   MIX "1 1 1 1 4 1": every bench kind, so xe and generic
#         transactions take turns inside blocks and every handoff runs
#         (xe_pass > 0)
#   memo  TXG=1 ZMIX "0 1 0 0": every call transferWithMemo (the kernel's
#         XR_K_MEMO; xe_memo = xe_tx, xe_pass=0)
#   memx  TXG=1 ZMIX "45 55 0 0": 55% transferWithMemo, 45% transfer
#   evt   txg's input on a ring that has come round (drivers/node_build.tl
#         TL_NB_RING=7000: ring_ptr 3,500 slots before the wrap, the 7,000
#         slots from it holding expired hashes, some with no seen entry,
#         some a hash in two slots): the first 7,000 transactions evict
#         (xe_ev > 0), the pointer wraps from 2,999,999 to 0 (xe_wrap > 0),
#         the last 1,000 find empty slots again, xe_pass=0
#   evf   evt with offset 1,000's hash still live in the first block
#         (TL_NB_RING_LIVE): the ring is full there, so the transactions
#         that reach it are invalid on both paths (skip > 0, xe_pass > 0)
#         until the block time passes its expiry
#   t15   memx's input on a genesis with T14 and T15 at time 0 (val_full's
#         genesis, t14Time and t15Time set to 0: the scoreboard devnet's
#         forks), so xe runs T15's rules (xe_pass=0)
#   noacct txg's input with its senders and recipients holding only their
#         balance slots, no account record (drivers/node_build.tl
#         TL_NB_NOACCT=1, as txgen's bloat-dump holders on the scoreboard
#         devnet): every transaction xe's (xe_pass=0)
#   evm   mix's input on a ring of 4,000 such slots (its pointer 2,000
#         before the wrap: the mix's 3,500 or so expiring transactions,
#         generic and xe's, wrap it)
# The ev inputs build 2 s blocks (a block time of 2 s and more, past the
# ring's expiry of 1). For each: TL_XE=2 (the shadow mode: each admitted
# transaction planned by xe, run by exec_tx, compared field by field,
# evicted seen entries and the ring pointer included) must finish with
# xe_sh_ok > 0; the TL_XE=1 run must build every block (all_built=1,
# left=0) with xe_tx > 0; bench.sh XE=1 CHECK=1 must import the xe chain
# with a validator built with HD_FT=0 (the generic handler alone, as
# tests/node/ft does), executing every block and checking its state root
# ("RESULT check all_ok=1"); and the canaries must make the chains differ,
# so the comparison can fail: TL_XE_CANARY=1 (one balance xe writes is one
# higher) and, on the ev inputs, TL_XE_CANARY=2 (the write-back leaves the
# evicted seen entries as they were).
# usage: tests/node/xe_m1/run.sh <tlc>   (from the repository root; tlc a
#        stdin build0 like seed/tlc, used as TL0C when TL0C is unset)
# Env: ACCOUNTS (default 2000), W (a work dir to keep; default temporary),
#      XE_M1_INPUTS (inputs to run, e.g. "memo evt"; default all; not
#      ONLY, which scripts/test.sh uses to pick tests).
set -eu
TLC=$1
TL0C=${TL0C:-$TLC}
export TL0C
if [ -n "${W:-}" ]; then mkdir -p "$W"; else W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; fi
# the bench's binaries (scripts/node-build/bench.sh: its builder a test
# build, CANARIES=1, for the canaries below)
SRC=$( { cat src-tl/drivers/node_build*.tl src-tl/drivers/node_keys.tl src-tl/drivers/node_load.tl src-tl/node/*.tl src-tl/exec/*.tl src-tl/store/*.tl src-tl/xe/*.tl src-tl/xe/xe.files src-tl/tests/canary.tl src-tl/tests/tempo_canary.tl src-tl/tests/xe_canary.tl; echo "canaries=1"; } | sha256sum | cut -c1-12)
B=$W/bin-$SRC; mkdir -p "$B"
[ -x "$B/val" ] || HD_FT=0 sh scripts/node-devnet/build-validator.sh "$TL0C" "$B/val" > /dev/null
fail=0
f() { echo "xe_m1: $*"; fail=1; }
kv() { echo "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -1; }
gzip -dc tests/node/val_full/genesis.json.gz | jq '.config.t14Time = 0 | .config.t15Time = 0' > "$W/genesis-t15.json"
for inp in ${XE_M1_INPUTS:-txg exp mix memo memx t15 noacct evt evf evm}; do
  txg=0; zmix=; ring=0; live=0; bms=500; noacct=0; gen=tests/node/val_full/genesis.json.gz
  case $inp in
    txg) mix="0 0 0 0 1"; txg=1 ;;
    exp) mix="0 0 0 0 1" ;;
    mix) mix="1 1 1 1 4 1" ;;
    memo) mix="0 0 0 0 1"; txg=1; zmix="0 1 0 0" ;;
    memx) mix="0 0 0 0 1"; txg=1; zmix="45 55 0 0" ;;
    t15) mix="0 0 0 0 1"; txg=1; zmix="45 55 0 0"; gen=$W/genesis-t15.json ;;
    noacct) mix="0 0 0 0 1"; txg=1; noacct=1 ;;
    evt) mix="0 0 0 0 1"; txg=1; ring=7000; bms=2000 ;;
    evf) mix="0 0 0 0 1"; txg=1; ring=7000; live=1001; bms=2000 ;;
    evm) mix="1 1 1 1 4 1"; ring=4000; bms=2000 ;;
    *) f "unknown input $inp"; continue ;;
  esac
  export TL_NB_RING=$ring TL_NB_RING_LIVE=$live TL_NB_NOACCT=$noacct
  out=$(W=$W ACCOUNTS=${ACCOUNTS:-2000} PER=4 FEED=1500 VALID=25 BMS=$bms GENESIS=$gen MIX="$mix" TXG=$txg ZMIX="$zmix" XE=1 CHECK=1 CANARIES=1 TLC=tests/crypto/tlc.sh sh scripts/node-build/bench.sh 2>&1) || { f "$inp: bench failed: $(echo "$out" | tail -3)"; continue; }
  echo "$out" | grep '^RESULT check' | sed "s/^/xe_m1: $inp: /"
  echo "$out" | grep -q '^RESULT check all_ok=1 .* checker_r3=0$' || f "$inp: the validator (mpt_mem roots, checker_r3=0) did not import the xe chain"
  nb=$B/nb-xe; in=$(echo "$out" | sed -n 's/^bench: input //p' | tail -1)
  [ -s "$in" ] || { f "$inp: no input"; continue; }
  r=$(TL_XE=1 "$nb" $bms 1500 0 0 0 0 0 1 0 < "$in" 2> /dev/null | grep '^RESULT') || { f "$inp: TL_XE=1 builder failed"; continue; }
  [ "$(kv all_built "$r")" = 1 ] && [ "$(kv left "$r")" = 0 ] || f "$inp: not every block built: $r"
  xt=$(kv xe_tx "$r"); xp=$(kv xe_pass "$r"); xm=$(kv xe_memo "$r"); xv=$(kv xe_ev "$r"); xw=$(kv xe_wrap "$r"); sk=$(kv skip "$r")
  echo "xe_m1: $inp: xe_tx=$xt xe_pass=$xp xe_runs=$(kv xe_runs "$r") xe_memo=$xm xe_ev=$xv xe_wrap=$xw skip=$sk xe_why=$(kv xe_why "$r")"
  [ -n "$xt" ] && [ "$xt" -gt 0 ] || f "$inp: xe ran no transaction"
  case $inp in
    mix|evm) [ -n "$xp" ] && [ "$xp" -gt 0 ] || f "$inp: no handoff (xe_pass=$xp)" ;;
    evf) [ -n "$xp" ] && [ "$xp" -gt 0 ] && [ -n "$sk" ] && [ "$sk" -gt 0 ] || f "$inp: the full ring refused nothing (xe_pass=$xp skip=$sk)" ;;
    *) [ "$xp" = 0 ] || f "$inp: xe passed $xp transactions" ;;
  esac
  case $inp in
    memo) [ "$xm" = "$xt" ] || f "$inp: xe ran $xm of $xt as transferWithMemo" ;;
    memx|t15) [ -n "$xm" ] && [ "$xm" -gt 0 ] && [ "$xm" -lt "$xt" ] || f "$inp: xe_memo=$xm of $xt" ;;
    *) [ "$xm" = 0 ] || f "$inp: xe_memo=$xm" ;;
  esac
  case $inp in
    ev*) [ -n "$xv" ] && [ "$xv" -gt 0 ] && [ -n "$xw" ] && [ "$xw" -gt 0 ] || f "$inp: no eviction or no wrap (xe_ev=$xv xe_wrap=$xw)" ;;
    *) [ "$xv" = 0 ] || f "$inp: xe_ev=$xv on a ring that never came round" ;;
  esac
  s=$(TL_XE=2 "$nb" $bms 1500 0 0 0 0 0 1 0 < "$in" 2>&1) || f "$inp: shadow: $(echo "$s" | grep 'xe shadow' | head -1)"
  so=$(kv xe_sh_ok "$(echo "$s" | grep '^RESULT')")
  [ -n "$so" ] && [ "$so" -gt 0 ] || f "$inp: shadow compared nothing"
  "$nb" $bms 1500 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/a.chain" || f "$inp: chain run failed"
  TL_XE=1 "$nb" $bms 1500 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/b.chain" || f "$inp: TL_XE=1 chain run failed"
  [ -s "$W/a.chain" ] || f "$inp: empty chain"
  if cmp -s "$W/a.chain" "$W/b.chain"; then echo "xe_m1: $inp: chains identical ($(grep -c '^B ' "$W/a.chain") blocks, shadow $so)"; else f "$inp: the TL_XE=1 chain differs"; fi
  cans=1; case $inp in ev*) cans="1 2" ;; esac
  for c in $cans; do
    TL_XE=1 TL_XE_CANARY=$c "$nb" $bms 1500 0 0 1 0 0 1 0 < "$in" 2> /dev/null | grep '^[ASBR] ' > "$W/c.chain" || f "$inp: canary $c chain run failed"
    cmp -s "$W/a.chain" "$W/c.chain" && f "$inp: canary $c did not change the chain"
  done
done
unset TL_NB_RING TL_NB_RING_LIVE TL_NB_NOACCT
[ $fail = 0 ] && echo "xe_m1: ok" || { echo "xe_m1: FAILED"; exit 1; }
