#!/bin/bash
# Blocks of 30,000+ transactions through xe's intake, read over the RPC and
# compared with the full node's: a lone STATE_FILES=xe validator taking
# eth_sendRawTransaction over HTTP (TL_XE_SRC=1: tests/xe/in.sh's path) on
# tests/node/pipe_devnet's one-validator genesis, nothing fed from the node
# input (NOFEED=1), a long cadence (VAL_T) so one block takes a burst of
# N_BIG transfers sent at once, a build deadline (VAL_K) whose cap on a
# block's transactions (the deadline over their measured cost, xe's
# selection) lets one block take them, and a genesis gas limit (GAS_LIMIT)
# that holds them (500M, the genesis file's, holds about 9,000 of these at
# ~55,000 gas each; the builder stops a block at PR_MAXTX, 32,768). Checks:
#  - tests/xe/big_send.sh (LONE_HOOK): every transfer admitted and
#    included, every block 0..head read over the RPC (none null), the
#    biggest one has at least MIN_BIG (30,000) transactions, its body and
#    receipts read whole and consistent (hashes, indexes, block hash and
#    number, cumulative gas to the block's gasUsed), and the validator alive
#    after those reads;
#  - in two arms (TL_XE unset, and TL_XE=3 TL_FULL_R3=1: the kernel that
#    trusts the admitted records), pipe_devnet steps 1 and 2: the chain read over its RPC against its F
#    lines, REF (STATE_FILES=full) replaying its block store with every
#    root checked and the same chain over both RPCs;
#  - tests/xe/big_ref.sh (STORE_HOOK): REF's eth_getBlockByNumber (with
#    transactions) and eth_getBlockReceipts for the biggest block are the
#    same JSON as the xe validator's (key order normalized).
# usage: bash tests/xe/big.sh   env: VAL (an xe validator ELF), REF (a
#        STATE_FILES=full one; both built when unset), N_BIG (34000),
#        MIN_BIG (30000), VAL_T (6000 ms), VAL_K (3000 ms), GAS_LIMIT
#        (4000000000), W (work dir, kept with KEEP=1 or on failure)
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$R"
W=${W:-$(mktemp -d "${TMPDIR:-/tmp}/xe_big.XXXXXX")}
mkdir -p "$W"
N_BIG=${N_BIG:-34000}; MIN_BIG=${MIN_BIG:-30000}; VAL_T=${VAL_T:-6000}; VAL_K=${VAL_K:-3000}; GAS_LIMIT=${GAS_LIMIT:-4000000000}
export N_BIG MIN_BIG
t0=$(date +%s)
# the xe validator links store/state_r3.tl (FULL_R3=1), so run3's
# TL_FULL_R3=1 runs r3's roots (an xe build otherwise links its stub)
build() { # build <state> <out>
  STATE_FILES=$1 FULL_R3=1 sh scripts/node-devnet/build-validator.sh seed/tlc "$2" > "$2.log" 2>&1 || { tail -n 5 "$2.log"; echo "xe_big: FAIL build $1"; exit 1; }
}
[ -n "${VAL:-}" ] || { VAL=$W/val_xe; build xe "$VAL"; }
[ -n "${REF:-}" ] || { REF=$W/val_full; build full "$REF"; }
fail=0
# two arms: today's execution of xe's blocks, and TL_XE=3's kernel (the
# scoreboard mode, which trusts the admitted records' gas and columns) with
# r3's roots (TL_FULL_R3=1); REF replays each chain with every root checked
# and big_ref.sh compares REF's RPC answers with the xe validator's in both
for arm in "run:TL_XE_SRC=1" "run3:TL_XE_SRC=1 TL_XE=3 TL_FULL_R3=1"; do
  a=${arm%%:*}; e=${arm#*:}
  KEEP=1 W=$W/$a VAL=$VAL REF=$REF VAL_STATE=full VAL_ENV="$e" STEPS="1 2" NOFEED=1 VAL_T=$VAL_T VAL_K=$VAL_K GAS_LIMIT=$GAS_LIMIT \
    LONE_HOOK=tests/xe/big_send.sh STORE_HOOK=tests/xe/big_ref.sh bash tests/node/pipe_devnet/run.sh > "$W/$a.log" 2>&1 || :
  grep -E '^(ok  |FAIL|big_send: |big_ref: )' "$W/$a.log" | sed "s/^/xe_big: $a: /"
  grep -q '^pipe_devnet: ok' "$W/$a.log" || { echo "xe_big: FAIL $a ($e)"; fail=1; }
  # each hook ran to its end (a hook that died early prints no ok line)
  grep -q '^big_send: ok   the validator alive' "$W/$a.log" || { echo "xe_big: FAIL $a: big_send.sh did not finish"; fail=1; }
  [ "$(grep -c '^big_ref: ok' "$W/$a.log" || :)" = 2 ] || { echo "xe_big: FAIL $a: big_ref.sh: REF's answers not compared"; fail=1; }
  grep -q 'REF imported its rpc chain.*all_ok\|REF replayed its block store.*every root checked' "$W/$a.log" || { echo "xe_big: FAIL $a: REF did not check its chain's roots"; fail=1; }
done
# TL_PAR's replay workers: the validator sizes them from its CPUs (node/
# val_glue.tl vg_par_default: a quarter of them, none below 8), so a Hand
# with 4 never runs them while a 48-core box (and xe_box.sh's verifier)
# runs 12. REF replays run3's block store again with TL_PAR=12, 4 and 0
# (TL_PAR_MIN=1, the node input's U line printing TL_PAR's counts), each
# started on the same consensus port the moment the one before was killed:
# every leg reaches the same last block and digest, the forced legs put
# blocks through the workers (par_blocks > 0), and the TL_PAR=12 leg has as
# many processes holding its listening socket as the TL_PAR=0 one (REF and
# the RPC workers that share its file table): a TL_PAR worker that kept the
# inherited listener outlived REF's kill and made the next REF fail to
# listen, sx_validator fail 8 (node/hex.tl nd_lfd_drop).
pst=$W/run3/lone.store.vs/journal.blocks; pin=$W/run3/lone.store.vin; pport=${XPORT:-18900}
# lholders PORT: the processes holding the socket that listens at PORT
lholders() {
  local ino; ino=$(awk -v h=":$(printf '%04X' "$1")" '$4 == "0A" && substr($2, length($2) - 4) == h { print $10; exit }' /proc/net/tcp /proc/net/tcp6 2> /dev/null)
  [ -n "$ino" ] || { echo 0; return; }
  for f in /proc/[0-9]*/fd/*; do [ "$(readlink "$f" 2> /dev/null)" != "socket:[$ino]" ] || echo "$f"; done | cut -d/ -f3 | sort -u | wc -l
}
if [ -s "$pst" ] && [ -s "$pin" ]; then
  for p in 12 4 0; do
    d=$W/par$p; rm -rf "$d"; mkdir -p "$d"; cp "$pst" "$d/journal.blocks"
    { echo "U 1"; cat "$pin"; } > "$d/in"
    TL_PAR=$p TL_PAR_MIN=1 "$REF" "$pport" 1111111111111111111111111111111111111111111111111111111111111111 - "$W/run3/genesis.json" 60 "$d/journal" \
      < "$d/in" > "$d/out" 2> "$d/err" & pp=$!
    end=$(( $(date +%s) + 300 ))
    while ! grep -q '^node: caught up to ' "$d/out" && kill -0 $pp 2> /dev/null && [ "$(date +%s)" -lt $end ]; do sleep 0.2; done
    # its listener (a moment after the catch-up line at most)
    hl=0; i=0; while [ "$hl" = 0 ] && [ $i -lt 20 ]; do hl=$(lholders "$pport"); [ "$hl" != 0 ] || sleep 0.1; i=$((i + 1)); done
    echo "$hl" > "$d/holders"
    kill -9 $pp 2> /dev/null || :; wait $pp 2> /dev/null || :
  done
  c0=$(grep '^node: caught up to ' "$W/par0/out" | tail -n 1)
  for p in 12 4; do
    c=$(grep '^node: caught up to ' "$W/par$p/out" | tail -n 1)
    pb=$(sed -n 's/.* par_blocks=\([0-9]*\).*/\1/p' "$W/par$p/out" | tail -n 1)
    if [ -n "$c0" ] && [ "$c" = "$c0" ] && [ "${pb:-0}" -gt 0 ]; then echo "xe_big: ok   REF's replay with TL_PAR=$p: $c (TL_PAR=0's), par_blocks=$pb"
    else echo "xe_big: FAIL REF's replay with TL_PAR=$p: '${c:-none}' vs TL_PAR=0's '${c0:-none}', par_blocks=${pb:-none} ($(tail -n 1 "$W/par$p/err"))"; fail=1; fi
  done
  h=$(cat "$W/par12/holders" 2> /dev/null); h0=$(cat "$W/par0/holders" 2> /dev/null)
  if [ -n "$h" ] && [ "$h" = "$h0" ] && [ "$h" -gt 0 ]; then echo "xe_big: ok   with TL_PAR=12 $h processes hold REF's listener on $pport, as with TL_PAR=0 (REF and the RPC workers sharing its file table); each next REF listened at once"
  else echo "xe_big: FAIL with TL_PAR=12 $h processes held REF's listener on $pport, with TL_PAR=0 $h0 (its TL_PAR workers kept it)"; fail=1; fi
else echo "xe_big: FAIL no run3 block store to replay with TL_PAR"; fail=1; fi
n=$(sed -n 's/^big_send: ok   the biggest block, [0-9]*, holds \([0-9]*\) .*/\1/p' "$W/run.log")
echo "xe_big: $(( $(date +%s) - t0 )) s"
if [ $fail = 0 ]; then echo "xe_big: ok (a block of $n transactions)"; [ -n "${KEEP:-}" ] || rm -rf "$W"
else echo "xe_big: FAIL (work dir $W)"; fi
exit $fail
