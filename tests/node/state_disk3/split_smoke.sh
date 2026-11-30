#!/usr/bin/env bash
# tests/node/state_disk3/split_smoke.sh: a lone STATE_FILES=disk3 validator
# with the split mempool process (TL_SPLITVAL=1: node/spv.tl forks it, and
# it reads the record table as a forked reader, node/state_disk3_rd.tl)
# against a STATE_FILES=full validator, both catching up on
# tests/node/val_full's devnet (blocks 0..200, chain 1337, validator 4's
# test key and share) and serving JSON-RPC ("H <port>"). disk3 starts from a
# datadir v2 imported from the same genesis (a one-pair dump that rewrites
# a genesis slot with its own value, so the root is the genesis's). Once
# each answers at block 200: balances, nonces and pathUSD storage of the
# funded "test ... junk" accounts read over RPC (the mempool process's
# reads) must be alike, then each gets the same signed transfers
# (cast mktx: pathUSD transfers from accounts 1..4 at their next nonces,
# one replayed, one at a stale nonce, one with a fee cap under the base
# fee) and every answer and txpool_status must be alike, with the disk3
# mempool process alive throughout (no exit 93: a forked writer), its
# noted seen-slot answers checked against the store (TL_D3R_SEEN=2,
# node/state_disk3_rds.tl: a difference halts it). Needs
# cast and jq; ports from $$; logs in $W (KEEP=1 keeps them); VF and V3 name
# validators already built to use instead of building them.
# Usage: bash tests/node/state_disk3/split_smoke.sh
set -euo pipefail
cd "$(dirname "$0")/../../.."
R=$(pwd)
W=$(mktemp -d)
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2> /dev/null || :; done; wait 2> /dev/null || :; [ "${KEEP:-0}" = 1 ] && echo "logs in $W" || rm -rf "$W"; }
trap cleanup EXIT
PASS=0; FAIL=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
D=tests/node/val_full
# VF / V3: validators already built (STATE_FILES=full / disk3) to use instead
if [ -n "${VF:-}" ]; then cp "$VF" "$W/vf"; else STATE_FILES=full nice sh scripts/node-devnet/build-validator.sh seed/tlc "$W/vf" > /dev/null; fi
if [ -n "${V3:-}" ]; then cp "$V3" "$W/v3"; else STATE_FILES=disk3 nice sh scripts/node-devnet/build-validator.sh seed/tlc "$W/v3" > /dev/null; fi
V2=1 nice sh scripts/harness/build-datadir.sh "$W/dt2" > /dev/null
gzip -dc $D/devnet200.txt.gz > "$W/in.txt"
gzip -dc $D/genesis.json.gz > "$W/genesis.json"
awk '/^B 1 /{exit} {print}' "$W/in.txt" > "$W/g.lines"
python3 -I - "$W/g.lines" "$W/one.bin" << 'EOF'
import struct, sys
l = [x for x in open(sys.argv[1]) if x.startswith("S ")][0].split()
h = lambda s: bytes.fromhex(s[2:] if s.startswith("0x") else s)
open(sys.argv[2], "wb").write(b"TEMPOSB\0" + struct.pack(">HH", 1, 0) + h(l[1]) + struct.pack(">Q", 1) + h(l[2]).rjust(32, b"\0") + h(l[3]).rjust(32, b"\0"))
EOF
TL_V2_BUCKET=16 "$W/dt2" import "$W/a.v2" "$W/one.bin" < "$W/g.lines" > "$W/imp.out"
P=$((21000 + $$ % 9000))
PF=$((P + 1)); P3=$((P + 2)); RF=$((P + 3)); R3=$((P + 4))
{ echo "H $RF"; cat "$W/in.txt"; } > "$W/in_full.txt"
{ echo "H $R3"; awk -v f="F $W/a.v2" '/^B 1 /{print f} {print}' "$W/in.txt"; } > "$W/in_d3.txt"
KEY=$(cat $D/signing.key.hex)
# each with its own journal (a disk validator's store is anchored by the
# block store the journal keeps: val_glue.tl vg_store_replay)
TL_SPLITVAL=1 "$W/vf" $PF "$KEY" $D/signing.share "$W/genesis.json" 300 "$W/jf" < "$W/in_full.txt" > "$W/full.out" 2> "$W/full.err" & PIDS+=($!)
TL_SPLITVAL=1 TL_V3_RT_MIB=64 TL_D3R_SEEN=2 "$W/v3" $P3 "$KEY" $D/signing.share "$W/genesis.json" 300 "$W/j3" < "$W/in_d3.txt" > "$W/d3.out" 2> "$W/d3.err" & PIDS+=($!)
rpc() { curl -s -m 5 -X POST -H 'content-type: application/json' --data "$2" "http://127.0.0.1:$1"; }
head_of() { rpc "$1" '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' 2> /dev/null | jq -r '.result // empty' 2> /dev/null || :; }
for port in $RF $R3; do
  t=0; while [ "$(head_of $port)" != 0xc8 ] && [ $t -lt 600 ]; do sleep 0.2; t=$((t + 1)); done
done
[ "$(head_of $RF)" = 0xc8 ] && [ "$(head_of $R3)" = 0xc8 ] && ok "both answer at block 200" || { bad "heads: full $(head_of $RF) disk3 $(head_of $R3)"; tail -n 5 "$W/d3.out" "$W/d3.err"; exit 1; }
grep -q 'caught up to 200' "$W/d3.out" && ok "disk3 caught up to 200 over the store" || bad "disk3 catch-up: $(grep '^node:' "$W/d3.out" | tail -n 2 | tr '\n' ' ')"
MN="test test test test test test test test test test test junk"
PATHUSD=0x20c0000000000000000000000000000000000000
q() { # method params -> both answers alike
  local a b; a=$(rpc $RF "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" || echo none); b=$(rpc $R3 "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" || echo none)
  echo "$1 $2 -> $a" >> "$W/answers"
  if [ "$a" = "$b" ]; then return 0; fi
  echo "  $1 $2: full $a disk3 $b"; return 1
}
reads=0; rbad=0
for i in 0 1 2 3 4 5 6 7 8 9; do
  A=$(cast wallet address --mnemonic "$MN" --mnemonic-index $i)
  addrs[$i]=$A
  for m in eth_getBalance eth_getTransactionCount; do reads=$((reads + 1)); q $m "[\"$A\",\"latest\"]" || rbad=$((rbad + 1)); done
  # pathUSD balance: TIP-20 balances at keccak(addr . slot) for small slots
  for s in 0 1 2 3 4 5 6 7 8 9 10; do
    k=$(cast index address "$A" $s)
    reads=$((reads + 1)); q eth_getStorageAt "[\"$PATHUSD\",\"$k\",\"latest\"]" || rbad=$((rbad + 1))
  done
done
for s in 0 1 2 3 4 5 6 7; do reads=$((reads + 1)); q eth_getStorageAt "[\"$PATHUSD\",\"0x$(printf %064x $s)\",\"latest\"]" || rbad=$((rbad + 1)); done
[ $rbad = 0 ] && ok "$reads state reads over RPC alike" || bad "$rbad of $reads state reads differ"
# signed transfers, the same bytes to both
GP=100000000000
txs=()
for i in 1 2 3 4; do
  PK=$(cast wallet private-key --mnemonic "$MN" --mnemonic-index $i)
  n=$(cast to-dec "$(rpc $RF "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionCount\",\"params\":[\"${addrs[$i]}\",\"latest\"]}" | jq -r .result)")
  for k in 0 1 2; do
    txs+=("$(cast mktx --private-key "$PK" --chain 1337 --nonce $((n + k)) --gas-limit 300000 --gas-price $GP --priority-gas-price 0 $PATHUSD 'transfer(address,uint256)' "${addrs[$(( (i + k + 1) % 10 ))]}" $((1000 + k)))")
  done
  # a stale nonce (when there is one) and a fee cap under the base fee
  [ "$n" -gt 0 ] && txs+=("$(cast mktx --private-key "$PK" --chain 1337 --nonce $((n - 1)) --gas-limit 300000 --gas-price $GP --priority-gas-price 0 $PATHUSD 'transfer(address,uint256)' "${addrs[0]}" 7)")
  txs+=("$(cast mktx --private-key "$PK" --chain 1337 --nonce $((n + 3)) --gas-limit 300000 --gas-price 1 --priority-gas-price 0 $PATHUSD 'transfer(address,uint256)' "${addrs[0]}" 9)")
done
txs+=("${txs[0]}")
sbad=0
for t in "${txs[@]}"; do q eth_sendRawTransaction "[\"$t\"]" || sbad=$((sbad + 1)); done
[ $sbad = 0 ] && ok "${#txs[@]} sendRawTransaction answers alike" || bad "$sbad of ${#txs[@]} sendRawTransaction answers differ"
sleep 1
q txpool_status '[]' && ok "txpool_status alike ($(rpc $R3 '{"jsonrpc":"2.0","id":1,"method":"txpool_status","params":[]}' | jq -c .result))" || bad "txpool_status differs"
grep -q 'exit 93\|forked process wrote' "$W/d3.out" "$W/d3.err" && bad "disk3: a forked writer" || ok "disk3: no forked writer"
kill -0 "${PIDS[1]}" 2> /dev/null && ok "disk3 validator still running" || bad "disk3 validator gone: $(tail -n 3 "$W/d3.err" | tr '\n' ' ')"
grep -a 'mpool busy\|spv blk' "$W/d3.err" | tail -n 2 > "$W/spv.lines" || :
[ -s "$W/spv.lines" ] && echo "     $(tail -n 1 "$W/spv.lines" | cut -c1-200)"
echo "split_smoke: $PASS passed, $FAIL failed"
[ $FAIL = 0 ]
