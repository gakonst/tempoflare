#!/bin/sh
# What a benchmark harness (tempoxyz/tempo-multi-region-benchmark) and its
# load generator (tempoxyz/txgen) ask of each validator, on tests/node/tlnet's
# network (5 of a 7-validator localnet, slots 2..6, as tests/node/tlnet/rpc.sh
# runs it) with node/val_harness.tl's lines on every input: "H <port> 0
# 0.0.0.0" (the RPC on every interface), "J <port + 100>" (a second port:
# --ws.port), "Q <key> <amount> <tokens>" (tempo_fundAddress), "X
# 127.0.0.1:<port + 200>" and "Y 127.0.0.1:<port + 300>" (Prometheus text).
# tests/node/tlnet/harness.py then checks: the RPC on a non-loopback address,
# web3_clientVersion, the second port over HTTP and eth_subscribe newHeads
# over WebSocket on it, txpool_status's shape, every metrics endpoint
# (reth_sync_checkpoint{stage="Finish"} > 0,
# ..._finalized_blocks_proposed_by_self_total), NFUND (default 1000)
# concurrent tempo_fundAddress calls to slot 2 each answered with one hash,
# every pool draining to 0 pending and 0 queued, every funded address holding
# the amount of each token (eth_call balanceOf on slot 3), sampled receipts
# status 1, and eth_getTransactionByHash on another validator. Last, here:
# debug_clearTxpool empties a pool holding a queued transaction (null), and
# admin_clearTxpool then answers 0.
# usage: tests/node/tlnet/harness.sh <tlc>   (from the repository root; needs
#        curl, jq, python3)
# env: TLNET_BIN (a validator already built from this tree), PORT (RPC base port,
#      default 18780), NFUND, KEEP (copy the logs there on failure), LOGS
#      (copy the validators' logs there always)
set -eu
TLC=$1
# Host limits that drop connections before the validator sees them: with
# nf_conntrack loaded (Docker loads it), every short-lived connection holds
# a conntrack entry for nf_conntrack_tcp_timeout_time_wait (120 s), so a
# table of nf_conntrack_max 1024 (as on Pyramid's hosted Hands) fills after
# ~1000 connections and the kernel drops new SYNs ("nf_conntrack: table
# full" in dmesg): clients see connects stall 1, 3, 7 s, on main too. And
# the accept queue is min(the RPC's backlog, net.core.somaxconn).
ct=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2> /dev/null || echo none)
sm=$(cat /proc/sys/net/core/somaxconn 2> /dev/null || echo 0)
echo "host: nf_conntrack_max $ct, somaxconn $sm"
if [ "$ct" != none ] && [ "$ct" -lt 65536 ]; then
  echo "host: WARNING nf_conntrack_max $ct < 65536: concurrent RPC connections will stall (sysctl -w net.netfilter.nf_conntrack_max=262144)" >&2
fi
[ "$sm" -ge 4096 ] || echo "host: WARNING somaxconn $sm < 4096: connection bursts overflow the RPC's accept queue" >&2
D=$(pwd)/tests/node/tlnet
S=$(pwd)/src-tl
OUT=$(mktemp -d)
PIDS=""
trap 'for p in $PIDS; do kill $p 2> /dev/null || :; done; rm -rf "$OUT"' EXIT
V=${TLNET_BIN:-}
if [ -z "$V" ]; then V=$OUT/val; sh scripts/node-devnet/build-validator.sh "$TLC" "$V"; fi
for x in rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl \
  crypto/secp256k1_sign.tl drivers/tx_sign.tl; do cat "$S/$x"; printf '\n\034'; done | "$TLC" build0 > "$OUT/sign"
chmod +x "$OUT/sign"
. "$D/lock.sh"
tlnet_lock
B=${PORT:-18780}
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
gzip -dc $D/node0.txt.gz > "$OUT/node0.txt"
SLOTS="2 3 4 5 6"
while read -r i k s; do echo "$k" > "$OUT/key$i"; echo "$s" > "$OUT/share$i"; done < $D/slots.txt
# the faucet: the genesis admin (the first dev account), minting 4 tokens
K0=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
K4=47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a
AMT=1000000000000
TOKS="0x20c0000000000000000000000000000000000000 0x20c0000000000000000000000000000000000001 0x20c0000000000000000000000000000000000002 0x20c0000000000000000000000000000000000003"
for i in $SLOTS; do
  { echo "H $((B + i)) 0 0.0.0.0"; echo "J $((B + 100 + i))"; echo "Q 0x$K0 $AMT $TOKS"
    echo "X 127.0.0.1:$((B + 200 + i))"; echo "Y 127.0.0.1:$((B + 300 + i))"
    echo "G *"; echo "Z 0"; cat "$OUT/node0.txt"; } > "$OUT/in$i"
  "$V" "8${i}00" "$(cat "$OUT/key$i")" "$OUT/share$i" "$OUT/genesis.json" 1000 "$OUT/j$i" 2000 0 < "$OUT/in$i" >> "$OUT/o$i" 2>> "$OUT/e$i" &
  PIDS="$PIDS $!"
done
call() { curl -s -m 10 -X POST -H 'content-type: application/json' --data "$2" "http://127.0.0.1:$((B + $1))"; }
head_of() { x=$(call "$1" '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r '.result // "0x0"' 2> /dev/null || :); printf '%d' "${x:-0}" 2> /dev/null || echo 0; }
fail=0
check() { if [ "$2" = ok ]; then echo "$1: ok"; else echo "$1: FAIL ${3:-}"; fail=1; fi; }
t=0; while [ "$(head_of 3)" -lt 3 ] && [ $t -lt 240 ]; do sleep 1; t=$((t + 1)); done
n=0; for i in $SLOTS; do
  grep -q "^node: rpc $((B + i)) ok" "$OUT/o$i" && grep -q "^node: rpc2 $((B + 100 + i)) ok" "$OUT/o$i" \
    && grep -q "^node: faucet 4" "$OUT/o$i" && grep -q "^node: metrics Y $((B + 300 + i)) ok" "$OUT/o$i" && n=$((n + 1))
done
[ $n = 5 ] && r=ok || r=bad
check "5 validators: RPC, second port, faucet and metrics lines ok; height $(head_of 3) after ${t}s" $r
python3 "$D/harness.py" "$B" "$AMT" $TOKS || fail=1
# debug_clearTxpool: a queued transaction (nonce gap) in slot 2's pool, cleared
GW=40000000000
raw=$(echo "E $K4 1337 50 1000000000 $GW 300000 20c0000000000000000000000000000000000000 0 " | "$OUT/sign")
call 2 "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"$raw\"]}" > /dev/null
q=$(call 2 '{"jsonrpc":"2.0","id":1,"method":"txpool_status","params":[]}' | jq -r .result.queued)
c=$(call 2 '{"jsonrpc":"2.0","id":1,"method":"debug_clearTxpool","params":[]}' | jq -c .)
s=$(call 2 '{"jsonrpc":"2.0","id":1,"method":"txpool_status","params":[]}' | jq -c .result)
a=$(call 2 '{"jsonrpc":"2.0","id":1,"method":"admin_clearTxpool","params":[]}' | jq -c .result)
[ "$q" = 0x1 ] && [ "$(echo "$c" | jq -c .result)" = null ] && [ "$s" = '{"pending":"0x0","queued":"0x0"}' ] && [ "$a" = 0 ] && r=ok || r=bad
check "debug_clearTxpool: queued $q, answer $c, then $s; admin_clearTxpool $a" $r
[ -z "${LOGS:-}" ] || { mkdir -p "$LOGS"; cp "$OUT"/o? "$OUT"/e? "$LOGS"/ 2> /dev/null || :; }
if [ $fail != 0 ]; then
  for i in $SLOTS; do echo "--- slot $i"; tail -5 "$OUT/o$i"; tail -5 "$OUT/e$i"; done
  [ -n "${KEEP:-}" ] && cp -r "$OUT" "$KEEP"
fi
exit $fail
