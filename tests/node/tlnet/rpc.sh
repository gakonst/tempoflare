#!/bin/sh
# Raw transactions sent over JSON-RPC to tempolang validators land, live,
# and reach every validator's pool by gossip: tests/node/tlnet's network (5
# of a 7-validator localnet, slots 2..6, from genesis on loopback, every
# validator the full-state tl validator of scripts/node-devnet/build-
# validator.sh) with "H <port>" and "G *" on each validator's input, so each
# serves the follower's JSON-RPC (node/val_rpc.tl) on 127.0.0.1:PORT+slot
# and gossips the transactions its pool turns pending to the other four on
# channel 6 (node/val_glue.tl). drivers/tx_sign.tl signs every transaction
# (no cast: chain id 1337 and the nonces are fixed here).
#   slot 2: 0x2, legacy and 0x1 transfers on one account nonce, the last two
#           sent in reverse order (queued on a nonce gap, then promoted);
#   slot 4: 0x76 with a fee token, 0x76 on a 2D nonce key;
#   slot 6: 0x76 with an expiring nonce; then a replacement of a queued
#           transaction (the higher-priced one must be the one included).
# Every accepted transaction must get a receipt with status 1 from another
# validator's RPC (slot 3), in a block one of the five printed as its own
# proposal ("P <view> <number> <digest> t=<txs>"), and all five must agree
# on every finalized digest. Then the latency run: NLAT 0x2 transfers, one
# at a time, each sent to the next slot in turn; each one's receipt is
# awaited on the validator it was sent to, timed in ms and in blocks from
# that validator's head at the send. With gossip, at least one of all the
# transactions must land in a block proposed by a validator other than the
# one it was sent to (each lands in the next proposer's block; with
# GOSSIP=0 only its own validator ever holds it, so that check is skipped).
# usage: tests/node/tlnet/rpc.sh <tlc>   (from the repository root; needs curl, jq)
# env: TLNET_BIN (a validator already built from this tree), PORT (RPC base port,
#      default 18780), KEEP (copy logs there on failure), WAIT (seconds per
#      receipt, default 180), NLAT (latency transactions, default 10),
#      GOSSIP (0: no "G" line, for the numbers without gossip),
#      (the consensus ports are the localnet's 8200..8600: one run per host,
#      which TLNET_LOCK enforces: tests/node/tlnet/lock.sh)
set -eu
TLC=$1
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
# one localnet at a time on this host: its ports are fixed (lock.sh)
. "$D/lock.sh"
tlnet_lock
B=${PORT:-18780}
W=${WAIT:-180}
NLAT=${NLAT:-10}
G=${GOSSIP:-1}
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
gzip -dc $D/node0.txt.gz > "$OUT/node0.txt"
SLOTS="2 3 4 5 6"
while read -r i k s; do echo "$k" > "$OUT/key$i"; echo "$s" > "$OUT/share$i"; done < $D/slots.txt
for i in $SLOTS; do
  { echo "H $((B + i))"; [ "$G" = 0 ] || echo "G *"; cat "$OUT/node0.txt"; } > "$OUT/in$i"
  "$V" "8${i}00" "$(cat "$OUT/key$i")" "$OUT/share$i" "$OUT/genesis.json" 1000 "$OUT/j$i" 2000 0 < "$OUT/in$i" >> "$OUT/o$i" 2>> "$OUT/e$i" &
  PIDS="$PIDS $!"
done
rpc() { echo "http://127.0.0.1:$((B + $1))"; }
call() { curl -s -m 10 -X POST -H 'content-type: application/json' --data "$2" "$(rpc "$1")"; }
fail=0
check() { if [ "$2" = ok ]; then echo "$1: ok"; else echo "$1: FAIL ${3:-}"; fail=1; fi; }
head_of() { x=$(call "$1" '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r '.result // "0x0"' 2> /dev/null || :); printf '%d' "${x:-0}" 2> /dev/null || echo 0; }
ms() { date +%s%3N; }
t=0; while [ "$(head_of 3)" -lt 3 ] && [ $t -lt 240 ]; do sleep 1; t=$((t + 1)); done
nrpc=0; for i in $SLOTS; do grep -q "^node: rpc $((B + i)) ok" "$OUT/o$i" && nrpc=$((nrpc + 1)); done
h=$(head_of 3)
[ "$nrpc" = 5 ] && [ "$h" -ge 3 ] && r=ok || r=bad
check "5 validators serve RPC, finalized height $h after ${t}s" $r
K0=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
K1=59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
K2=5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
K3=7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6
K4=47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a
A1=70997970c51812dc3a010c7d01b50e0d17dc79c8
A3=90f79bf6eb2c4f870365e785982e1f101e93b906
P=20c0000000000000000000000000000000000000
T1=20c0000000000000000000000000000000000001
# transfer(address,uint256) calldata
xfer() { printf 'a9059cbb000000000000000000000000%s%064x' "$1" "$2"; }
D1=$(xfer $A1 1)
D3=$(xfer $A3 7)
GW=40000000000
# sign LINE: drivers/tx_sign.tl's raw transaction for one line
sign() { echo "$1" | "$OUT/sign"; }
: > "$OUT/sent"
# send SLOT LABEL RAW: eth_sendRawTransaction to SLOT; records "<slot> <hash> <label>" when accepted
send() {
  a=$(call "$1" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"$3\"]}")
  hh=$(printf '%s' "$a" | jq -r '.result // empty')
  if [ -n "$hh" ]; then echo "$1 $hh $2" >> "$OUT/sent"; echo "sent $2 to slot $1: $hh"; else echo "sent $2 to slot $1: refused $(printf '%s' "$a" | jq -c .error)"; fi
}
send 2 "0x2 nonce 0" "$(sign "E $K0 1337 0 1000000000 $GW 300000 $P 0 $D1")"
send 2 "legacy nonce 2 (gap)" "$(sign "L $K0 1337 2 $GW 300000 $P 0 $D3")"
send 2 "0x1 nonce 1 (fills it)" "$(sign "A $K0 1337 1 $GW 300000 $P 0 $D1")"
send 4 "0x76 fee token" "$(sign "T $K1 1337 0 0 1000000000 $GW 300000 $T1 0 $P 0 $D1")"
send 4 "0x76 2D nonce key" "$(sign "T $K1 1337 7 0 1000000000 $GW 300000 - 0 $P 0 $D3")"
send 6 "0x76 expiring nonce" "$(sign "T $K2 1337 max 0 1000000000 $GW 300000 - $(($(date +%s) + 25)) $P 0 $D1")"
# a queued transaction replaced: only the replacement may land
send 6 "0x2 K3 nonce 1 (gap)" "$(sign "E $K3 1337 1 1000000000 $GW 300000 $P 0 $D1")"
send 6 "0x2 K3 nonce 1 replacement" "$(sign "E $K3 1337 1 2000000000 50000000000 300000 $P 0 $D3")"
send 6 "0x2 K3 nonce 0 (fills it)" "$(sign "E $K3 1337 0 1000000000 $GW 300000 $P 0 $D1")"
OLD=$(awk '/K3 nonce 1 \(gap\)/ {print $2}' "$OUT/sent")
pool=$(call 6 '{"jsonrpc":"2.0","id":1,"method":"txpool_status","params":[]}' | jq -c .result)
echo "slot 6 txpool_status after the sends: $pool"
nsent=$(wc -l < "$OUT/sent")
[ "$nsent" = 9 ] && r=ok || r=bad
check "9 of 9 accepted by eth_sendRawTransaction" $r "($nsent)"
# the slot whose log has the proposal of block hash $1 at height $2
proposer() { for i in $SLOTS; do awk -v n="$2" -v d="${1#0x}" '$1 == "P" && $3 == n && $4 == d && $5 ~ /^t=/ { f = 1 } END { exit !f }' "$OUT/o$i" && { echo $i; return; }; done; echo none; }
# receipts from slot 3
ok=0; prop=0; other=0
while read -r s hh label; do
  [ "$hh" = "$OLD" ] && continue
  t=0; rc=null
  while [ $t -lt "$W" ]; do
    rc=$(call 3 "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$hh\"]}" | jq -c '.result // null')
    [ "$rc" != null ] && break
    sleep 1; t=$((t + 1))
  done
  st=$(printf '%s' "$rc" | jq -r '.status // "none"'); bn=$(printf '%d' "$(printf '%s' "$rc" | jq -r '.blockNumber // "0x0"')")
  pr=$(proposer "$(printf '%s' "$rc" | jq -r '.blockHash // ""')" "$bn")
  echo "$label (slot $s): status $st block $bn proposed by slot $pr"
  [ "$st" = 0x1 ] && ok=$((ok + 1))
  [ "$pr" != none ] && prop=$((prop + 1))
  [ "$pr" != none ] && [ "$pr" != "$s" ] && other=$((other + 1))
done < "$OUT/sent"
[ $ok = 8 ] && r=ok || r=bad
check "8 receipts with status 1 on another validator" $r "($ok)"
[ $prop = 8 ] && r=ok || r=bad
check "each in a block one of the five proposed" $r "($prop)"
oldrc=$(call 3 "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$OLD\"]}" | jq -c .result)
[ "$oldrc" = null ] && r=ok || r=bad
check "the replaced transaction was never included" $r "($oldrc)"
pool=$(call 6 '{"jsonrpc":"2.0","id":1,"method":"txpool_status","params":[]}' | jq -c .result)
[ "$pool" = '{"pending":"0x0","queued":"0x0"}' ] && r=ok || r=bad
check "slot 6's pool empty after inclusion" $r "($pool)"
# latency: one transfer at a time, slots in turn, each awaited on its own validator
: > "$OUT/lat"
j=0; lok=0
while [ $j -lt "$NLAT" ]; do
  set -- $SLOTS; k=$((j % 5 + 1)); eval "s=\${$k}"
  h0=$(head_of $s); t0=$(ms)
  a=$(call $s "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"$(sign "E $K4 1337 $j 1000000000 $GW 300000 $P 0 $(xfer $A1 $((j + 1)))")\"]}")
  hh=$(printf '%s' "$a" | jq -r '.result // empty')
  [ -n "$hh" ] || { echo "latency $j to slot $s: refused $(printf '%s' "$a" | jq -c .error)"; j=$((j + 1)); continue; }
  rc=null
  while [ $(($(ms) - t0)) -lt $((W * 1000)) ]; do
    rc=$(call $s "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$hh\"]}" | jq -c '.result // null')
    [ "$rc" != null ] && break
    sleep 0.05
  done
  t1=$(ms)
  [ "$rc" != null ] || { echo "latency $j to slot $s: no receipt in ${W}s"; j=$((j + 1)); continue; }
  bn=$(printf '%d' "$(printf '%s' "$rc" | jq -r .blockNumber)")
  pr=$(proposer "$(printf '%s' "$rc" | jq -r .blockHash)" "$bn")
  echo "latency $j to slot $s: $((t1 - t0)) ms, $((bn - h0)) blocks (block $bn proposed by slot $pr)"
  echo "$((t1 - t0)) $((bn - h0))" >> "$OUT/lat"
  lok=$((lok + 1))
  [ "$pr" != none ] && [ "$pr" != "$s" ] && other=$((other + 1))
  j=$((j + 1))
done
[ $lok = "$NLAT" ] && r=ok || r=bad
check "$NLAT latency transactions included" $r "($lok)"
sort -n "$OUT/lat" | awk '{ m[NR] = $1; b += $2; s += $1 } END { if (NR) printf "latency: %d txs, ms median %d mean %d min %d max %d, blocks mean %.1f\n", NR, m[int((NR + 1) / 2)], s / NR, m[1], m[NR], b / NR }'
if [ "$G" != 0 ]; then
  [ $other -ge 1 ] && r=ok || r=bad
  check "sent to one validator, included by another's proposal" $r "($other)"
  echo "  $other of $((8 + lok)) in another validator's block" >&2
fi
bad=$(cat "$OUT"/o? | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) bad++; d[n] = $3 } END { print bad + 0 }')
[ "$bad" = 0 ] && r=ok || r=bad
check "digests agree" $r "($bad heights)"
for i in $SLOTS; do echo "slot $i: $(grep -c '^P .* t=' "$OUT/o$i") proposals with txs, $(grep -c '^P ' "$OUT/o$i") proposals, finalized $(awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/ && substr($i, 3) + 0 > m) m = substr($i, 3) + 0 } END { print m + 0 }' "$OUT/o$i"), $(grep -o 'gossip out/in/new [0-9/]*' "$OUT/e$i" | tail -n 1)" >&2; done
[ $fail = 0 ] && echo "tlnet rpc: ok" || { echo "tlnet rpc: FAIL"; [ -z "${KEEP:-}" ] || { mkdir -p "$KEEP"; cp "$OUT"/o? "$OUT"/e? "$OUT/sent" "$OUT/lat" "$KEEP"/ 2> /dev/null || :; }; }
exit $fail
