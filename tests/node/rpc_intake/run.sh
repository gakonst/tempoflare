#!/bin/sh
# The JSON-RPC's transaction intake over HTTP (node/rpc_http.tl,
# node/rpc_pool.tl), as scripts/mixnet/blast.sh drives it: the full-state
# follower (scripts/node-follow/build.sh) imports tests/node/rpc_pool's dev
# chain (tempo v1.18.3, chain 1337) and serves "H <port>"; drivers/node_load.tl
# signs N EIP-1559 TIP-20 transfers from the chain's four funded "test ...
# junk" accounts at their pending nonces, and drivers/loadgen.tl sends them
# as 100-call batches over 8 HTTP/1.1 keep-alive connections opened ahead,
# each holding 2 pipelined requests.
#  1. every call is answered with its hash (ok=N err=0): an idle connection
#     opened ahead stalls nothing and is not closed under its client, a
#     kept connection's next request and a pipelined one read with the one
#     before it are each answered (before: one request a connection, closed
#     after its answer, so 3 of 4 batches of a blast at 50 tx/s and every
#     pipelined one were lost, and each idle connection held the node 5 s);
#  2. the pool holds all N pending (txpool_status), far past the 1,024
#     entries the pool kept before (it dropped the oldest to take more);
#  3. the first 200 again: each answered "already known", the pool
#     unchanged.
# usage: tests/node/rpc_intake/run.sh <tlc>   (from the repository root; N
#        defaults to 6000)
set -eu
TLC=$1
N=${N:-6000}
OUT=$(mktemp -d)
FP=; FEEDER=
cleanup() {
  for pid in "$FP" "$FEEDER"; do
    [ -z "$pid" ] || kill "$pid" 2> /dev/null || true
  done
  for pid in "$FP" "$FEEDER"; do
    [ -z "$pid" ] || wait "$pid" 2> /dev/null || true
  done
  rm -rf "$OUT"
}
trap cleanup EXIT
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$OUT/follow" > /dev/null
S=src-tl
"$TLC" build0 $S/rt.tl $S/node/hex.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/crypto/sha256.tl $S/crypto/secp256k1.tl \
  $S/crypto/secp256k1_sign.tl $S/drivers/node_load.tl -o "$OUT/node_load"
"$TLC" build0 $S/rt.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/hex.tl $S/sys.tl $S/drivers/loadgen.tl -o "$OUT/loadgen"
fail=0
check() { if [ "$2" = ok ]; then echo "$1: ok"; else echo "$1: FAIL $3"; fail=1; fi; }
call() { curl -s -m 30 -X POST -H 'content-type: application/json' --data "$1" "http://127.0.0.1:$PORT"; }
q() { call "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[${2:-}]}" | jq -r .result; }
gzip -dc tests/node/rpc_pool/input.txt.gz | grep -v '^J ' > "$OUT/chain"
LAST=$(awk '$1 == "B" { n = $2 } END { print n }' "$OUT/chain")
PORT=$((20000 + $$ % 20000))
mkfifo "$OUT/in"
"$OUT/follow" < "$OUT/in" > "$OUT/log" 2>&1 &
FP=$!
{ echo "H $PORT"; cat "$OUT/chain"; exec sleep 600; } > "$OUT/in" &
FEEDER=$!
k=0
while [ "$(q eth_blockNumber 2> /dev/null)" != "$(printf '0x%x' "$LAST")" ] && [ $k -lt 600 ]; do sleep 0.1; k=$((k + 1)); done
[ $k -lt 600 ] || { echo "rpc_intake: the follower did not serve block $LAST on port $PORT"; tail -n 5 "$OUT/log"; exit 1; }
# the four funded dev accounts (tests/node/rpc_pool/lib.sh K0..K3) at their pending nonces
{ echo "C 1337 40000000000 300000 $(date +%s) $N 0 3600 1 0 0 0 0 0 0x20c0000000000000000000000000000000000000 0x20c0000000000000000000000000000000000001"
  for ka in ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80:f39Fd6e51aad88F6F4ce6aB8827279cffFb92266 \
            59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d:70997970C51812dc3A010C7d01b50e0d17dc79C8 \
            5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a:3C44CdDdB6a900fa2b585dd299e03d12FA4293BC \
            7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6:90F79bf6EB2c4f870365E785982E1f101E93b906; do
    a=${ka#*:}
    echo "K 0x${ka%%:*} 0x$a $(printf '%d' "$(q eth_getTransactionCount "\"0x$a\",\"pending\"")") 0 0 0 0 1"
  done; } > "$OUT/sign.in"
"$OUT/node_load" < "$OUT/sign.in" | grep '^X ' > "$OUT/tx"
[ "$(wc -l < "$OUT/tx")" = "$N" ] || { echo "rpc_intake: signed $(wc -l < "$OUT/tx") of $N"; exit 1; }
# 1
t0=$(date +%s%N)
"$OUT/loadgen" "127.0.0.1:$PORT" "$OUT/tx" 8 100 0 120 2 > "$OUT/lg" 2> "$OUT/lg.err"
t1=$(date +%s%N)
T=$(grep '^T ' "$OUT/lg"); echo "$T"
ms=$(( (t1 - t0) / 1000000 )); [ $ms -gt 0 ] || ms=1
echo "rpc_intake: $N transactions in $ms ms ($((N * 1000 / ms)) tx/s)"
case "$T" in "T sent=$N ok=$N err=0 "*) r=ok;; *) r=bad;; esac
check "keep-alive, pipelined batches: every call answered with its hash" $r "($T; $(head -c 200 "$OUT/lg.err"))"
# 2
ST=$(call '{"jsonrpc":"2.0","id":1,"method":"txpool_status","params":[]}' | jq -c .result)
echo "txpool_status $ST"
[ "$ST" = "{\"pending\":\"$(printf '0x%x' "$N")\",\"queued\":\"0x0\"}" ] && r=ok || r=bad
check "the pool holds all $N pending" $r "($ST)"
# 3
head -n 200 "$OUT/tx" > "$OUT/tx2"
"$OUT/loadgen" "127.0.0.1:$PORT" "$OUT/tx2" 2 100 0 60 2 > "$OUT/lg2" 2> "$OUT/lg2.err"
T2=$(grep '^T ' "$OUT/lg2")
ST2=$(call '{"jsonrpc":"2.0","id":1,"method":"txpool_status","params":[]}' | jq -c .result)
case "$T2" in "T sent=200 ok=0 err=200 "*) r=ok;; *) r=bad;; esac
grep -q 'already known' "$OUT/lg2.err" || r=bad
[ "$ST2" = "$ST" ] || r=bad
check "resent: already known, the pool unchanged" $r "($T2; $(head -c 200 "$OUT/lg2.err"); $ST2)"
[ $fail = 0 ] || exit 1
echo "rpc_intake: ok"
