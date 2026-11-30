#!/bin/sh
# The RPC pool's dropped-lane shedding (src-tl/node/rpc_pool.tl, pl_lost_*)
# over HTTP: the full-state follower imports tests/node/rpc_pool's dev chain
# with small subpools (TL_POOL_QUEUED=4, TL_POOL_PENDING=24) and takes
# EIP-1559 transfers signed by drivers/node_load.tl from three funded dev
# accounts, one call at a time:
#  1. A's nonces a+1..a+10 (a gap at a): four queued, the fifth refused
#     for room ("txpool is full"), and the five behind it refused before
#     their execution ("an earlier nonce of the sender was dropped"): a
#     client that does not resend could never fill them, so they no longer
#     park in the queued subpool;
#  2. nonce a, then a+5..a+10 again: every one taken (the gap filled, then
#     the dropped nonce itself, then the rest), pending 11, queued 0;
#  3. B's b..b+19 in order into the full pending subpool: 13 taken, the
#     14th refused, the rest shed; then C's c..c+4: all taken, each
#     evicting B's backlog tail first, never A's: A keeps its 11 and B its
#     first 8, each contiguous from its state nonce (txpool_content), no
#     sender starved and none left a gap;
#  4. the startup line ("pool: slots= pending= queued= ..."): the store
#     grows for caps past the default's 64,512 (TL_POOL_PENDING=120000 takes
#     effect), and a cap past the most slots it takes is clamped and says so.
# usage: tests/node/rpc_shed/run.sh <tlc>   (from the repository root)
set -eu
TLC=$1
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
fail=0
check() { if [ "$2" = "$3" ]; then echo "$1: ok"; else echo "$1: FAIL (got $2, want $3)"; fail=1; fi; }
call() { curl -s -m 30 -X POST -H 'content-type: application/json' --data "$1" "http://127.0.0.1:$PORT"; }
q() { call "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[${2:-}]}" | jq -r .result; }
st() { call '{"jsonrpc":"2.0","id":1,"method":"txpool_status","params":[]}' | jq -r '"\(.result.pending) \(.result.queued)"'; }
gzip -dc tests/node/rpc_pool/input.txt.gz | grep -v '^J ' > "$OUT/chain"
LAST=$(awk '$1 == "B" { n = $2 } END { print n }' "$OUT/chain")
PORT=$((20000 + ($$ + 7919) % 20000))
mkfifo "$OUT/in"
TL_POOL_QUEUED=4 TL_POOL_PENDING=24 "$OUT/follow" < "$OUT/in" > "$OUT/log" 2>&1 &
FP=$!
{ echo "H $PORT"; cat "$OUT/chain"; exec sleep 600; } > "$OUT/in" &
FEEDER=$!
k=0
while [ "$(q eth_blockNumber 2> /dev/null)" != "$(printf '0x%x' "$LAST")" ] && [ $k -lt 600 ]; do sleep 0.1; k=$((k + 1)); done
[ $k -lt 600 ] || { echo "rpc_shed: the follower did not serve block $LAST on port $PORT"; tail -n 5 "$OUT/log"; exit 1; }
# sign <key:address> <first nonce> <count> > file: one raw transaction a
# line (node_load takes two senders at least and goes round robin: the
# fourth dev account signs every other one, left out)
sign() {
  a=${1#*:}
  { echo "C 1337 40000000000 300000 $(date +%s) $(($3 * 2)) 0 3600 1 0 0 0 0 0 0x20c0000000000000000000000000000000000000 0x20c0000000000000000000000000000000000001"
    echo "K 0x${1%%:*} 0x$a $2 0 0 0 0 1"
    echo "K 0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6 0x90F79bf6EB2c4f870365E785982E1f101E93b906 0 0 0 0 0 1"; } > "$OUT/sign.in"
  "$OUT/node_load" < "$OUT/sign.in" | awk '$1 == "X" && $2 == 0 { print $4 }'
}
# send <file> <from line> <to line>: the answers' classes, counted
send() {
  sed -n "$2,$3p" "$1" | while read -r tx; do
    r=$(call "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"$tx\"]}")
    case "$r" in
      *'"result":"0x'*) echo ok ;;
      *'earlier nonce'*) echo shed ;;
      *'txpool is full'*) echo full ;;
      *) echo "other $r" ;;
    esac
  done | awk '{ c[$1]++; if ($1 == "other") print > "/dev/stderr" } END { printf "ok=%d full=%d shed=%d other=%d\n", c["ok"], c["full"], c["shed"], c["other"] }'
}
KA=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80:f39Fd6e51aad88F6F4ce6aB8827279cffFb92266
KB=59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d:70997970C51812dc3A010C7d01b50e0d17dc79C8
KC=5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a:3C44CdDdB6a900fa2b585dd299e03d12FA4293BC
nonce() { printf '%d' "$(q eth_getTransactionCount "\"0x${1#*:}\",\"latest\"")"; }
NA=$(nonce $KA); NB=$(nonce $KB); NC=$(nonce $KC)
sign $KA "$NA" 11 > "$OUT/a"; sign $KB "$NB" 20 > "$OUT/b"; sign $KC "$NC" 5 > "$OUT/c"
[ "$(cat "$OUT/a" "$OUT/b" "$OUT/c" | wc -l)" = 36 ] || { echo "rpc_shed: signing failed"; exit 1; }
# 1
check "gapped sender over the queued cap: 4 queued, 1 refused, 5 shed" "$(send "$OUT/a" 2 11) $(st)" "ok=4 full=1 shed=5 other=0 0x0 0x4"
# 2
check "gap filled, then the dropped nonce: all taken" "$(send "$OUT/a" 1 1) $(send "$OUT/a" 6 11) $(st)" "ok=1 full=0 shed=0 other=0 ok=6 full=0 shed=0 other=0 0xb 0x0"
# 3
check "in-order sender into a full pending subpool: 13 taken, 1 refused, 6 shed" "$(send "$OUT/b" 1 20) $(st)" "ok=13 full=1 shed=6 other=0 0x18 0x0"
check "another sender is not starved by the shed one" "$(send "$OUT/c" 1 5) $(st)" "ok=5 full=0 shed=0 other=0 0x18 0x0"
# each sender's pooled nonces: contiguous from its state nonce
call '{"jsonrpc":"2.0","id":1,"method":"txpool_content","params":[]}' > "$OUT/content"
lanes() { jq -r --arg a "0x${1#*:}" '[.result.pending | to_entries[] | select((.key | ascii_downcase) == ($a | ascii_downcase)) | .value | keys[] | tonumber] | sort | "\(length) \(if length > 0 then .[0] else -1 end) \(if length > 0 then .[-1] else -1 end)"' "$OUT/content"; }
check "A keeps its 11, contiguous" "$(lanes $KA)" "11 $NA $((NA + 10))"
check "B keeps its first 8, contiguous (its tail evicted first)" "$(lanes $KB)" "8 $NB $((NB + 7))"
check "C holds its 5" "$(lanes $KC)" "5 $NC $((NC + 4))"
# the pool's startup line (src-tl/node/rpc_pool.tl pl_init, lib/layout.tl
# ly_slots): the store and the caps in effect
check "startup line, small caps" "$(grep -m1 '^pool: ' "$OUT/log")" "pool: slots=131072 pending=24 queued=4 pending_mib=64 queued_mib=64"
# 4. caps past the default store: it grows to hold them (no silent clamp at
# 64,512), and one past the most slots it takes is clamped, saying so
big() {
  kill "$FP" "$FEEDER" 2> /dev/null || true
  wait "$FP" "$FEEDER" 2> /dev/null || true
  FP=; FEEDER=
  rm -f "$OUT/in" "$OUT/log"; mkfifo "$OUT/in"
  PORT=$((PORT + 1))
  env TL_POOL_PENDING=$1 TL_POOL_QUEUED=$2 "$OUT/follow" < "$OUT/in" > "$OUT/log" 2>&1 &
  FP=$!
  { echo "H $PORT"; head -n 2 "$OUT/chain"; exec sleep 600; } > "$OUT/in" &
  FEEDER=$!
  k=0
  while ! grep -q '^pool: ' "$OUT/log" 2> /dev/null && [ $k -lt 300 ]; do st > /dev/null 2>&1 || :; sleep 0.1; k=$((k + 1)); done
  grep -m1 '^pool: ' "$OUT/log" > "$OUT/line" || echo "no pool line: $(tail -n 3 "$OUT/log" | tr '\n' ' ')" > "$OUT/line"
}
big 120000 50000
check "a cap past 64,512 takes effect" "$(cat "$OUT/line")" "pool: slots=262144 pending=120000 queued=50000 pending_mib=64 queued_mib=64"
big 900000 0
check "a cap past the most slots is clamped, and says so" "$(cat "$OUT/line")" "pool: slots=524288 pending=261120(clamped TL_POOL_PENDING=900000) queued=1(clamped TL_POOL_QUEUED=0) pending_mib=64 queued_mib=64"
[ $fail = 0 ] || exit 1
echo "rpc_shed: ok"
