#!/bin/sh
# Rebuilds tests/node/rpc_ws/reorg's fixture. tempo v1.18.3 cannot be made
# to reorg (its engine API is a NoopEngineApiBuilder, the dev miner sends
# its own head as the forkchoice every second, and consensus finalizes each
# block), so the reorg is the follower's input instead: two Rust dev chains
# (scripts/node-rpc/devnet.sh, a block per transaction, WebSocket on) that
# share their first K blocks. Chain A mines K + 3 transfers; chain B is a
# fresh node that imports A's first K blocks (devnet.sh import) and mines 4
# other transfers on them, so B's blocks K+1.. replace A's. The follower
# reads A, then B's blocks from K+1 (a reorg of depth 3 onto a longer
# chain).
#
# Both chains are recorded as they ran: the WebSocket frames of client.txt's
# subscriptions on each, and on A the polling filters (installed at genesis,
# polled at heights K and K+3). The expected answers are what reth does on
# a reorg (rev b05f9a8, the one tempo v1.18.3 builds; rpc-eth-api's
# subscriptions.rs, chain-state's CanonStateNotification, rpc's filter.rs),
# assembled from those Rust answers:
#   logs subscriptions: A's notifications, then A's logs of blocks K+1..K+3
#     again with removed true (the reverted chain, oldest first), then B's
#     notifications;
#   newHeads: A's headers, then B's (only the committed chain's);
#   eth_getFilterChanges after the reorg: [] while the head is below the
#     block after the last poll (K+4), then the new chain's logs / hashes
#     from K+4 to the head (eth_getLogs on B, B's block hashes): reth's
#     polling filters never report removed logs;
#   eth_getFilterLogs: eth_getLogs of the same filter on B.
# The chains run the dev genesis without T14 and T15 (GENESIS): the
# follower's prestate build cannot know a T14 account's config commitment
# from A/S lines, and the dropped blocks need their own parent's state.
# Writes input.txt.gz (genesis.sh lines, fetch-live.sh PRE=1 blocks, the
# filter requests as J lines after the block that was the head),
# expected_rpc.jsonl.gz (the J answers in order) and expected_ws.txt.gz
# ("M <frame>" lines). Needs cast, jq, curl and the tempo binary (TEMPO).
# usage: tests/node/rpc_ws/reorg/regen.sh <scratch dir>   (repository root)
# env: TEMPO, PORT (default 28645), WS_PORT (default PORT + 1)
set -eu
X=$1
D=tests/node/rpc_ws/reorg
S=src-tl
PORT=${PORT:-28645}; WS_PORT=${WS_PORT:-$((PORT + 1))}
export PORT WS_PORT BLOCK_TIME=0
RPC=http://127.0.0.1:$PORT
K=2
mkdir -p "$X"; X=$(cd "$X" && pwd)
[ ! -e "$X/a" ] && [ ! -e "$X/b" ] || { echo "regen: $X/a or $X/b exists" >&2; exit 1; }
trap 'sh scripts/node-rpc/devnet.sh stop "$X/a" > /dev/null 2>&1 || true; sh scripts/node-rpc/devnet.sh stop "$X/b" > /dev/null 2>&1 || true' EXIT
"${TEMPO:?}" dump-genesis --chain dev 2> /dev/null | sed -n '/^{/,$p' | jq 'del(.config.t14Time, .config.t15Time)' > "$X/genesis.json"
export GENESIS=$X/genesis.json
tests/crypto/tlc.sh build0 $S/rt.tl $S/crypto/sha1.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/hex.tl $S/node/ws.tl $S/drivers/ws_client.tl -o "$X/wsc" > /dev/null
K0=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
A1=0x70997970c51812dc3a010c7d01b50e0d17dc79c8
A2=0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc
P=0x20c0000000000000000000000000000000000000
T1=0x20c0000000000000000000000000000000000001
call() { curl -s -m 30 -X POST -H 'content-type: application/json' --data "$1" "$RPC" | jq -c .; }
head_() { printf '%d' "$(call '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r .result)"; }
tx() { cast send --rpc-url "$RPC" --private-key $K0 "$1" 'transfer(address,uint256)' "$2" "$3" > /dev/null; }
j() { printf '{"jsonrpc":"2.0","id":%d,"method":"%s","params":[%s]}' "$1" "$2" "$3"; }
# the subscriptions: a client on chain dir $1, waiting for its answers
subscribe() {
  mkfifo "$X/$1.cin"
  "$X/wsc" "$WS_PORT" < "$X/$1.cin" > "$X/$1.ws" &
  echo $! > "$X/$1.wpid"
  exec 3> "$X/$1.cin"
  cat "$D/client.txt" >&3
  n=0; while [ "$(grep -c '"id":' "$X/$1.ws" || true)" -lt "$(grep -c '^S ' "$D/client.txt")" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
}
unsubscribe() { sleep 2; echo Q >&3; exec 3>&-; wait "$(cat "$X/$1.wpid")" || true; }
# J requests: "<head> <request>" in X/req, Rust's answers in X/resp
: > "$X/req"; : > "$X/resp"
ask() { q=$(j "$1" "$2" "$3"); printf '%s %s\n' "$(head_)" "$q" >> "$X/req"; call "$q" >> "$X/resp"; }
F1='{}'
F2="{\"address\":\"$P\"}"

# chain A
sh scripts/node-rpc/devnet.sh start "$X/a" < /dev/null
G=$X/a/genesis.json
subscribe a
ask 1 eth_newFilter "$F1"; ask 2 eth_newFilter "$F2"; ask 3 eth_newBlockFilter ''
FA1=$(sed -n 1p "$X/resp" | jq -r .result); FA2=$(sed -n 2p "$X/resp" | jq -r .result); FA3=$(sed -n 3p "$X/resp" | jq -r .result)
tx $P $A1 1; tx $T1 $A2 2
ask 4 eth_getFilterChanges "\"$FA1\""; ask 5 eth_getFilterChanges "\"$FA2\""; ask 6 eth_getFilterChanges "\"$FA3\""
tx $P $A1 3; tx $T1 $A2 4; tx $P $A2 5
ask 7 eth_getFilterChanges "\"$FA1\""; ask 8 eth_getFilterChanges "\"$FA2\""; ask 9 eth_getFilterChanges "\"$FA3\""
unsubscribe a
NA=$(head_)
[ "$NA" = $((K + 3)) ] || { echo "regen: chain A has $NA blocks" >&2; exit 1; }
EP=$(jq -r .config.epochLength "$G")
{ sh src-tl/node/genesis.sh "$G" "$RPC" | grep -v '^G '
  echo "E $EP"
  FIN=0 PRE=1 EPOCH=$EP sh scripts/node-follow/fetch-live.sh "$RPC" 1 "$NA"; } > "$X/a.txt"
# A's first K blocks for chain B
awk -v k=$K '$1 == "B" { b = $2 } $1 == "R" && b <= k' "$X/a.txt" | gzip > "$X/prefix.txt.gz"
sh scripts/node-rpc/devnet.sh stop "$X/a"

# chain B: A's first K blocks, then other transfers
sh scripts/node-rpc/devnet.sh import "$X/b" "$X/prefix.txt.gz"
sh scripts/node-rpc/devnet.sh start "$X/b" < /dev/null
[ "$(head_)" = $K ] || { echo "regen: chain B starts at $(head_)" >&2; exit 1; }
subscribe b
tx $P $A1 13
H3=$(head_)
tx $T1 $A1 14; tx $P $A2 15; tx $T1 $A2 16
unsubscribe b
NB=$(head_)
[ "$NB" = $((K + 4)) ] && [ "$H3" = $((K + 1)) ] || { echo "regen: chain B has $NB blocks" >&2; exit 1; }
# after the reorg, at B's K+1 the polls answer [] (the head is below K+4);
# at B's head they report K+4..head
NX=$((K + 4))
q() { printf '%s' "$1" | jq -c --arg f "$(printf '0x%x' "$NX")" --arg t "$(printf '0x%x' "$NB")" '. + {fromBlock: $f, toBlock: $t}'; }
i=10; for f in "$FA1" "$FA2" "$FA3"; do echo "$H3 $(j $i eth_getFilterChanges "\"$f\"")" >> "$X/req"; echo "{\"jsonrpc\":\"2.0\",\"id\":$i,\"result\":[]}" >> "$X/resp"; i=$((i + 1)); done
echo "$NB $(j 13 eth_getFilterChanges "\"$FA1\"")" >> "$X/req"; call "$(j 13 eth_getLogs "$(q "$F1")")" >> "$X/resp"
echo "$NB $(j 14 eth_getFilterChanges "\"$FA2\"")" >> "$X/req"; call "$(j 14 eth_getLogs "$(q "$F2")")" >> "$X/resp"
echo "$NB $(j 15 eth_getFilterChanges "\"$FA3\"")" >> "$X/req"
hs=$(n=$NX; while [ $n -le "$NB" ]; do call "$(j 1 eth_getBlockByNumber "\"$(printf '0x%x' $n)\",false")" | jq -c .result.hash; n=$((n + 1)); done | jq -sc .)
echo "{\"jsonrpc\":\"2.0\",\"id\":15,\"result\":$hs}" >> "$X/resp"
echo "$NB $(j 16 eth_getFilterLogs "\"$FA1\"")" >> "$X/req"; call "$(j 16 eth_getLogs "$F1")" >> "$X/resp"
echo "$NB $(j 17 eth_getFilterLogs "\"$FA2\"")" >> "$X/req"; call "$(j 17 eth_getLogs "$F2")" >> "$X/resp"
FIN=0 PRE=1 EPOCH=$EP sh scripts/node-follow/fetch-live.sh "$RPC" $((K + 1)) $((NB - K)) > "$X/b.txt"
sh scripts/node-rpc/devnet.sh stop "$X/b"

# the follower input: A, then B from K+1; each request after the R line of
# its head (A's heads for the first 9, B's for the rest)
place() {
  awk -v Q="$X/req" -v lo="$2" -v hi="$3" '
    BEGIN { i = 0; while ((getline l < Q) > 0) { i++; if (i < lo || i > hi) continue; h = l; sub(/ .*/, "", h); sub(/^[0-9]+ /, "", l); q[h] = q[h] "J " l "\n" } }
    { print }
    $1 == "B" { b = $2 }
    $1 == "R" && (b in q) { printf "%s", q[b]; delete q[b] }' "$1"
}
{ place "$X/a.txt" 1 9; place "$X/b.txt" 10 17; } | gzip -9n > "$D/input.txt.gz"
gzip -9n < "$X/resp" > "$D/expected_rpc.jsonl.gz"

# the frames: A's, then A's logs above K again with removed true, then B's
# notifications with their subscription ids made A's (by request id)
ids() { sed 's/^M //' "$1" | jq -r 'select(.id != null and (.result | type) == "string") | "\(.id) \(.result)"' | sort; }
ids "$X/a.ws" > "$X/a.ids"; ids "$X/b.ws" > "$X/b.ids"
join "$X/b.ids" "$X/a.ids" | awk '{ printf "s/\"%s\"/\"%s\"/g\n", $2, $3 }' > "$X/ba.sed"
{ cat "$X/a.ws"
  sed 's/^M //' "$X/a.ws" | jq -c --argjson k $K 'select(.method == "eth_subscription" and (.params.result | type) == "object" and (.params.result.removed != null) and ((.params.result.blockNumber | ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end))) > $k))' |
    sed 's/"removed":false}}}$/"removed":true}}}/; s/^/M /'
  grep '"method":"eth_subscription"' "$X/b.ws" | sed -f "$X/ba.sed"; } | gzip -9n > "$D/expected_ws.txt.gz"
echo "regen: A $NA blocks, B $NB blocks (shared $K), $(wc -l < "$X/req") requests, $(gzip -dc "$D/expected_ws.txt.gz" | wc -l) frames"
