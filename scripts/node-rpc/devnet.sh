#!/bin/sh
# A one-node Rust tempo dev chain (tempo node --dev, chain id 1337, every
# hardfork at genesis) for RPC parity: blocks every BLOCK_TIME, HTTP JSON-RPC
# with the eth, debug, trace, txpool, web3, net and tempo namespaces, the
# faucet on (tempo_fundAddress funds an address with the canonical tokens),
# its own ports and datadir, its PID in <dir>/tempo.pid.
#   start <dir>    start it (genesis.json, the chain's genesis, lands in <dir>)
#   stop <dir>     stop the node whose PID <dir>/tempo.pid holds, and only it
#   status <dir>   head block number, or "down"
#   import <dir> <stream.txt.gz>  load a recorded chain instead: the blocks
#                  (R lines past genesis) of a tests/node/rpc fixture's
#                  stream into <dir>/data with tempo import --chain dev, so a
#                  later start (with a long BLOCK_TIME) serves that chain
#                  again for recording new requests (queries.sh QUERIES_ONLY=more)
#   follow <dir> [count]  build the tl follower (scripts/node-follow/build.sh,
#                  STATE_FILES=full) and run it over the chain from genesis as
#                  scripts/mixnet/tl-follow.sh does (genesis.sh lines, then
#                  fetch-live.sh with FIN=0 PRE=0: every state root computed
#                  from genesis); its lines go to stdout and <dir>/follow.out,
#                  the last line is "follow: block 0 <hash> ok|bad, <n> blocks
#                  after it, <k> state=ok" (ok: the follower's genesis hash is the RPC's)
# usage: scripts/node-rpc/devnet.sh start|stop|status|follow|import <dir> [count|stream]
# env: TEMPO (default ~/devnet/bin/tempo), PORT (HTTP RPC, default 18645; the
#      auth RPC at PORT+6, p2p at PORT-42), BLOCK_TIME (default 1s; 0: a block per transaction),
#      TLC (default tests/crypto/tlc.sh), FOLLOW_BIN (reuse a built follower),
#      WS_PORT (also serve those namespaces over WebSocket on that port),
#      NODE_ARGS (more tempo node flags, such as --rpc.eth-proof-window N),
#      GENESIS (a genesis.json to run and import instead of --chain dev's)
set -eu
CMD=$1; DIR=$2
TEMPO=${TEMPO:-$HOME/devnet/bin/tempo}; PORT=${PORT:-18645}; BT=${BLOCK_TIME:-1s}
RPC=http://127.0.0.1:$PORT
case $BT in 0) BTF= ;; *) BTF="--dev.block-time $BT" ;; esac
CHAIN=dev; [ -z "${GENESIS:-}" ] || CHAIN=$(cd "$(dirname "$GENESIS")" && pwd)/$(basename "$GENESIS")
WSF=; [ -z "${WS_PORT:-}" ] || WSF="--ws --ws.addr 127.0.0.1 --ws.port $WS_PORT --ws.api eth,debug,trace,txpool,web3,net,tempo,rpc"
R=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$DIR"; DIR=$(cd "$DIR" && pwd)
# the anvil dev key 0 (test test ... junk), which the dev genesis funds
KEY0=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
TOKENS="0x20c0000000000000000000000000000000000000 0x20c0000000000000000000000000000000000001 0x20c0000000000000000000000000000000000002 0x20c0000000000000000000000000000000000003"
call() { curl -sf -m 10 -X POST -H 'content-type: application/json' \
  --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC" | jq -r .result; }
alive() { [ -s "$DIR/tempo.pid" ] && kill -0 "$(cat "$DIR/tempo.pid")" 2> /dev/null; }
case $CMD in
import)
  [ ! -d "$DIR/data" ] || { echo "devnet: $DIR/data exists" >&2; exit 1; }
  gzip -dc "$3" | sed -n 's/^R 0x//p' | tail -n +2 | xxd -r -p > "$DIR/chain.rlp"
  nice -n 15 "$TEMPO" import --chain "$CHAIN" --datadir "$DIR/data" "$DIR/chain.rlp" > "$DIR/import.log" 2>&1 || true
  grep -q 'Import complete' "$DIR/import.log" || { tail -5 "$DIR/import.log" >&2; exit 1; }
  grep 'Import complete' "$DIR/import.log" | sed 's/.*Import complete/devnet: imported/'
  ;;
start)
  if alive; then echo "devnet: already running, pid $(cat "$DIR/tempo.pid") rpc $RPC"; exit 0; fi
  if [ "$CHAIN" = dev ]; then "$TEMPO" dump-genesis --chain dev 2> /dev/null | sed -n '/^{/,$p' > "$DIR/genesis.json"; else cp "$CHAIN" "$DIR/genesis.json"; fi
  nice -n 15 "$TEMPO" node --dev --chain "$CHAIN" $BTF --datadir "$DIR/data" \
    --log.file.directory "$DIR/logs" --log.file.max-files 1 --log.stdout.filter warn \
    --tempo.bootnodes-endpoint none --disable-discovery --no-persist-peers --port $((PORT - 42)) \
    --http --http.addr 127.0.0.1 --http.port "$PORT" --http.api eth,debug,trace,txpool,web3,net,tempo,rpc \
    --authrpc.addr 127.0.0.1 --authrpc.port $((PORT + 6)) --ipcdisable $WSF ${NODE_ARGS:-} \
    --faucet.enabled --faucet.private-key "$KEY0" --faucet.amount 1000000000000000 \
    --faucet.node-address "$RPC" --faucet.address $TOKENS \
    > "$DIR/node.log" 2>&1 &
  echo $! > "$DIR/tempo.pid"
  n=0
  until [ "$(call eth_chainId '[]' 2> /dev/null)" = 0x539 ]; do
    n=$((n + 1)); alive || { tail -20 "$DIR/node.log" >&2; echo "devnet: node exited" >&2; exit 1; }
    [ $n -lt 120 ] || { echo "devnet: no RPC at $RPC" >&2; exit 1; }; sleep 0.5
  done
  echo "devnet: pid $(cat "$DIR/tempo.pid") rpc $RPC datadir $DIR/data block $(printf '%d' "$(call eth_blockNumber '[]')")"
  ;;
stop)
  if alive; then
    P=$(cat "$DIR/tempo.pid"); kill -INT "$P"; n=0
    while kill -0 "$P" 2> /dev/null && [ $n -lt 40 ]; do sleep 0.25; n=$((n + 1)); done
    ! kill -0 "$P" 2> /dev/null || kill -KILL "$P"
    echo "devnet: stopped pid $P"
  else echo "devnet: not running"; fi
  rm -f "$DIR/tempo.pid"
  ;;
status)
  if alive && h=$(call eth_blockNumber '[]'); then printf '%d\n' "$h"; else echo down; fi
  ;;
follow)
  COUNT=${3:-0}
  TLC=${TLC:-$R/tests/crypto/tlc.sh}; export TLC
  BIN=${FOLLOW_BIN:-$DIR/node_follow_full}
  if [ ! -x "$BIN" ]; then (cd "$R" && STATE_FILES=full nice -n 15 sh scripts/node-follow/build.sh "$TLC" "$BIN" >&2); fi
  G=$DIR/genesis.json
  EPOCH=$(jq -r .config.epochLength "$G"); export EPOCH
  OUT=$DIR/follow.out
  { sh "$R/src-tl/node/genesis.sh" "$G" "$RPC" | grep -v '^G '
    echo "E $EPOCH"
    FIN=0 PRE=0 sh "$R/scripts/node-follow/fetch-live.sh" "$RPC" 1 "$COUNT"; } | "$BIN" > "$OUT" || true
  cat "$OUT"
  awk -v h="$(call eth_getBlockByNumber '["0x0",false]' | jq -r .hash)" '
    $1 == "blk" && $2 == 0 { g = ($3 == h && / genesis=ok/) ? "ok" : "bad" }
    $1 == "blk" && $2 > 0 { n++; if (/ state=ok/) k++ }
    END { printf "follow: block 0 %s %s, %d blocks after it, %d state=ok\n", h, g, n, k }' "$OUT"
  ;;
*) echo "usage: devnet.sh start|stop|status|follow <dir> [count]" >&2; exit 2;;
esac
