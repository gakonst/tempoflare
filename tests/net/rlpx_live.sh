#!/usr/bin/env bash
# By-hand live gate for the tl devp2p client (src-tl/net/rlpx_dial.tl):
# start a tempo dev node (or use one at RPC), read its enode, genesis, head,
# network id and fork schedule from admin_nodeInfo, then dial it from tl,
# exchange Hello and eth/68 Status and stay connected SECS seconds. With
# MODE=tx or MODE=ann it also gossips a transaction signed by cast (the dev
# chain's first mnemonic account) and checks that the node holds it.
# scripts/mixnet/devp2p.sh runs it against a localnet tempo validator
# (RPC=..., DIAL_IP=127.0.0.1).
#
#   tests/net/rlpx_live.sh [SECS]          env: TEMPO (binary), RPC (an
#                                          existing node's HTTP URL), MODE,
#                                          DIAL_IP (dial it there instead of
#                                          the enode's address)
set -eu
cd "$(dirname "$0")/../.."
ROOT=$PWD
SECS=${1:-30}
W=$(mktemp -d "${TMPDIR:-/tmp}/rlpxlive.XXXXXX")
NODE=
cleanup() { [ -z "$NODE" ] || kill "$NODE" 2>/dev/null || :; rm -rf "$W"; }
trap cleanup EXIT INT TERM
TL0C=${TL0C:-$ROOT/seed/tlc}
for f in rt.tl world/os.tl lib/mem.tl lib/layout.tl sys.tl rlp.tl crypto/sha256.tl crypto/hmac_sha256.tl crypto/aes.tl \
  crypto/aes_ctr.tl crypto/keccak.tl crypto/keccak_f.tl crypto/keccak_stream.tl \
  crypto/secp256k1.tl crypto/secp256k1_sign.tl crypto/secp256k1_ecdh.tl net/sock.tl net/args.tl net/ecies.tl \
  net/rlpx.tl net/snappy.tl net/forkid.tl net/devp2p.tl net/rlpx_dial.tl; do
  cat "src-tl/$f"; printf '\n\034'
done > "$W/dial.src"
"$TL0C" build0 < "$W/dial.src" > "$W/dial" && chmod +x "$W/dial"
if [ -z "${RPC:-}" ]; then
  TEMPO=${TEMPO:-$HOME/lanes/rpc2/bin/tempo}
  P2P=${P2P:-31313}; HTTP=${HTTP:-18655}
  "$TEMPO" node --dev --dev.block-time 2s --datadir "$W/dev" --port "$P2P" --disable-discovery \
    --http --http.port "$HTTP" --http.api admin,eth,net,txpool --authrpc.port $((HTTP + 6)) \
    --ws.port $((HTTP + 1)) --ipcdisable --metrics 127.0.0.1:$((HTTP + 7)) > "$W/node.log" 2>&1 &
  NODE=$!
  RPC=http://127.0.0.1:$HTTP
  for _ in $(seq 60); do curl -sf -o /dev/null -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"net_version","params":[]}' "$RPC" && break; sleep 0.5; done
fi
rpc() { curl -s -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "$RPC"; }
INFO=$(rpc admin_nodeInfo)
ENODE=$(echo "$INFO" | jq -r .result.enode)
PUB=${ENODE#enode://}; PUB=${PUB%%@*}
HOSTPORT=${ENODE#*@}; HOSTPORT=${HOSTPORT%%\?*}
IP=${DIAL_IP:-${HOSTPORT%:*}}; PORT=${HOSTPORT##*:}
GEN=$(echo "$INFO" | jq -r .result.protocols.eth.genesis); GEN=${GEN#0x}
HEAD=$(echo "$INFO" | jq -r .result.protocols.eth.head); HEAD=${HEAD#0x}
NET=$(echo "$INFO" | jq -r .result.protocols.eth.network)
# every *Block and *Time activation of the chain config (EIP-2124 skips 0
# and genesis-time forks itself)
FORKS=$(echo "$INFO" | jq -r '.result.protocols.eth.config | to_entries[]
  | select((.key|test("(Block|Time)$")) and (.value|type=="number"))
  | (if (.key|test("Time$")) then "t" else "b" end) + (.value|tostring)' | paste -sd, -)
FORKS=${FORKS:--}
echo "enode $IP:$PORT net $NET genesis $GEN"
ARGS=("$IP" "$PORT" "$PUB" "$GEN" "$HEAD" "$NET" "$SECS" "$FORKS")
if [ -n "${MODE:-}" ]; then
  KEY=${KEY:-$(cast wallet private-key "test test test test test test test test test test test junk" 0)}
  FROM=$(cast wallet address "$KEY")
  NONCE=$(cast nonce --rpc-url "$RPC" "$FROM")
  RAW=$(cast mktx --rpc-url "$RPC" --private-key "$KEY" --nonce "$NONCE" --gas-limit 500000 \
    0x000000000000000000000000000000000000dEaD)
  ARGS+=("$MODE" "${RAW#0x}")
fi
"$W/dial" "${ARGS[@]}" | tee "$W/out"
grep -q '^status ' "$W/out" && grep -q '^done ' "$W/out" || { echo "FAIL live handshake"; exit 1; }
if [ -n "${MODE:-}" ]; then
  H=$(sed -n 's/^\(sent\|announced\) tx //p' "$W/out")
  sleep 1
  GOT=$(rpc eth_getTransactionByHash "[\"0x$H\"]" | jq -r .result.hash)
  echo "node has 0x$H: $GOT"
  [ "$GOT" = "0x$H" ] || { echo "FAIL gossiped tx not in the node"; exit 1; }
fi
echo "PASS rlpx live"
