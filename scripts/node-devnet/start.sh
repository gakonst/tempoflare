#!/bin/sh
# Runs the local Rust devnet the tempolang node follows: the first N
# validators of a generate-localnet directory (default 4 of 5, so the fifth
# slot's keys stay free for an observer peer the validators track), each with
# the command line of src-tl/consensus/OBSERVE.md. Stays in the foreground
# until the nodes exit (on the hosted Hand run it as its own long-lived
# command; when the Hand restarted, run it again: the chain resumes from each
# datadir). Ports per validator at consensus port p: p+1 execution p2p,
# p+2 metrics, p+3 authrpc, p+4 discv5, p+5 HTTP JSON-RPC on HTTP_ADDR
# (eth_getProof answers for any block, for witness fetches).
# usage: scripts/node-devnet/start.sh [live validators]
# env: DEVNET (default ~/devnet: bin/tempo, localnet/, logs/),
#      HTTP_ADDR (default 0.0.0.0), EXTRA (more tempo node flags)
set -eu
NL=${1:-4}
DEVNET=${DEVNET:-$HOME/devnet}; HTTP_ADDR=${HTTP_ADDR:-0.0.0.0}; EXTRA=${EXTRA:-}
T=$DEVNET/bin/tempo; L=$DEVNET/localnet; G=$L/genesis.json
[ -x "$T" ] && [ -f "$G" ] || { echo "missing $T or $G (scripts/node-devnet/genesis.sh)" >&2; exit 1; }
mkdir -p "$DEVNET/logs"
printf 'tempo-localnet-signing-key-secret\n' > "$DEVNET/secret"; chmod 600 "$DEVNET/secret"
DIRS=$(ls -d "$L"/*:* | sort -t: -k2 -n)
PEERS=""
for d in $DIRS; do p=${d##*:}; ip=${d##*/}; ip=${ip%:*}
  PEERS="$PEERS${PEERS:+,}enode://$(cat "$d/enode.identity")@$ip:$((p + 1))"; done
PIDS=""
trap 'kill $PIDS 2> /dev/null; wait' INT TERM EXIT
i=0
for d in $DIRS; do
  [ "$i" -lt "$NL" ] || break; i=$((i + 1))
  p=${d##*:}; ip=${d##*/}; ip=${ip%:*}
  [ -d "$d/data/db" ] || "$T" init --chain "$G" --datadir "$d/data" > "$DEVNET/logs/$p.init.log" 2>&1
  # shellcheck disable=SC2086
  "$T" node --chain "$G" --datadir "$d/data" \
    --consensus.signing-key "$d/signing.key" --consensus.secret "$DEVNET/secret" \
    --consensus.signing-share "$d/signing.share" \
    --consensus.listen-address "$ip:$p" --consensus.metrics-address "$ip:$((p + 2))" \
    --trusted-peers "$PEERS" --port $((p + 1)) --discovery.port $((p + 1)) \
    --discovery.v5.port $((p + 4)) --p2p-secret-key "$d/enode.key" --authrpc.port $((p + 3)) \
    --http --http.addr "$HTTP_ADDR" --http.port $((p + 5)) --http.api eth,net,web3,debug,txpool --rpc.eth-proof-window 1000000 \
    --consensus.use-local-defaults --consensus.bypass-ip-check $EXTRA \
    >> "$DEVNET/logs/$p.log" 2>&1 &
  PIDS="$PIDS $!"
  echo "validator $ip:$p pid $! rpc http://$HTTP_ADDR:$((p + 5))"
done
wait
