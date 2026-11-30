#!/bin/sh
# Fetches <count> mainnet blocks with witnesses from <first> on, in chunks of
# <chunk> blocks, each as soon as the chain has it, into <outdir>/<start>.txt
# (scripts/node-witness/fetch-recent.sh per chunk). eth_getProof answers only
# inside the RPC's proof window (rpc.tempo.xyz: ~4500 blocks, at ~2 blocks/s
# about 37 minutes), so a range longer than that has to be fetched while the
# chain produces it. Up to P chunks run at once while behind head; a chunk
# that fails is retried until it falls out of the window. Run from the
# repository root; env as fetch-recent.sh (TLC, CRYPTO_DIR, LAG).
# usage: scripts/node-witness/fetch-rolling.sh <rpc> <first|head-N> <count> <chunk> <outdir>
#   then: cat <outdir>/*.txt (in block order) | import driver
set -eu
RPC=$1; FIRST=$2; COUNT=$3; CHUNK=$4; OUT=$5
P=${P:-2}; LAG=${LAG:-2}
D=$(dirname "$0")
mkdir -p "$OUT"
rpc() { curl -sf -m 60 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[$2]}" "$RPC" | jq -r .result; }
head_num() { n=0; until h=$(rpc eth_blockNumber ""); do n=$((n+1)); [ $n -lt 30 ] || exit 1; sleep 2; done; printf '%d' "$h"; }
case "$FIRST" in head-*) FIRST=$(( $(head_num) - ${FIRST#head-} ));; esac
END=$((FIRST + COUNT))
echo "rolling: blocks $FIRST..$((END - 1)) in chunks of $CHUNK" >&2
chunk() { # start n
  s=$1; n=$2; tries=0
  until FIRST=$s sh "$D/fetch-recent.sh" "$RPC" "$n" "$OUT/$s.tmp" 2> "$OUT/$s.log"; do
    tries=$((tries+1))
    if [ $(( $(head_num) - s )) -gt 4400 ] || [ $tries -ge 5 ]; then echo "chunk $s failed (try $tries): $(tail -2 "$OUT/$s.log")" >&2; return 1; fi
    sleep 5
  done
  mv "$OUT/$s.tmp" "$OUT/$s.txt"
  echo "chunk $s done: $(grep -c '^B ' "$OUT/$s.txt") blocks, head-$(( $(head_num) - s - n ))" >&2
}
NEXT=$FIRST; PIDS=""
trap 'kill $PIDS 2> /dev/null' INT TERM
while [ "$NEXT" -lt "$END" ]; do
  N=$CHUNK; [ $((NEXT + N)) -le "$END" ] || N=$((END - NEXT))
  if [ -f "$OUT/$NEXT.txt" ]; then NEXT=$((NEXT + N)); continue; fi
  until [ $(( $(head_num) - LAG )) -ge $((NEXT + N - 1)) ]; do sleep 5; done
  while :; do
    live=""; for p in $PIDS; do if kill -0 "$p" 2> /dev/null; then live="$live $p"; fi; done
    PIDS=$live; [ "$(echo $PIDS | wc -w)" -ge "$P" ] || break; sleep 2
  done
  chunk "$NEXT" "$N" &
  PIDS="$PIDS $!"
  NEXT=$((NEXT + N))
done
wait
echo "rolling: $(cat "$OUT"/*.txt 2> /dev/null | grep -c '^B ') of $COUNT blocks fetched" >&2
