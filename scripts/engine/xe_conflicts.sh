#!/bin/bash
# xe_conflicts.sh: the conflict graph of a recorded xe_box run's chain, per
# block (scripts/engine/xe_conflicts.py), from Rust tempo's replay of it:
# rust_replay.sh re-executes the run's block store into a kept datadir
# (RR_KEEP=1), tempo-reth serves that datadir's chain with its debug API (a
# follower with no upstream: an accepting listener that never answers), and
# xe_conflicts.py traces every block in FIRST..LAST with prestateTracer.
#
#   bash scripts/engine/xe_conflicts.sh TAG [FIRST [LAST]]
#       TAG    an xe_box.sh run: $SD/results/TAG.store
#       FIRST  first block (default 1), LAST last (default the chain's tip)
# Writes $SD/results/TAG.cg/ (the replay, its datadir dd/, conflicts.txt,
# conflicts.json). Env: SD (/data/storage), DS (bloat1gf), RETH
# ($SD/bin/tempo-reth), PORT (18745: the RPC; PORT+10, +11, +20 are taken
# too), CG_KEEP (0: dd/ deleted at the end; 1 keeps it).
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R"
export SD=${SD:-/data/storage}
DS=${DS:-bloat1gf}
RETH=${RETH:-$SD/bin/tempo-reth}
tag=${1:?usage: xe_conflicts.sh TAG [FIRST [LAST]]}
first=${2:-1}; last=${3:-}
st=$SD/results/$tag.store; gen=$SD/$DS/node-devnet/genesis.json; out=$SD/results/$tag.cg
P=${PORT:-18745}
[ -s "$st" ] || { echo "xe_conflicts: no block store $st" >&2; exit 1; }
[ -x "$RETH" ] || { echo "xe_conflicts: no tempo-reth at $RETH" >&2; exit 1; }
if [ ! -d "$out/dd" ]; then
  rm -rf "$out"
  RETH=$RETH RR_KEEP=1 bash scripts/verify/rust_replay.sh run "$st" "$gen" "$out" || { echo "xe_conflicts: Rust's replay failed ($out/summary)" >&2; exit 1; }
fi
# the follow upstream: accepts and never answers (scripts/storage/startup.sh)
python3 -I -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(64); held = []
while True: c, _ = s.accept(); held.append(c)' $((P + 20)) & up=$!
setsid "$RETH" node --chain "$gen" --datadir "$out/dd" \
  --http --http.addr 127.0.0.1 --http.port $P --http.api eth,debug \
  --disable-discovery --max-outbound-peers 0 --max-inbound-peers 0 \
  --port $((P + 10)) --authrpc.port $((P + 11)) \
  --tempo.bootnodes-endpoint none --follow ws://127.0.0.1:$((P + 20)) > "$out/node.log" 2>&1 & node=$!
stop() { kill -9 -- -$node 2> /dev/null; kill -9 $node $up 2> /dev/null; wait $node $up 2> /dev/null; }
bn() { curl -s -m 5 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:$P | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p'; }
i=0; while [ -z "$(bn)" ] && [ $i -lt 120 ]; do sleep 1; i=$((i + 1)); done
tip=$(bn)
[ -n "$tip" ] || { echo "xe_conflicts: tempo-reth's RPC did not come up ($out/node.log)" >&2; stop; exit 1; }
[ -n "$last" ] || last=$((tip))
python3 -I scripts/engine/xe_conflicts.py http://127.0.0.1:$P "$first" "$last" --json "$out/conflicts.json" | tee "$out/conflicts.txt"
rc=${PIPESTATUS[0]}
stop
[ "${CG_KEEP:-0}" = 1 ] || rm -rf "$out/dd"
exit $rc
