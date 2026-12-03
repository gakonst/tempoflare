#!/bin/sh
# tests/cf/full_rpc_replay.sh [CORE.wasm]: the deployed Chain DO core
# (scripts/cf-full-rpc-core.sh: the full-state core with the block ingest and
# the node JSON-RPC) offline: tests/cf/full_replay.sh's checks on it (the 3840
# snapshot and blocks 3841..4260, small events twice with restarts, deferred
# commits with restarts, a flipped byte refused), then the JSON-RPC at block
# 4260 against rpc.tempo.xyz's recorded answers (fixtures/rpc_mainnet_4260,
# tests/cf/rpc_compare.mjs): right after the blocks, from a fresh instance
# (the RPC's blocks read back from the pages), and with a commit every 16
# blocks and a restart every 37 steps.
set -eu
core=${1:-target/cf/full-rpc.wasm}
d=$(dirname "$0")
V=$d/../../tests/node/vectors
[ -f "$V/mainnet_3840.snap.gz" ] || V=tempolang/tests/node/vectors
F=$d/fixtures
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
sh "$d/full_replay.sh" "$core"
for m in plain restart defer; do
  case $m in plain) a= ;; restart) a=--rpc-restart ;; defer) a="--defer 16 --restart-every 37" ;; esac
  # shellcheck disable=SC2086
  r=$(node "$d/full_host.mjs" "$core" --snap "$V/mainnet_3840.snap.gz" --blocks "$V/mainnet_3841_4260.rlp.gz" \
    --reqs "$F/rpc_mainnet_4260.reqs.jsonl" --rpc-out "$W/a.txt" $a | tail -n 1)
  echo "$r" | grep -q '^full_host: ok' || { echo "full_rpc_replay: FAIL ($m): $r" >&2; exit 1; }
  node "$d/rpc_compare.mjs" cmp --reqs "$F/rpc_mainnet_4260.reqs.jsonl" --fixture "$F/rpc_mainnet_4260.ref.json.gz" \
    --answers "$W/a.txt" > "$W/c.txt" || { cat "$W/c.txt" >&2; exit 1; }
  echo "full_rpc_replay $m: $(tail -n 1 "$W/c.txt")"
done
echo "full_rpc_replay: the deployed core follows the 420 blocks and answers like rpc.tempo.xyz"
