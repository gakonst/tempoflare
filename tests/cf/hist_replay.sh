#!/bin/sh
# tests/cf/hist_replay.sh [CORE.wasm]: the state history (src-tl/cf/hist.tl)
# and the blocks past the ring (src-tl/cf/rpc.tl tfr_fetch) offline: the
# deployed core over the 3840 snapshot and blocks 3841..4260, then state
# methods (eth_getBalance, eth_getTransactionCount, eth_getCode,
# eth_getStorageAt, eth_call), blocks, raw transactions and accounts at
# blocks 3900, 4000, 4100 and 4259 (below the head 4260) against
# rpc.tempo.xyz's recorded answers (fixtures/rpc_hist_4260): with a commit
# every block, then with a commit every 16 blocks and a restart every 37
# steps (history rows and the unflushed buffer both read).
set -eu
core=${1:-target/cf/full-rpc.wasm}
d=$(dirname "$0")
V=$d/../../tests/node/vectors
[ -f "$V/mainnet_3840.snap.gz" ] || V=tempolang/tests/node/vectors
F=$d/fixtures
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
for m in plain defer; do
  case $m in plain) a= ;; defer) a="--defer 16 --restart-every 37" ;; esac
  # shellcheck disable=SC2086
  r=$(node "$d/full_host.mjs" "$core" --snap "$V/mainnet_3840.snap.gz" --blocks "$V/mainnet_3841_4260.rlp.gz" \
    --reqs "$F/rpc_hist_4260.reqs.jsonl" --rpc-out "$W/a.txt" $a | tail -n 1)
  echo "$r" | grep -q '^full_host: ok' || { echo "hist_replay: FAIL ($m): $r" >&2; exit 1; }
  node "$d/rpc_compare.mjs" cmp --reqs "$F/rpc_hist_4260.reqs.jsonl" --fixture "$F/rpc_hist_4260.ref.json.gz" \
    --answers "$W/a.txt" > "$W/c.txt" || { cat "$W/c.txt" >&2; exit 1; }
  echo "hist_replay $m: $(tail -n 1 "$W/c.txt")"
done
echo "hist_replay: state, blocks and transactions at older blocks answer like rpc.tempo.xyz"
