#!/bin/sh
# tests/cf/ingest_replay.sh [CORE.wasm]: the block ingest (src-tl/cf/ingest.tl)
# offline, in its test core (scripts/cf-ingest-core.sh, no state).
#  1. tests/cf/ingest_rlp.mjs over tests/cf/fixtures/ingest_blocks_*.jsonl.gz
#     (eth_getBlockByNumber(n, true) answers of mainnet blocks with every
#     transaction type seen: legacy, 0x2, 0x4, 0x76 with secp256k1,
#     keychain secp256k1 and P256 signatures, fee payers and key
#     authorizations): every header rebuilt from the JSON hashes to its
#     block's hash, and every transaction but those with a key authorization
#     to its own hash.
#  2. A recorded live run (tests/cf/fixtures/ingest_<start>_<n>.bin.gz,
#     follow_host.mjs --record) replayed: plain, then with every answer
#     twice, in random order and one restart after each of the first 6
#     FETCHED steps; every block imported with its header, body,
#     transactions root, senders and certificate ok, and the window's key
#     authorization transactions fetched raw. Then the same with commits
#     batched every 8 blocks (commit_blocks=8), plain and with restarts.
#     Each run boots over the pages of the identity's walk (tests/cf/ingest_id.mjs
#     walk: the boundaries from the anchor proven and committed; the walk
#     itself and its refusals are tests/cf/ingest_id.sh's), so its restarts
#     fall in the window.
set -eu
core=${1:-target/cf/ingest.wasm}
d=$(dirname "$0")
for f in "$d"/fixtures/ingest_blocks_*.jsonl.gz; do
  node "$d/ingest_rlp.mjs" "$core" "$f"
done
o=$(mktemp)
pg=$(mktemp)
trap 'rm -f "$o" "$pg"' EXIT
ids=$d/fixtures/ingest_ids_2042_2406.bin.gz
for f in "$d"/fixtures/ingest_[0-9]*.bin.gz; do
  b=$(basename "$f" .bin.gz)
  start=$(echo "$b" | cut -d_ -f2)
  n=$(echo "$b" | cut -d_ -f3)
  node "$d/ingest_id.mjs" walk "$core" "$ids" "$start" "$pg" > /dev/null
  node "$d/follow_host.mjs" "$core" --replay "$f" --pages "$pg" --replay-null --start "$start" --blocks "$n" --cfg stop_bad=0 --quiet --timeout 120 > "$o" || true
  node "$d/ingest_check.mjs" "$o" "$start" "$n" 6
  for k in 1 2 3 4 5 6; do
    node "$d/follow_host.mjs" "$core" --replay "$f" --pages "$pg" --replay-null --start "$start" --blocks "$n" --cfg stop_bad=0 --quiet --timeout 120 --dup --shuffle --restart-steps "$k" > "$o" || true
    node "$d/ingest_check.mjs" "$o" "$start" "$n" 0 > /dev/null
  done
  # batched commits (commit_blocks=8): a restart re-runs the blocks since the last commit
  for k in 0 3 9; do
    node "$d/follow_host.mjs" "$core" --replay "$f" --pages "$pg" --replay-null --start "$start" --blocks "$n" --cfg stop_bad=0,commit_blocks=8 --quiet --timeout 120 --dup --shuffle --restart-steps "$k" > "$o" || true
    node "$d/ingest_check.mjs" "$o" "$start" "$n" 0 > /dev/null
  done
  echo "ingest_replay $b: plain, 6 restart points (dup, shuffle), commit_blocks=8 with 2 restart points ok"
done
