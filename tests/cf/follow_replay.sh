#!/bin/sh
# tests/cf/follow_replay.sh [CORE.wasm]: the follower core offline. A recorded
# mainnet window (tests/cf/fixtures/follow_<start>_<blocks>.bin.gz: every
# FETCHED answer of a live run, by request; tests/cf/follow_host.mjs
# --record) replayed through the core under follow_host.mjs's host, plain,
# then with every answer twice, in random order and with one restart after
# each of the first 6 FETCHED steps: every block must import with every check
# ok. LIVE=1: also 200 recent finalized mainnet blocks from upstream (the
# finalized head - 250 on), with restarts, duplicates and reordering.
set -eu
core=${1:-target/cf/follow.wasm}
d=$(dirname "$0")
for f in "$d"/fixtures/follow_*.bin.gz; do
  b=$(basename "$f" .bin.gz)
  start=$(echo "$b" | cut -d_ -f2)
  n=$(echo "$b" | cut -d_ -f3)
  node "$d/follow_host.mjs" "$core" --replay "$f" --start "$start" --blocks "$n" --quiet --timeout 60 | tail -n 1
  for k in 1 2 3 4 5 6; do
    node "$d/follow_host.mjs" "$core" --replay "$f" --start "$start" --blocks "$n" --quiet --timeout 60 --dup --shuffle --restart-steps "$k" > /dev/null
  done
  echo "replay $b: plain and 6 restart points (dup, shuffle) ok"
done
if [ "${LIVE:-0}" = 1 ]; then
  node "$d/follow_host.mjs" "$core" --live --behind 250 --blocks 200 --restart-every 60 --dup --shuffle --quiet --timeout 1800 | tail -n 1
fi
