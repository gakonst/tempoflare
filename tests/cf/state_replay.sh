#!/bin/sh
# tests/cf/state_replay.sh [CORE.wasm]: the state core (scripts/cf-state-core.sh)
# offline. A recorded mainnet window (tests/cf/fixtures/state_<start>_<blocks>.bin.gz:
# every FETCHED answer of a live run of this core, by request;
# tests/cf/state_host.mjs --record) replayed under follow_host.mjs's host:
# plain, where every block must import with every check ok and the store
# must answer proof requests from the second window on (some kept fewer
# than seen); then with every answer twice, in random order, and one
# restart after each of the first 6 FETCHED steps (the SQLite rows
# survive, the wasm instance and its table do not).
set -eu
core=${1:-target/cf/state.wasm}
d=$(dirname "$0")
for f in "$d"/fixtures/state_*.bin.gz; do
  b=$(basename "$f" .bin.gz)
  start=$(echo "$b" | cut -d_ -f2)
  n=$(echo "$b" | cut -d_ -f3)
  j=$(mktemp)
  node "$d/state_host.mjs" "$core" --replay "$f" --start "$start" --blocks "$n" --quiet --timeout 120 --json "$j" | tail -n 1
  node -e '
    const j = JSON.parse(require("fs").readFileSync(process.argv[1]));
    const w = j.per_window;
    const later = w.slice(1);
    const seen = later.reduce((a, x) => a + x.req, 0), kept = later.reduce((a, x) => a + x.kept, 0);
    const fromStore = later.reduce((a, x) => a + x.acct_hit + x.slot_hit, 0);
    if (w.length < 2 || kept >= seen || fromStore === 0) { console.error("state_replay: the store answered nothing: kept " + kept + " of " + seen); process.exit(1); }
    console.log("state_replay: windows " + w.length + ", after the first: kept " + kept + " of " + seen + " proof requests, " + fromStore + " accounts and slots from the store, " + j.sqlite[6].rows + " rows");
  ' "$j"
  rm -f "$j"
  for k in 1 2 3 4 5 6; do
    node "$d/state_host.mjs" "$core" --replay "$f" --start "$start" --blocks "$n" --quiet --timeout 120 --dup --shuffle --restart-steps "$k" > /dev/null
  done
  echo "state_replay $b: plain and 6 restart points (dup, shuffle) ok"
done
