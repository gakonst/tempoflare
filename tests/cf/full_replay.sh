#!/bin/sh
# tests/cf/full_replay.sh [CORE.wasm]: the full-state core
# (scripts/cf-full-core.sh) offline under tests/cf/full_host.mjs (pages in
# a real SQLite database, a transaction per step): mainnet's TLSNAP02 of
# block 3840 (tempolang tests/node/vectors/mainnet_3840.snap.gz) pushed in
# as "#snap" events, its root checked, then blocks 3841..4260
# (mainnet_3841_4260.rlp.gz) one a step, every check ok. Then the same with
# 997-byte events (records cut across events, the parser's state and cut
# bytes carried in the pages), every event sent twice, and a fresh
# instance every 3 steps (an eviction: the store, the import and the
# follower's parent come back from the pages alone). And a canary: one
# byte of a slot value flipped, which the header's root check refuses; and
# deferred commits (cf/pg_defer.tl) across restarts.
set -eu
core=${1:-target/cf/full.wasm}
d=$(dirname "$0")
V=$d/../../tests/node/vectors
[ -f "$V/mainnet_3840.snap.gz" ] || V=tempolang/tests/node/vectors
a="--snap $V/mainnet_3840.snap.gz --blocks $V/mainnet_3841_4260.rlp.gz"
# shellcheck disable=SC2086
node "$d/full_host.mjs" "$core" $a > /dev/null
echo "full_replay: 3840 snapshot (4 MiB events) and 420 blocks ok"
# shellcheck disable=SC2086
r=$(node "$d/full_host.mjs" "$core" $a --chunk 997 --dup --restart-every 3 | tail -n 2)
echo "$r" | tail -n 1 | grep -q '^full_host: ok, blocks 420 ok 0 bad' || { echo "full_replay: FAIL: $r" >&2; exit 1; }
echo "$r" | head -n 1 | grep -q '"phase":2' || { echo "full_replay: FAIL: not ready" >&2; exit 1; }
echo "full_replay: 997-byte events twice, a restart every 3 steps: snapshot root ok, 420 blocks ok"
# deferred commits: a commit every 16 blocks (or when the write-back table
# asks), a fresh instance every 37 steps, the feed back at the committed
# head + 1 after each (the blocks not committed run again)
# shellcheck disable=SC2086
r=$(node "$d/full_host.mjs" "$core" $a --defer 16 --restart-every 37 | tail -n 1)
echo "$r" | grep -q '^full_host: ok' || { echo "full_replay: FAIL (deferred): $r" >&2; exit 1; }
echo "full_replay: a commit every 16 blocks, a restart every 37 steps: every block ok, the lost ones run again"
# a slot value's last byte (the 3840 snapshot's first account's first slot ends at 1096 + 144 + 64)
if node "$d/full_host.mjs" "$core" --snap "$V/mainnet_3840.snap.gz" --flip 1303 > /dev/null 2> "${TMPDIR:-/tmp}/full_flip.$$"; then
  echo "full_replay: FAIL: a flipped snapshot byte was not refused" >&2; exit 1
fi
grep -q 'snapshot refused' "${TMPDIR:-/tmp}/full_flip.$$" || { cat "${TMPDIR:-/tmp}/full_flip.$$" >&2; exit 1; }
rm -f "${TMPDIR:-/tmp}/full_flip.$$"
echo "full_replay: a flipped slot byte is refused (root check)"
