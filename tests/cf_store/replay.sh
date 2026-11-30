#!/bin/sh
# tests/cf_store/replay.sh: the follower over the cf store (STATE_FILES=cf)
# on chains with every root checked, then the replica path:
#   1. mainnet blocks 3841..4260 from the follower's TLSNAP02 snapshot of
#      block 3840 (tests/node/vectors/mainnet_3840.snap.gz,
#      mainnet_3841_4260.rlp.gz): the snapshot imported into the store (U
#      line), then 420 blocks, all ok, each commit's TLDIFF01 diff written
#      (TL_CF_DIFF), the device a file (TL_CF_DEV)
#   2. the replica (drivers/cf_replica.tl): the same snapshot, then the 420
#      diffs applied, every root the diff's
#   3. with a synthetic chain directory (scripts/node-replay/synth.sh) as
#      argument: its 100+ blocks from its genesis snapshot, all ok, and its
#      diffs through the replica
# usage: sh tests/cf_store/replay.sh [synth dir]
set -eu
cd "$(dirname "$0")/../.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
PASS=0; FAIL=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
STATE_FILES=cf nice sh scripts/node-follow/build.sh tests/store/tlc "$W/nf" > /dev/null
nice sh tests/cf_store/build_replica.sh "$W/rep"
v() { grep '^summary' "$1" | tail -1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
gzip -dc tests/node/vectors/mainnet_3840.snap.gz > "$W/m.snap"
gzip -dc tests/node/vectors/mainnet_3841_4260.rlp.gz > "$W/m.rlp"
{ echo "C 4217"; echo "Q 100000 1"; echo "U $W/m.snap"; echo "Y $W/m.rlp"; } | TL_CF_DEV="$W/m.dev" TL_CF_DIFF="$W/m.diffs" "$W/nf" > "$W/m.log" 2>&1 || :
if [ "$(v "$W/m.log" all_ok)" = 420 ] && grep -q '^snapshot_load 3840 .* snapshot_root=ok' "$W/m.log"; then
  ok "mainnet 3841..4260 over the 3840 snapshot: 420 of 420 all ok ($(grep '^snapshot_load' "$W/m.log" | cut -d' ' -f3-5))"
else bad "mainnet 3841..4260: $(grep -E '^(summary|snapshot_load)' "$W/m.log" | tail -2 | cut -c1-200)"; fi
if "$W/rep" "$W/m.snap" "$W/m.diffs" > "$W/r.log" 2>&1 && grep -q 'diffs=420 ok=420 bad=0 head=4260' "$W/r.log"; then
  ok "replica: the 3840 snapshot and 420 diffs, every root the diff's ($(tail -1 "$W/r.log" | tr ' ' '\n' | grep '^bytes=') of diffs)"
else bad "replica: $(tail -2 "$W/r.log")"; fi
if [ -n "${1:-}" ]; then
  D=$1
  N=$(sed -n 's/.* blocks=\([0-9]*\) .*/\1/p' "$D/stats.txt")
  { cat "$D/base.txt"; echo "Q 1000000000 1"; echo "U $D/genesis.snap 1"; echo "Y $D/chain.rlp 0 $N"; } | TL_CF_DIFF="$W/s.diffs" "$W/nf" > "$W/s.log" 2>&1 || :
  if [ "$(v "$W/s.log" all_ok)" = "$N" ]; then ok "synthetic chain: $N of $N all ok, $(v "$W/s.log" txs_total) txs, $(awk -v x="$(v "$W/s.log" mgas_per_s_x100)" 'BEGIN { printf "%.1f", x / 100 }') Mgas/s"
  else bad "synthetic chain: $(grep '^summary' "$W/s.log" | tail -1 | cut -c1-200)"; fi
  if "$W/rep" "$D/genesis.snap" "$W/s.diffs" > "$W/rs.log" 2>&1 && grep -q "diffs=$N ok=$N bad=0" "$W/rs.log"; then ok "replica of the synthetic chain: $N diffs"
  else bad "replica of the synthetic chain: $(tail -1 "$W/rs.log")"; fi
fi
echo "cf_store replay: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
