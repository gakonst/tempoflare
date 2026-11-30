#!/bin/sh
# tests/cf_store/replay_ab.sh: the synthetic chain (scripts/node-replay/synth.sh)
# replayed from its block-0 snapshot by the full-state follower
# (STATE_FILES=full) and the cf one (STATE_FILES=cf, the device in memory,
# or in TL_CF_DEV's file), interleaved N times; prints each run's
# all_ok, wall_ms and Mgas/s and the medians.
# usage: sh tests/cf_store/replay_ab.sh <synth dir> <full follower> <cf follower> [N (3)] [blocks]
set -eu
D=$1; NF=$2; CF=$3; N=${4:-3}
B=${5:-$(sed -n 's/.* blocks=\([0-9]*\) .*/\1/p' "$D/stats.txt")}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
{ cat "$D/base.txt"; echo "Q 1000000000 1"; echo "U $D/genesis.snap 1"; echo "Y $D/chain.rlp 0 $B"; } > "$W/in"
v() { grep '^summary' "$1" | tail -1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
i=0
while [ "$i" -lt "$N" ]; do
  for m in full cf; do
    if [ $m = full ]; then "$NF" < "$W/in" > "$W/o" 2>&1 || :; else "$CF" < "$W/in" > "$W/o" 2>&1 || :; fi
    echo "$m run=$i all_ok=$(v "$W/o" all_ok) blocks=$B wall_ms=$(v "$W/o" wall_ms) mgas_per_s=$(awk -v x="$(v "$W/o" mgas_per_s_x100)" 'BEGIN { printf "%.1f", x / 100 }')"
    echo "$m $(v "$W/o" mgas_per_s_x100)" >> "$W/m"
  done
  i=$((i + 1))
done
for m in full cf; do
  echo "median $m mgas_per_s=$(awk -v m=$m '$1 == m { print $2 }' "$W/m" | sort -n | awk '{ a[NR] = $1 } END { printf "%.1f", a[int((NR + 1) / 2)] / 100 }')"
done
