#!/bin/sh
# Sampled stateless check of a Tempo chain: every STRIDE-th block of
# first..last, plus the first BOUNDARY blocks from each fork's activation
# (tempo_forkSchedule, found by timestamp), each fetched with its prestate
# (src-tl/node/fetch.sh PRE=1) and imported alone by the node import driver,
# whose gas, receipts root and bloom must match, and whose write set must
# equal the block's post-state diff (src-tl/node/fetch_state.sh X/Y lines,
# src-tl/node/writeset.awk). Finds divergences far ahead of a from-genesis
# replay (scripts/node-replay/run.sh); state roots need the full state and
# are that replay's job.
# usage: scripts/node-replay/sample.sh <tlc> <rpc url> <first> <last> <stride> [out dir]
# env: IMP (a built import driver), JOBS (streams, default 3), REQ (blocks per
#      request, default 4), BOUNDARY (default 4; 0: no fork blocks),
#      BLOCKS (a file of block numbers, one per line, checked instead of
#      the strided and fork blocks)
# Prints "<block> <txs> match|unavailable|FAIL <slots> <accounts> <bad>" per
# block, then a summary;
# a failing block's vector and import output stay in <out dir>. Exits 1 on a
# FAIL.
set -eu
TLC=$1; RPC=$2; FIRST=$3; LAST=$4; STRIDE=$5; OUT=${6:-$(mktemp -d)}
D=$(dirname "$0"); R=$D/../..
JOBS=${JOBS:-3}; BOUNDARY=${BOUNDARY:-4}; export REQ=${REQ:-4}
mkdir -p "$OUT"
IMP=${IMP:-}
if [ -z "$IMP" ]; then IMP=$OUT/import; (cd "$R" && sh scripts/node-witness/build-import.sh "$TLC" "$IMP"); fi
rpc() { curl -sf -m 60 -X POST -H 'content-type: application/json' --data "$1" "$RPC"; }
CHAIN=$(printf '%d' "$(rpc '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' | jq -r .result)")
ts() { printf '%d' "$(rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$(printf '0x%x' "$1")\",false]}" | jq -r .result.timestamp)"; }
# the block list: strided, then each fork's first blocks inside first..last
n=$FIRST; : > "$OUT/blocks"
if [ -n "${BLOCKS:-}" ]; then cp "$BLOCKS" "$OUT/blocks"; BOUNDARY=0; n=$((LAST + 1)); fi
while [ "$n" -le "$LAST" ]; do echo "$n" >> "$OUT/blocks"; n=$((n + STRIDE)); done
if [ "$BOUNDARY" -gt 0 ]; then
  for t in $(rpc '{"jsonrpc":"2.0","id":1,"method":"tempo_forkSchedule","params":[]}' | jq -r '.result.schedule[].activationTime' | sort -un); do
    lo=$FIRST; hi=$LAST
    [ "$(ts "$hi")" -ge "$t" ] || continue
    [ "$(ts "$lo")" -lt "$t" ] || continue
    while [ "$lo" -lt "$hi" ]; do mid=$(( (lo + hi) / 2 )); if [ "$(ts "$mid")" -ge "$t" ]; then hi=$mid; else lo=$((mid + 1)); fi; done
    k=0; while [ "$k" -lt "$BOUNDARY" ] && [ $((lo + k)) -le "$LAST" ]; do echo $((lo + k)) >> "$OUT/blocks"; k=$((k + 1)); done
  done
fi
sort -un "$OUT/blocks" -o "$OUT/blocks"
# stream j checks the blocks on lines j, j + JOBS, ...
one() { b=$1; W=$2
  { echo "C $CHAIN"; PRE=1 sh "$R/src-tl/node/fetch.sh" "$RPC" "$b" 1; } > "$W/p" 2> /dev/null \
    && sh "$R/src-tl/node/fetch_state.sh" "$RPC" "$W/p" > "$W/v" 2> /dev/null || { echo "$b - fetch_failed"; return 0; }
  "$IMP" < "$W/v" > "$W/o" 2>&1 || true
  ntx=$(awk '$1 == "B" { print $4 }' "$W/v")
  set -- $(awk -v B="$b" -f "$R/src-tl/node/writeset.awk" "$W/v" "$W/o")
  if [ "$1" = ok ]; then echo "$b $ntx match $2 $3 0"
  elif [ "$4" = 0 ] && grep -q '^unavailable .* exec=[1-9]' "$W/o"; then echo "$b $ntx unavailable $2 $3 0"
  else echo "$b $ntx FAIL $2 $3 $4 $(grep '^reject ' "$W/o" | head -n 1)"; cp "$W/v" "$OUT/$b.txt"; cp "$W/o" "$OUT/$b.out"; fi
}
j=0; PIDS=""
while [ "$j" -lt "$JOBS" ]; do
  ( W=$(mktemp -d); awk -v j="$j" -v n="$JOBS" '(NR - 1) % n == j' "$OUT/blocks" | while read -r b; do one "$b" "$W"; done > "$OUT/res.$j"; rm -rf "$W" ) &
  PIDS="$PIDS $!"; j=$((j + 1))
done
wait $PIDS
sort -n "$OUT"/res.* > "$OUT/results"; rm -f "$OUT"/res.*
cat "$OUT/results"
awk '{ c[$3]++; t += ($2 == "-" ? 0 : $2); sl += $4; ac += $5 } END { printf "sample blocks=%d txs=%d slots=%d accounts=%d match=%d unavailable=%d fail=%d fetch_failed=%d\n", NR, t, sl, ac, c["match"], c["unavailable"], c["FAIL"], c["fetch_failed"] }' "$OUT/results"
! grep -q ' FAIL' "$OUT/results"
