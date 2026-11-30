#!/bin/sh
# A reorg through the follower's JSON-RPC (src-tl/node/rpc.tl's store,
# rpc_ws.tl's subscriptions, rpc_filter.tl's polling filters), offline.
# input.txt.gz is two tempo v1.18.3 dev chains sharing their first 2 blocks
# (regen.sh): chain A's 5 blocks, then chain B's blocks 3..6, which the
# follower links to block 2 (link=reorg:3). The follower is the prestate
# build (each block's state from its A/S lines), so B's blocks execute on
# their own parent's state. drivers/ws_client.tl subscribes (client.txt:
# newHeads, logs, by address, by topic) after genesis, and the filter
# requests ride the input as J lines. Every frame and answer must be what
# regen.sh assembled from the two Rust chains' own answers by reth's reorg
# rules (removed logs of A's dropped blocks, oldest first, before B's; B's
# headers only; polling filters with no removed logs); filter and
# subscription ids are mapped from Rust's to the follower's.
# usage: tests/node/rpc_ws/reorg/run.sh <tlc>   (from the repository root)
set -eu
TLC=$1
D=tests/node/rpc_ws/reorg
S=src-tl
OUT=$(mktemp -d)
FPID=; CPID=
trap '[ -z "$FPID" ] || kill $FPID 2> /dev/null; [ -z "$CPID" ] || kill $CPID 2> /dev/null; rm -rf "$OUT"' EXIT
"$TLC" build0 $S/rt.tl $S/crypto/sha1.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/hex.tl $S/node/ws.tl $S/drivers/ws_client.tl -o "$OUT/wsc" > /dev/null
sh scripts/node-follow/build.sh "$TLC" "$OUT/follow" > /dev/null
gzip -dc "$D/input.txt.gz" > "$OUT/in"
gzip -dc "$D/expected_rpc.jsonl.gz" > "$OUT/rrpc"
gzip -dc "$D/expected_ws.txt.gz" > "$OUT/rws"
# genesis and the filters installed there, before the client subscribes
first=$(grep -n '^B 1 ' "$OUT/in" | head -1 | cut -d: -f1)
ninst=$(head -n $((first - 1)) "$OUT/in" | grep -c '^J ')
PORT=$((20000 + ($$ + 7) % 20000))
mkfifo "$OUT/fin" "$OUT/cin"
"$OUT/follow" < "$OUT/fin" > "$OUT/log" 2>&1 & FPID=$!
exec 4> "$OUT/fin"
{ echo "H $PORT"; head -n $((first - 1)) "$OUT/in"; } >&4
n=0; while [ "$(grep -c '^rpc ' "$OUT/log" || true)" -lt "$ninst" ] && [ $n -lt 200 ]; do sleep 0.1; n=$((n + 1)); done
# Rust's filter ids -> the follower's
grep '^rpc ' "$OUT/log" | cut -c5- | head -n "$ninst" | jq -r .result > "$OUT/tids"
head -n "$ninst" "$OUT/rrpc" | jq -r .result | paste -d ' ' - "$OUT/tids" | awk '{ printf "s/\"%s\"/\"%s\"/g\n", $1, $2 }' > "$OUT/ids.sed"
"$OUT/wsc" "$PORT" < "$OUT/cin" > "$OUT/tl" & CPID=$!
exec 3> "$OUT/cin"
cat "$D/client.txt" >&3
ns=$(grep -c '^S ' "$D/client.txt")
echo "W $ns 10000" >&3
n=0; while [ "$(grep -c '"id":' "$OUT/tl" || true)" -lt "$ns" ] && [ $n -lt 200 ]; do sleep 0.1; n=$((n + 1)); done
tail -n +$first "$OUT/in" | sed -f "$OUT/ids.sed" >&4
echo "W $(wc -l < "$OUT/rws") 20000" >&3
echo Q >&3
exec 3>&-
wait $CPID || true
CPID=
exec 4>&-
wait $FPID || true
FPID=
# the J answers, in order
grep '^rpc ' "$OUT/log" | cut -c5- > "$OUT/trpc"
sed -f "$OUT/ids.sed" "$OUT/rrpc" > "$OUT/rrpc2"
nr=$(wc -l < "$OUT/rrpc2"); nt=$(wc -l < "$OUT/trpc")
rok=$(paste -d '\t' "$OUT/rrpc2" "$OUT/trpc" | awk -F '\t' '$1 == $2' | wc -l)
paste -d '\t' "$OUT/rrpc2" "$OUT/trpc" | awk -F '\t' '$1 != $2 && n++ < 3 { print "rpc mismatch " NR ": rust " substr($1, 1, 300) " tl " substr($2, 1, 300) }'
# the frames: responses by id, then each subscription's notifications in
# order, its id replaced by the request that made it
canon() {
  grep '^M ' "$1" | sed 's/^M //' | jq -sc '
    (map(select(.id != null and (.result | type) == "string")) | map({key: .result, value: ("S" + (.id | tostring))}) | from_entries) as $m
    | (map(select(.id != null)) | sort_by(.id) | .[] | .result = "<id>"),
      (map(select(.method == "eth_subscription")) | map(.params.subscription |= ($m[.] // .)) | group_by(.params.subscription) | .[] | .[])'
}
canon "$OUT/rws" > "$OUT/rc"
canon "$OUT/tl" > "$OUT/tc"
wr=$(wc -l < "$OUT/rc"); wt=$(wc -l < "$OUT/tc")
wok=$(paste -d '\t' "$OUT/rc" "$OUT/tc" | awk -F '\t' '$1 == $2' | wc -l)
paste -d '\t' "$OUT/rc" "$OUT/tc" | awk -F '\t' '$1 != $2 && n++ < 3 { print "ws mismatch " NR ": rust " substr($1, 1, 300) " tl " substr($2, 1, 300) }'
rm=$(grep -c '"removed":true' "$OUT/rc" || true)
link=$(grep -o 'link=reorg:[0-9]*' "$OUT/log" | head -1)
echo "rpc_ws reorg ($link): $wok/$wr frames match ($wt from the follower, $rm removed logs), $rok/$nr filter answers match ($nt from the follower)"
[ "$wok" = "$wr" ] && [ "$wt" = "$wr" ] && [ "$rok" = "$nr" ] && [ "$nt" = "$nr" ]
