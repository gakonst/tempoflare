#!/bin/sh
# WebSocket subscriptions on the follower (src-tl/node/rpc_ws.tl over
# rpc_http.tl) against the Rust tempo node, offline. First SHA-1 and the
# Sec-WebSocket-Accept vectors (drivers/ws_sha1_check.tl), and a notification
# as large as one response (drivers/rpc_ws_big_check.tl). Then the follower
# listens on a free port and imports the dev chain of input.txt.gz up to its
# first transaction; drivers/ws_client.tl connects, runs client.txt
# (newHeads twice, logs without a filter, by address and by topics,
# newPendingTransactions as hashes and full, an unsubscribe of the second
# newHeads, then errors), the rest of the input follows (the raw
# transactions as J lines between their blocks: pending announcements, a
# nonce gap and the transaction that fills it) and every frame the client
# gets must match expected.txt.gz, what the same client got from tempo
# v1.18.3: responses by request id, notifications in order per
# subscription, subscription ids mapped by the request that made them.
# regen.sh rebuilds the fixture. Last, reorg/run.sh: a reorg in the
# follower's input against reth's reorg rules over two Rust chains.
# usage: tests/node/rpc_ws/run.sh <tlc>   (from the repository root)
set -eu
TLC=$1
D=tests/node/rpc_ws
S=src-tl
OUT=$(mktemp -d)
FPID=; CPID=
trap '[ -z "$FPID" ] || kill $FPID 2> /dev/null; [ -z "$CPID" ] || kill $CPID 2> /dev/null; rm -rf "$OUT"' EXIT
"$TLC" build0 $S/rt.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/hex.tl $S/crypto/sha1.tl $S/node/ws.tl $S/drivers/ws_sha1_check.tl -o "$OUT/sha" > /dev/null
"$OUT/sha"
# a notification as large as one response (drivers/rpc_ws_big_check.tl):
# one frame of its whole length, nothing written past the notification buffer
STATE_FILES=full DRIVER=$S/drivers/rpc_ws_big_check.tl sh scripts/node-follow/build.sh "$TLC" "$OUT/big" > /dev/null
n=$("$OUT/big" 2> "$OUT/bigf" | sed -n 's/^nb: ok //p')
[ -n "$n" ] && [ "$(wc -c < "$OUT/bigf")" -eq $((n + 12)) ] || { echo "rpc_ws: large notification failed" >&2; exit 1; }
rm -f "$OUT/big" "$OUT/bigf"
echo "nb: ok $n"
"$TLC" build0 $S/rt.tl $S/crypto/sha1.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/hex.tl $S/node/ws.tl $S/drivers/ws_client.tl -o "$OUT/wsc" > /dev/null
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$OUT/follow" > /dev/null
gzip -dc "$D/input.txt.gz" > "$OUT/in"
gzip -dc "$D/expected.txt.gz" > "$OUT/rust"
first=$(grep -n '^J ' "$OUT/in" | head -1 | cut -d: -f1)
PORT=$((20000 + $$ % 20000))
mkfifo "$OUT/fin" "$OUT/cin"
"$OUT/follow" < "$OUT/fin" > "$OUT/log" 2>&1 & FPID=$!
exec 4> "$OUT/fin"
{ echo "H $PORT"; head -n $((first - 1)) "$OUT/in"; } >&4
# fragmented requests at the genesis head (frag.txt: 1 to 40 fragments, a
# ping after the first, then a continuation outside a message), every frame
# and pong as tempo v1.18.3's dev node sent them (frag_expected.txt, ending
# with its close 1000); then the syncing subscription, whose id and first
# notification (false: a synced node) are what rpc.tempo.xyz sent
# (sync_expected.txt), ids aside
"$OUT/wsc" "$PORT" < "$D/frag.txt" > "$OUT/frag" || true
printf '%s\nW 2 5000\nQ\n' 'S {"jsonrpc":"2.0","id":1,"method":"eth_subscribe","params":["syncing"]}' | "$OUT/wsc" "$PORT" > "$OUT/sync" || true
fok=$(paste -d '\t' "$D/frag_expected.txt" "$OUT/frag" | awk -F '\t' '$1 == $2' | wc -l)
fn=$(wc -l < "$D/frag_expected.txt")
cmp -s "$D/frag_expected.txt" "$OUT/frag" || { echo "rpc_ws: fragments differ"; diff "$D/frag_expected.txt" "$OUT/frag" | cut -c1-300 | head -10; }
sid() { sed 's/"0x[0-9a-f]\{1,32\}"/"<id>"/g' "$1"; }
sid "$D/sync_expected.txt" > "$OUT/sr"; sid "$OUT/sync" > "$OUT/st"
cmp -s "$OUT/sr" "$OUT/st" || { echo "rpc_ws: syncing differs"; cat "$OUT/sync"; }
echo "rpc_ws: fragments $fok/$fn lines match, syncing $(paste -d '\t' "$OUT/sr" "$OUT/st" | awk -F '\t' '$1 == $2' | wc -l)/2"
"$OUT/wsc" "$PORT" < "$OUT/cin" > "$OUT/tl" & CPID=$!
exec 3> "$OUT/cin"
sed -n '1,/^W 7 /p' "$D/client.txt" >&3
n=0; while [ "$(grep -c '"id":' "$OUT/tl" || true)" -lt 7 ] && [ $n -lt 200 ]; do sleep 0.1; n=$((n + 1)); done
S7=$(grep '"id":7,' "$OUT/tl" | sed 's/^M //' | jq -r .result)
sed -n '/^W 7 /,$p' "$D/client.txt" | tail -n +2 | sed "s/@7@/$S7/g" >&3
tail -n +$first "$OUT/in" >&4
echo "W $(wc -l < "$OUT/rust") 20000" >&3
echo Q >&3
exec 3>&-
wait $CPID || true
CPID=
exec 4>&-
wait $FPID || true
FPID=
# canonical form: responses sorted by id, then each subscription's
# notifications in order, its id replaced by the request id that made it
canon() {
  sed 's/^M //' "$1" | jq -sc '
    (map(select(.id != null and (.result | type) == "string" and (.result | startswith("0x")) and (.id <= 7))) | map({key: .result, value: ("S" + (.id | tostring))}) | from_entries) as $m
    | (map(select(.id != null)) | sort_by(.id) | .[]),
      (map(select(.method == "eth_subscription")) | map(.params.subscription |= ($m[.] // .)) | group_by(.params.subscription) | .[] | .[])' |
  sed 's/"result":"0x[0-9a-f]\{1,32\}"}$/"result":"<id>"}/'
}
canon "$OUT/rust" > "$OUT/rc"
canon "$OUT/tl" > "$OUT/tc"
nr=$(wc -l < "$OUT/rc"); nt=$(wc -l < "$OUT/tc")
ok=$(paste -d '\t' "$OUT/rc" "$OUT/tc" | awk -F '\t' '$1 == $2' | wc -l)
paste -d '\t' "$OUT/rc" "$OUT/tc" | awk -F '\t' '$1 != $2 && n++ < 3 { print "mismatch " NR ": rust " substr($1, 1, 300) " tl " substr($2, 1, 300) }'
kinds=$(sed -n 's/.*"params":{"subscription":"\(S[0-9]*\)".*/\1/p' "$OUT/rc" | sort | uniq -c | awk '{ printf "%s%s %s", sep, $2, $1; sep = ", " }')
echo "rpc_ws: $ok/$nr frames match ($nt from the follower; notifications per subscription: $kinds)"
main=0
[ "$ok" = "$nr" ] && [ "$nt" = "$nr" ] && cmp -s "$D/frag_expected.txt" "$OUT/frag" && cmp -s "$OUT/sr" "$OUT/st" || main=1
sh "$D/reorg/run.sh" "$TLC" || main=1
[ "$main" = 0 ]
