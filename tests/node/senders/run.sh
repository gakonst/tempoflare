#!/bin/sh
# Sender hints (scripts/node-replay/senders.sh, drivers/node_senders.tl,
# drivers/node_follow.tl N lines) over the pinned presto_t4 vector
# (20636954..20636973, stateless with its prestate), no network.
# usage: tests/node/senders/run.sh <tlc>   (from the repository root)
#  1. The vector through senders.sh with 3 workers: every R line of a block
#     with txs becomes an N line, in order, other lines pass through, and
#     the follower's blk and summary lines equal the plain run's; every
#     tx's sender came from a hint (senders hinted=<txs>).
#  2. Canary: one byte of the sender hint of 20636961's user tx (its first)
#     flipped: that block's verdict changes, the blocks before it do not.
#  3. Canary: that hint's status byte set to 1: the follower recovers that
#     sender itself, so the verdicts equal the plain run's, one tx fewer
#     hinted.
# Exits 1 on any failure.
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
sh scripts/node-follow/build.sh "$TLC" "$OUT/nf" > /dev/null
sh scripts/node-replay/senders.sh build "$TLC" "$OUT/sw"
gzip -dc tests/node/vectors/presto_t4.txt.gz > "$OUT/v.txt"
fail=0
ok() { if [ "$1" = 1 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi; }
# blk and summary lines without timings
lines() { grep -E '^(blk|summary) ' "$1" | sed -E -e 's/ us=[0-9]+ lag_ms=[0-9]+//' -e 's/ (wall_ms|blocks_per_s_x100|import_us_avg|lag_ms_avg|fin_us_avg|fin_us_max|mgas_per_s_x100)=[0-9]+//g'; }
"$OUT/nf" < "$OUT/v.txt" > "$OUT/plain.log"
sh scripts/node-replay/senders.sh run "$OUT/sw" 3 < "$OUT/v.txt" > "$OUT/n.txt"
"$OUT/nf" < "$OUT/n.txt" > "$OUT/hint.log"
NT=$(awk '/^B / { n += $4 } END { print n }' "$OUT/v.txt")
NB=$(awk '/^B / && $4 > 0 { n++ } END { print n }' "$OUT/v.txt")
NN=$(grep -c '^N ' "$OUT/n.txt")
[ "$NN" = "$NB" ] && ok 1 "the $NB blocks with txs became N lines" || ok 0 "the $NB blocks with txs became N lines ($NN)"
grep -v '^R ' "$OUT/v.txt" > "$OUT/v.rest"; grep -v '^[NR] ' "$OUT/n.txt" | grep . > "$OUT/n.rest" || true
cmp -s "$OUT/v.rest" "$OUT/n.rest" && ok 1 "other lines pass through in order" || ok 0 "other lines pass through in order"
lines "$OUT/plain.log" > "$OUT/plain.l"; lines "$OUT/hint.log" > "$OUT/hint.l"
cmp -s "$OUT/plain.l" "$OUT/hint.l" && ok 1 "hinted run equals the plain run ($(tail -n 1 "$OUT/plain.l" | cut -d' ' -f1-3))" || ok 0 "hinted run equals the plain run"
grep -q "^senders hinted=$NT$" "$OUT/hint.log" && ok 1 "senders hinted=$NT" || ok 0 "senders hinted=$NT ($(grep '^senders' "$OUT/hint.log"))"
# 2: the first tx's sender (hint bytes 1..20: hex digits 3..42) of 20636961
awk '/^B / { b = $2 } /^N / && b == 20636961 { c = substr($2, 10, 1); $2 = substr($2, 1, 9) ((c == "0") ? "1" : "0") substr($2, 11) } { print }' "$OUT/n.txt" > "$OUT/nbad.txt"
"$OUT/nf" < "$OUT/nbad.txt" > "$OUT/bad.log" || true
lines "$OUT/bad.log" > "$OUT/bad.l"
B61=$(grep '^blk 20636961 ' "$OUT/bad.l" || true); P61=$(grep '^blk 20636961 ' "$OUT/plain.l" || true)
[ -n "$B61" ] && [ "$B61" != "$P61" ] && ok 1 "flipped sender hint: 20636961 differs ($(echo "$B61" | grep -oE 'code=[^ ]*' || echo "$B61" | cut -c1-80))" || ok 0 "flipped sender hint: 20636961 differs"
grep -v '^blk 20636961 \|^summary' "$OUT/bad.l" | grep -E '^blk 2063695[4-9] |^blk 20636960 ' > "$OUT/bad.pre"
grep -E '^blk 2063695[4-9] |^blk 20636960 ' "$OUT/plain.l" > "$OUT/plain.pre"
cmp -s "$OUT/bad.pre" "$OUT/plain.pre" && ok 1 "blocks before it unchanged" || ok 0 "blocks before it unchanged"
# 3: status byte of 20636961's first hint set (and its sender zeroed)
awk '/^B / { b = $2 } /^N / && b == 20636961 { $2 = "01" "0000000000000000000000000000000000000000" substr($2, 43) } { print }' "$OUT/n.txt" > "$OUT/nst.txt"
"$OUT/nf" < "$OUT/nst.txt" > "$OUT/st.log"
lines "$OUT/st.log" > "$OUT/st.l"
cmp -s "$OUT/plain.l" "$OUT/st.l" && grep -q "^senders hinted=$((NT - 1))$" "$OUT/st.log" && ok 1 "status 1 hint recovered by the follower" || ok 0 "status 1 hint recovered by the follower"
[ "$fail" = 0 ] && echo "senders: all ok" || { echo "senders: FAILED"; exit 1; }
