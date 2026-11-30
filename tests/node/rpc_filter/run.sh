#!/bin/sh
# Polling filters (src-tl/node/rpc_filter.tl) against the Rust tempo node,
# offline. input.txt.gz is a one-node dev chain (tempo v1.18.3, a block per
# transaction: TIP-20 transfers of pathUSD, AlphaUSD and BetaUSD) from
# genesis, with the filter requests of scenario.sh as "J" lines after the
# block that was Rust's head when it answered them; expected.jsonl.gz holds
# Rust's answers. Filter ids are random in Rust and come from a fixed seed in
# the follower while it only reads J lines, so a first pass reads the
# follower's ids, the requests are rewritten to them (Rust's id of the n-th
# new filter becomes the follower's) and the second pass must answer every
# request exactly as Rust did, ids mapped the same way. regen.sh rebuilds
# the fixture. Other fixture directories of the same form (tests/node/rpc_pool
# and its idle chain) replay the same way with one follower build.
# usage: tests/node/rpc_filter/run.sh <tlc> [fixture dir...]   (from the repository root)
set -eu
TLC=$1
shift
[ $# -gt 0 ] || set -- tests/node/rpc_filter
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$OUT/follow" > /dev/null
fail=0
for D in "$@"; do
NAME=$(echo "$D" | sed 's|^tests/node/||; s|/|_|g')
gzip -dc "$D/input.txt.gz" > "$OUT/in"
gzip -dc "$D/expected.jsonl.gz" > "$OUT/rust"
sed -n 's/^J //p' "$OUT/in" | jq -r 'if type == "array" then "batch" else .method end' > "$OUT/m"
{ echo "H 0"; cat "$OUT/in"; } | "$OUT/follow" | grep '^rpc ' | cut -c5- > "$OUT/tl1"
# Rust's id -> the follower's, for every filter both installed
paste -d '\t' "$OUT/m" "$OUT/rust" "$OUT/tl1" | awk -F '\t' '$1 ~ /^eth_new.*Filter$/' | while IFS="$(printf '\t')" read -r m r t; do
  a=$(printf '%s' "$r" | jq -r '.result // empty'); b=$(printf '%s' "$t" | jq -r '.result // empty')
  [ -n "$a" ] && [ -n "$b" ] && printf 's/"%s"/"%s"/g\n' "$a" "$b"
done > "$OUT/ids.sed"
sed -f "$OUT/ids.sed" "$OUT/in" > "$OUT/in2"
sed -f "$OUT/ids.sed" "$OUT/rust" > "$OUT/rust2"
{ echo "H 0"; cat "$OUT/in2"; } | "$OUT/follow" > "$OUT/log"
grep '^rpc ' "$OUT/log" | cut -c5- > "$OUT/tl" || true
# a valid_after bound is the node's wall clock + 120 s when it answered
VA='s/is too far in the future (max allowed: [0-9]*)/is too far in the future (max allowed: <wall clock + 120>)/'
sed -i "$VA" "$OUT/tl" "$OUT/rust2"
blocks=$(grep -c '^blk [1-9]' "$OUT/log" || true)
sok=$(grep -c '^blk [1-9].* state=ok' "$OUT/log" || true)
nt=$(wc -l < "$OUT/tl"); nr=$(wc -l < "$OUT/rust2")
paste -d '\t' "$OUT/m" "$OUT/rust2" "$OUT/tl" | awk -F '\t' -v b="$blocks" -v s="$sok" -v nt="$nt" -v nr="$nr" -v name="$NAME" '
  { n[$1]++; t++; if ($2 == $3) { ok[$1]++; k++ } else if (bad++ < 5) print "mismatch " NR " " $1 ": rust " substr($2, 1, 300) " tl " substr($3, 1, 300) }
  END {
    for (m in n) printf "%s: %s %d/%d\n", name, m, ok[m], n[m] | "sort"
    close("sort")
    printf "%s: %d/%d match, blocks state=ok %d/%d\n", name, k, t, s, b
    if (nt != nr || k != t || s != b) exit 1
  }' || fail=1
done
exit $fail
