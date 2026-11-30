#!/bin/sh
# Every block a tempolang validator finalized, checked against a tempo node:
# reads the "F <view> <digest> ..." lines of each tl-validator node's log
# (MIXNET/run, scripts/mixnet/node.sh; up to its switch to an RPC follower)
# and looks every digest up with eth_getBlockByHash on RPC, in batches. A
# digest the tempo node does not know is a mismatch, and so are two
# different digests (of any nodes) at one height. Run it once the tempo
# node has caught up (after a stretch where only tempolang validators
# finalized, say).
# One line per node, then a total:
#   tl-audit <node> digests=<n> heights=<lo>..<hi> unknown=<u>
#   tl-audit total digests=<n> heights=<distinct> unknown=<u> forks=<f>
# usage: scripts/mixnet/tl-audit.sh <rpc url> [node ...]
# env: MIXNET (default ~/mixnet), BATCH (default 200)
# Exits 1 on any unknown digest or fork.
set -eu
RPC=$1; shift
D=$(cd "$(dirname "$0")" && pwd)
. "$D/reg.sh"
BATCH=${BATCH:-200}
[ $# -gt 0 ] || set -- $(for n in $(reg_names); do [ "$(reg_get "$n" kind)" = tl-validator ] && echo "$n"; done)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
: > "$W/all"
td=0; tu=0
for n in "$@"; do
  l=$(reg_get "$n" log) || l=$RUN/$n/out
  awk '/^tl-validator-full: removed; following/ { exit }
    $1 == "F" && length($3) == 64 && !($3 in s) { s[$3] = 1; print $3 }' "$l" > "$W/f"
  rm -f "$W"/b.*; split -l "$BATCH" "$W/f" "$W/b."
  : > "$W/r"
  for b in "$W"/b.*; do
    [ -s "$b" ] || continue
    awk 'BEGIN { printf "[" } { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByHash\",\"params\":[\"0x%s\",false]}", sep, NR, $1; sep = "," } END { print "]" }' "$b" > "$W/q"
    curl -s -m 60 -H 'content-type: application/json' --data @"$W/q" "$RPC" |
      jq -r 'sort_by(.id) | .[] | (.result.number // null) | if . == null then "null" else (ltrimstr("0x") | ascii_downcase | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end))) end' > "$W/a"
    paste -d ' ' "$b" "$W/a" >> "$W/r"
  done
  cat "$W/r" >> "$W/all"
  set -- $(awk '{ d++; if ($2 == "null" || $2 == "") { u++; next } h = $2 + 0; if (lo == "" || h < lo) lo = h; if (h > hi) hi = h }
    END { printf "%d %d %s %d\n", d, u, (lo == "" ? "-" : lo), hi + 0 }' "$W/r") "$@"
  echo "tl-audit $n digests=$1 heights=$3..$4 unknown=$2"
  td=$((td + $1)); tu=$((tu + $2)); shift 4
done
set -- $(awk '$2 != "null" && $2 != "" { if (!($2 in h)) { h[$2] = $1; k++ } else if (h[$2] != $1) f++ } END { printf "%d %d\n", k + 0, f + 0 }' "$W/all")
echo "tl-audit total digests=$td heights=$1 unknown=$tu forks=$2"
[ "$tu" = 0 ] && [ "$2" = 0 ]
