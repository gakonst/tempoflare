#!/bin/sh
# The tl validators' own blocks on the mixed devnet: for every proposal a
# full-state tl validator printed ("P <view> <number> <digest>[ t=<txs>]
# b=<ms>[ ...]", node/val_glue.tl), whether the block at <number> on a tempo
# node's RPC is that digest (built by the tl validator, accepted and
# finalized by the network) and how many transactions it carries. One line
# per tl validator:
#   <name> proposed=<P lines> with_txs=<those with t=> txs=<their sum>
#          final=<canonical at their height> final_with_txs=.. final_txs=..
#          other=<another block at the height> pending=<height not final yet>
#          fail=<P ... fail lines> reproposed=<r>
#          build_ms_p50=.. build_ms_p99=.. build_ms_max=.. (b=, the build's
#          time; - for a validator that prints none)
# and with VERBOSE=1 a line per proposal that was not finalized. A digest
# that is "other" was notarized by nobody or nullified: grep the tempo
# validators' logs for it to see whether one refused it.
# usage: scripts/mixnet/proposals.sh [rpc url]
# env: MIXNET (default ~/mixnet/net), VERBOSE, FROM (a height: count only the
#      log from each validator's first proposal at or above it, such as a
#      soak's start)
set -eu
MIXNET=${MIXNET:-$HOME/mixnet/net}; RUN=$MIXNET/run
RPC=${1:-}
if [ -z "$RPC" ]; then
  for d in "$RUN"/*; do [ -f "$d/rpc" ] && [ "$(cat "$d/kind")" = tempo ] && { RPC=$(cat "$d/rpc"); break; }; done
fi
[ -n "$RPC" ] || { echo "proposals.sh: no tempo RPC" >&2; exit 2; }
fin=$(curl -sf -m 10 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}' "$RPC" | jq -r .result.number)
fin=$(printf '%d' "$fin")
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
for d in "$RUN"/*; do
  [ "$(cat "$d/kind" 2> /dev/null)" = tl-validator ] || continue
  n=$(basename "$d"); log=$(cat "$d/log")
  # from the first proposal at or above FROM on (fail lines carry no height)
  awk -v from="${FROM:-0}" '$1 == "P" && $3 != "fail" && $3 + 0 >= from + 0 { on = 1 } on' "$log" > "$T/log"
  awk '$1 == "P" && $3 != "fail" && $4 ~ /^(0x)?[0-9a-f]+$/ { t = 0; r = 0; for (i = 5; i <= NF; i++) { if ($i ~ /^t=/) t = substr($i, 3); if ($i == "r") r = 1 } print $3, $4, t, r }' "$T/log" > "$T/p"
  bms=$(awk '$1 == "P" && $3 != "fail" { for (i = 5; i <= NF; i++) if ($i ~ /^b=/) print substr($i, 3) }' "$T/log" | sort -n |
    awk '{ v[NR] = $1 } END { if (NR == 0) { print "- - -"; exit } print v[q(0.5)], v[q(0.99)], v[NR] } function q(f,  i) { i = int(NR * f); if (i < NR * f) i++; return i < 1 ? 1 : i }')
  nf=$(grep -c '^P [0-9]* fail' "$T/log" || :)
  # the reference's hash at each height, in batches
  awk '$4 == 0 { print $1 }' "$T/p" | sort -un > "$T/h"
  : > "$T/ref"
  split -l 200 "$T/h" "$T/b."
  for b in "$T"/b.*; do
    [ -s "$b" ] || continue
    q=$(awk 'BEGIN { printf "[" } { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (NR > 1 ? "," : ""), $1, $1 } END { printf "]" }' "$b")
    curl -sf -m 30 -X POST -H 'content-type: application/json' --data "$q" "$RPC" | jq -r '.[] | "\(.id) \(.result.hash // "-") \(.result.transactions | length)"' >> "$T/ref"
    rm -f "$b"
  done
  awk -v n="$n" -v fin="$fin" -v nf="$nf" -v vb="${VERBOSE:-}" -v bms="$bms" '
    NR == FNR { h[$1] = $2; c[$1] = $3; next }
    $4 == 1 { rp++; next }
    { p++; if ($3 > 0) { pt++; tx += $3 }
      d = $2; if (substr(d, 1, 2) != "0x") d = "0x" d
      if ($1 > fin) { pend++; next }
      if (h[$1] == d) { f++; if ($3 > 0) { ft++; ftx += $3 } }
      else { o++; if (vb != "") print n, "not final:", $1, d, "t=" $3, "chain", h[$1] }
    }
    END { split(bms, b, " "); printf "%s proposed=%d with_txs=%d txs=%d final=%d final_with_txs=%d final_txs=%d other=%d pending=%d fail=%d reproposed=%d build_ms_p50=%s build_ms_p99=%s build_ms_max=%s\n", n, p, pt, tx, f, ft, ftx, o, pend, nf, rp, b[1], b[2], b[3] }
  ' "$T/ref" "$T/p"
done
