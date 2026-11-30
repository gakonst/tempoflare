#!/usr/bin/env bash
# A load run's blocks, read from an RPC while they land: every block from
# FIRST to the head, 50 to a JSON-RPC batch, one line each in OUT:
#   <number> <timestamp> <timestampMillis or ""> <txs> <gasUsed> <miner>
# (the bj scripts' ts.txt). It asks for each block's header and transaction
# count (eth_getHeaderByNumber, eth_getBlockTransactionCountByNumber), so a
# full block costs a header and a count rather than its 16k hashes; an RPC
# whose header lacks timestamp, gasUsed or miner gets eth_getBlockByNumber.
# With a STOP file it follows the head, polling every POLL seconds (default
# 2), until the file exists, then reads up to the head once more and ends.
# A block the RPC answers null for (evicted from its block ring, or not
# there yet) is asked again on the next poll, up to 3 times, then written to
# OUT.null and counted: a null is never dropped silently. Prints
#   blocks first=<n> last=<n> got=<n> null=<n> mode=header|block
# and exits 1 when a block stayed null (2: the RPC did not answer).
# usage: scripts/mixnet/blocks.sh <rpc url> <first> <out> [<stop file>]
set -u
RPC=$1; FIRST=$2; OUT=$3; STOP=${4:-}; POLL=${POLL:-2}
: > "$OUT"; : > "$OUT.null"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
post() { curl -sf -m 60 -X POST -H 'content-type: application/json' --data @"$1" "$RPC"; }
head_n() { curl -sf -m 10 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$RPC" | jq -r '.result // empty'; }
h=$(head_n) || h=; [ -n "$h" ] || { echo "blocks: rpc $RPC down"; exit 2; }
# header mode when the RPC's header has what the lines need
P=$(printf '{"jsonrpc":"2.0","id":1,"method":"eth_getHeaderByNumber","params":["0x%x"]}' "$((h))")
MODE=block
curl -sf -m 10 -X POST -H 'content-type: application/json' --data "$P" "$RPC" | jq -e '.result.timestamp and .result.gasUsed and .result.miner' > /dev/null 2>&1 && MODE=header
# fetch <numbers file>: appends the blocks it got to OUT, prints the numbers
# that answered null (or not at all)
fetch() {
  rm -f "$T"/part.*
  split -l 50 "$1" "$T/part."
  for p in "$T"/part.*; do
    if [ "$MODE" = header ]; then
      awk 'BEGIN { printf "[" } { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getHeaderByNumber\",\"params\":[\"0x%x\"]},{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockTransactionCountByNumber\",\"params\":[\"0x%x\"]}", (NR > 1 ? "," : ""), $1 * 2, $1, $1 * 2 + 1, $1 } END { printf "]" }' "$p" > "$T/q"
      post "$T/q" > "$T/r" || echo '[]' > "$T/r"
      jq -r '(map({key: (.id | tostring), value: .result}) | from_entries) as $m
        | .[] | select(.id % 2 == 0) | .id as $i | $m[($i | tostring)] as $h | $m[(($i + 1) | tostring)] as $c
        | if ($h == null or $c == null) then "N \($i / 2)" else "B \($i / 2) \($h.timestamp) \($h.timestampMillis // "") \($c) \($h.gasUsed) \($h.miner)" end' "$T/r" > "$T/o" 2> /dev/null || : > "$T/o"
    else
      awk 'BEGIN { printf "[" } { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (NR > 1 ? "," : ""), $1, $1 } END { printf "]" }' "$p" > "$T/q"
      post "$T/q" > "$T/r" || echo '[]' > "$T/r"
      jq -r '.[] | if .result == null then "N \(.id)" else "B \(.id) \(.result.timestamp) \(.result.timestampMillis // "") \(.result.transactions | length) \(.result.gasUsed) \(.result.miner)" end' "$T/r" > "$T/o" 2> /dev/null || : > "$T/o"
    fi
    # the count answers in hex: written decimal, as the block's transactions' length
    awk '$1 == "B" { c = $5; if (c ~ /^0x/) { x = tolower(substr(c, 3)); c = 0; for (i = 1; i <= length(x); i++) c = c * 16 + index("0123456789abcdef", substr(x, i, 1)) - 1 } print $2, $3, $4, c, $6, $7 }' "$T/o" >> "$OUT"
    awk 'NR == FNR { if ($1 == "B") got[$2] = 1; next } !($1 in got) { print $1 }' "$T/o" "$p"
  done
}
next=$FIRST; : > "$T/retry"
while :; do
  stop=0; [ -n "$STOP" ] && [ -e "$STOP" ] && stop=1
  h=$(head_n) || h=; h=$(( ${h:-0} ))
  { awk '{ print $1 }' "$T/retry"; [ "$h" -ge "$next" ] && seq "$next" "$h"; } > "$T/want"
  [ "$h" -ge "$next" ] && next=$((h + 1))
  : > "$T/nulls"; [ -s "$T/want" ] && fetch "$T/want" > "$T/nulls"
  # <number> <tries>: final after 3 tries or on the last pass
  awk 'NR == FNR { n[$1] = $2; next } { print $1, n[$1] + 1 }' "$T/retry" "$T/nulls" > "$T/r2"
  awk -v last="$stop" '$2 >= 3 || last == 1 { print $1 }' "$T/r2" >> "$OUT.null"
  awk -v last="$stop" '$2 < 3 && last == 0' "$T/r2" > "$T/retry"
  if [ -z "$STOP" ]; then [ -s "$T/retry" ] || break
  elif [ "$stop" = 1 ]; then break; fi
  sleep "$POLL"
done
sort -n -u -o "$OUT" "$OUT"; sort -n -u -o "$OUT.null" "$OUT.null"
nn=$(wc -l < "$OUT.null")
echo "blocks first=$FIRST last=$((next - 1)) got=$(wc -l < "$OUT") null=$nn mode=$MODE"
[ "$nn" = 0 ]
