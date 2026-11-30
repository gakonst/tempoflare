#!/bin/sh
# State-diff vectors for the stateless state root driver (drivers/node_state.tl):
# the lines of a witness vector file (node/fetch_witness.sh) with, before each
# block's R line,
#   H <parent state root> <state root> <parent hash>
#   X <addr> <balance32> <nonce> <code>    account after the block
#   Y <addr> <slot32> <value32>            slot after the block
#   Z <addr>                               account destroyed
# from eth_getBlockByNumber (N, N-1) and debug_traceBlockByNumber with the
# prestateTracer in diffMode, the txs' diffs folded in order.
# usage: fetch_state.sh <rpc url> <witness vectors> > state_vectors.txt
set -eu
RPC=$1; IN=$2
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
awk '$1 == "B" { print $2 }' "$IN" > "$T/nums"
split -l 20 "$T/nums" "$T/c."
for c in "$T"/c.*; do
  jq -R -s -c 'def hx: if . < 16 then ["0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"][.] else ((. / 16 | floor) | hx) + (["0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"][. % 16]) end;
    split("\n") | map(select(length > 0) | tonumber) | map(. as $n |
      {jsonrpc: "2.0", id: ($n * 4), method: "eth_getBlockByNumber", params: [("0x" + ($n | hx)), false]},
      {jsonrpc: "2.0", id: ($n * 4 + 1), method: "eth_getBlockByNumber", params: [("0x" + (($n - 1) | hx)), false]},
      {jsonrpc: "2.0", id: ($n * 4 + 2), method: "debug_traceBlockByNumber", params: [("0x" + ($n | hx)), {tracer: "prestateTracer", tracerConfig: {diffMode: true}}]})' "$c" > "$c.json"
done
ls "$T"/c.*.json | xargs -P 4 -I{} sh -c '
  tries=0
  until curl -sf -m 300 -X POST -H "content-type: application/json" --data @{} "$0" > {}.out && jq -e "all(.[]; .result != null)" {}.out > /dev/null; do
    tries=$((tries+1)); [ $tries -lt 60 ] || { echo "state fetch failed: {} $(head -c 300 {}.out)" >&2; exit 1; }; sleep 2
  done' "$RPC"
cat "$T"/c.*.json.out | jq -r -s '
  def pad64: ltrimstr("0x") | if length < 64 then ("0" * (64 - length)) + . else . end;
  def num: if type == "number" then . else (ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 elif $c >= 65 then $c - 55 else $c - 48 end))) end;
  add | group_by((.id / 4) | floor) | .[] | sort_by(.id) | ((.[0].id / 4) | floor) as $n
  | .[0].result as $b | .[1].result as $p | .[2].result as $t
  | "H \($n) \($p.stateRoot) \($b.stateRoot) \($b.parentHash)",
    (reduce ($t // [])[] as $x ({};
      ($x.result.pre // {}) as $pre | ($x.result.post // {}) as $post
      | reduce ((($pre | keys) + ($post | keys)) | unique)[] as $a (.;
          if ($post | has($a)) then
            ((if (.[$a] // {dead: true}).dead then {balance: ($pre[$a].balance // "0x0"), nonce: ($pre[$a].nonce // 0), code: ($pre[$a].code // "0x"), storage: {}} else .[$a] end)) as $cur
            | .[$a] = ($cur | .dead = false
                | (if ($post[$a] | has("balance")) then .balance = $post[$a].balance else . end)
                | (if ($post[$a] | has("nonce")) then .nonce = $post[$a].nonce else . end)
                | (if ($post[$a] | has("code")) then .code = $post[$a].code else . end)
                | .storage = (.storage + (($pre[$a].storage // {}) | map_values("0x0")) + ($post[$a].storage // {})))
          else .[$a] = {dead: true, storage: {}} end))
     | to_entries[] | .key as $a
     | if .value.dead then "Z \($a)" else
         "X \($a) \(.value.balance | pad64) \(.value.nonce | num) \(.value.code)",
         (.value.storage | to_entries[] | "Y \($a) \(.key | pad64) \(.value | pad64)") end)' > "$T/h"
awk -v H="$T/h" '
  BEGIN { while ((getline l < H) > 0) { if (substr(l, 1, 2) == "H ") { split(l, f, " "); n = f[2]; h[n] = h[n] "H " f[3] " " f[4] " " f[5] "\n" } else h[n] = h[n] l "\n" } }
  $1 == "B" { b = $2 }
  $1 == "R" { printf "%s", h[b] }
  { print }' "$IN"

