#!/bin/sh
# Fetches Tempo blocks for the node drivers as vector lines:
#   B <number> <hash> <ntx>
#   T <tx hash>                      per tx
#   F <sender>                       after each T, with FROM=1
#   A <addr> <balance32> <nonce> <code>   with PRE=1: the state before the
#   S <addr> <slot32> <value32>          block of every account and slot it
#                                        touches (prestateTracer, first
#                                        appearance per block), except the
#                                        accounts that did not exist before
#                                        the block: a tx's prestate leaves
#                                        out an account it brings into being
#                                        (a new sender, a created contract)
#                                        or lists it as it is after the tx,
#                                        so a later tx would show its nonce,
#                                        code and slots after the first; the
#                                        diffMode prestateTracer names them
#                                        (in a tx's post, not its pre)
#   R <debug_getRawBlock hex>
#   C <chain id>                     first, with CHAIN=1 (eth_chainId; the
#                                    import driver assumes 4217 without it)
# usage: [CHAIN=1] [FROM=1] [PRE=1] fetch.sh <rpc url> <first block> <count> [stride] > vectors.txt
# JSON-RPC batches of eth_getBlockByNumber, debug_getRawBlock and (PRE=1)
# debug_traceBlockByNumber (prestateTracer, plain and diffMode), REQ blocks per
# request (default 20; full blocks' traces want fewer).
set -eu
RPC=$1; FIRST=$2; COUNT=$3; STRIDE=1; FULL=false; PRE=${PRE:-0}; K=2; REQ=${REQ:-20}
if [ $# -ge 4 ]; then STRIDE=$4; fi
if [ "${FROM:-0}" = 1 ]; then FULL=true; fi
if [ "$PRE" = 1 ]; then K=4; fi
if [ "${CHAIN:-0}" = 1 ]; then
  printf 'C %d\n' "$(curl -sf -m 60 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "$RPC" | jq -r .result)"
fi
i=0
while [ "$i" -lt "$COUNT" ]; do
  req="["; sep=""; j=0
  while [ "$j" -lt "$REQ" ] && [ "$i" -lt "$COUNT" ]; do
    n=$(printf '0x%x' $((FIRST + i * STRIDE)))
    req="$req$sep{\"jsonrpc\":\"2.0\",\"id\":$((K*i)),\"method\":\"eth_getBlockByNumber\",\"params\":[\"$n\",$FULL]},{\"jsonrpc\":\"2.0\",\"id\":$((K*i+1)),\"method\":\"debug_getRawBlock\",\"params\":[\"$n\"]}"
    if [ "$PRE" = 1 ]; then
      req="$req,{\"jsonrpc\":\"2.0\",\"id\":$((K*i+2)),\"method\":\"debug_traceBlockByNumber\",\"params\":[\"$n\",{\"tracer\":\"prestateTracer\"}]}"
      req="$req,{\"jsonrpc\":\"2.0\",\"id\":$((K*i+3)),\"method\":\"debug_traceBlockByNumber\",\"params\":[\"$n\",{\"tracer\":\"prestateTracer\",\"tracerConfig\":{\"diffMode\":true}}]}"
    fi
    sep=","; i=$((i+1)); j=$((j+1))
  done
  req="$req]"
  tries=0
  # retries ride out the RPC's rate limit (HTTP 429, or per-call errors)
  until out=$(curl -sf -m 120 -X POST -H 'content-type: application/json' --data "$req" "$RPC") && printf '%s' "$out" | jq -e 'all(.[]; .result != null)' > /dev/null; do
    tries=$((tries+1)); [ "$tries" -lt 60 ] || { echo "fetch failed" >&2; exit 1; }; sleep 2
  done
  printf '%s' "$out" | jq -r --argjson k "$K" '
    def pad64: ltrimstr("0x") | if length < 64 then ("0" * (64 - length)) + . else . end;
    def hexnum: ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 elif $c >= 65 then $c - 55 else $c - 48 end));
    def chunks($n): range(0; length; $n) as $i | .[$i:$i + $n];
    sort_by(.id) | chunks($k) | (.[0].result) as $b | (.[1].result) as $r | (if $k == 4 then .[2].result else [] end) as $t
    | (if $k == 4 then [.[3].result[]?.result | ((.post // {}) | keys) - ((.pre // {}) | keys) | .[] | {key: ascii_downcase, value: true}] | from_entries else {} end) as $new
    | "B \($b.number | hexnum) \($b.hash) \($b.transactions | length)",
      ($b.transactions[] | if type == "object" then "T \(.hash)\nF \(.from)" else "T \(.)" end),
      (($t // []) | reduce .[] as $x ({}; reduce (($x.result // {}) | to_entries[]) as $e (.;
          (if has($e.key) then . else .[$e.key] = {balance: ($e.value.balance // "0x0"), nonce: ($e.value.nonce // 0), code: ($e.value.code // "0x"), storage: {}} end)
          | .[$e.key].storage |= (reduce ((($e.value.storage // {}) | to_entries)[]) as $s (.; if has($s.key) then . else .[$s.key] = $s.value end))))
        | to_entries[] | select($new[.key | ascii_downcase] | not) | .key as $a
        | "A \($a) \(.value.balance | pad64) \(.value.nonce) \(.value.code)",
          (.value.storage | to_entries[] | "S \($a) \(.key | pad64) \(.value | pad64)")),
      "R \($r)"'
done
