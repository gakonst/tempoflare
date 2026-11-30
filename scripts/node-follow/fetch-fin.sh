#!/bin/sh
# Captures finalization certificates for the offline fin test
# (tests/node/fin, drivers/node_fin.tl): C / E / K / Z / X lines.
# usage: scripts/node-follow/fetch-fin.sh <rpc url> <first> <count> [epoch length]
#   K  the extra data (DKG outcome) of the boundary block before first's
#      epoch: the last block of the previous epoch, or genesis
#   Z  <number> <block hash> <certificate> per block (consensus_getFinalization)
#   X  <number> <extra data> after the Z line of each boundary block inside
#      the range (the outcome for the next epoch)
set -eu
RPC=$1; FIRST=$2; COUNT=$3; L=${4:-21600}
rpc() { # method params-json -> result
  n=0
  until r=$(curl -sf -m 30 -X POST -H 'content-type: application/json' \
      --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC"); do
    n=$((n+1)); [ "$n" -lt 20 ] || { echo "rpc $1 failed" >&2; exit 1; }; sleep 1
  done
  printf '%s' "$r" | jq -r '.result'
}
extra() { rpc eth_getBlockByNumber "[\"$(printf '0x%x' "$1")\",false]" | jq -r '.extraData' | sed 's/^0x//'; }
echo "C $(printf '%d' "$(rpc eth_chainId '[]')")"
echo "E $L"
E=$((FIRST / L)); if [ "$E" -eq 0 ]; then B=0; else B=$((E * L - 1)); fi
echo "K $(extra $B)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
batch() { # method params-template(%d = height) first count -> json array
  req="["; sep=""; i=0
  while [ "$i" -lt "$4" ]; do
    req="$req$sep{\"jsonrpc\":\"2.0\",\"id\":$(($3 + i)),\"method\":\"$1\",\"params\":$(printf "$2" $(($3 + i)))}"
    sep=","; i=$((i+1))
  done
  n=0
  until curl -sf -m 60 -X POST -H 'content-type: application/json' --data "$req]" "$RPC"; do
    n=$((n+1)); [ "$n" -lt 20 ] || { echo "rpc batch failed" >&2; exit 1; }; sleep 1
  done
}
END=$((FIRST + COUNT)); N=$FIRST
while [ "$N" -lt "$END" ]; do
  K=20; [ $((N + K)) -le "$END" ] || K=$((END - N))
  # block hash and extra data from eth_getBlockByNumber (not the RPC's digest)
  batch eth_getBlockByNumber '["0x%x",false]' "$N" "$K" |
    jq -r 'sort_by(.id) | .[] | "\(.id) \(.result.hash) \(.result.extraData)"' | sed 's/ 0x/ /g' > "$T/b"
  batch consensus_getFinalization '[{"height":%d}]' "$N" "$K" |
    jq -r 'sort_by(.id) | .[] | "\(.id) \(.result.certificate)"' | sed 's/ 0x/ /g' > "$T/c"
  awk -v L="$L" 'NR == FNR { h[$1] = $2; x[$1] = $3; next }
    { print "Z", $1, h[$1], $2; if (($1 + 1) % L == 0) print "X", $1, x[$1] }' "$T/b" "$T/c"
  N=$((N + K))
done
