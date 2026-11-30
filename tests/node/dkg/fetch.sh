#!/bin/sh
# Fetches one T15 DKG boundary vector (tests/node/dkg/run.sh's format) from
# an RPC: the block's header extra data and every ValidatorConfigV2 slot the
# check reads in the parent state (eth_getStorageAt at number - 1, an archive
# read). The slots come from the check itself: drivers/node_dkg.tl run with
# the argument need prints "N <slot>" for each slot the case lacks, and this
# repeats until it asks for none.
# usage: tests/node/dkg/fetch.sh <node_dkg driver> <rpc> <name> <number> [<epoch length>]
#   e.g. tests/node/dkg/fetch.sh /tmp/dkg https://rpc.tempo.xyz presto_48859199 48859199 | gzip -n > tests/node/dkg/presto_48859199.txt.gz
# (run.sh with KEEP=<dir> leaves the built driver in <dir>/dkg). Needs curl and jq.
set -eu
DRV=$1; RPC=$2; NAME=$3; N=$4; EL=${5:-21600}
A=0xcccccccc00000000000000000000000000000001
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
rpc() { curl -sS -m 120 --retry 5 --retry-delay 2 -X POST -H 'content-type: application/json' "$RPC" -d @"$1"; }
printf '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x%x",false]}' "$N" > "$W/req"
X=$(rpc "$W/req" | jq -r '.result.extraData')
[ -n "$X" ] && [ "$X" != null ] || { echo "fetch.sh: no block $N" >&2; exit 1; }
P=$(printf '0x%x' $((N - 1)))
{ echo "V $NAME $N $EL"; echo "E $X"; } > "$W/v"
i=0
while [ $i -lt 64 ]; do
  "$DRV" need < "$W/v" | sed -n 's/^N //p' | sort -u > "$W/need"
  [ -s "$W/need" ] || break
  jq -R -s 'split("\n") | map(select(length > 0))' "$W/need" > "$W/need.json"
  jq --arg a "$A" --arg p "$P" 'to_entries
    | map({jsonrpc: "2.0", id: .key, method: "eth_getStorageAt", params: [$a, .value, $p]})' "$W/need.json" > "$W/req"
  rpc "$W/req" > "$W/resp"
  jq -r --slurpfile n "$W/need.json" --arg a "$A" 'sort_by(.id) | .[]
    | if .result == null then error("no result for a slot") else "S \($a) \($n[0][.id]) \(.result)" end' "$W/resp" >> "$W/v"
  i=$((i + 1))
done
[ $i -lt 64 ] || { echo "fetch.sh: slots did not settle" >&2; exit 1; }
cat "$W/v"
