#!/bin/sh
# Sends requests.jsonl (scripts/node-rpc/queries.sh) to a JSON-RPC node,
# BATCH per batch (a batch the node refuses, such as one past a rate
# limit's burst, is retried request by request), and writes its responses
# one per line in request order.
# usage: scripts/node-rpc/record.sh <rpc url> <requests.jsonl> > responses.jsonl
# env: BATCH (default 10)
set -eu
RPC=$1; Q=$2; BATCH=${BATCH:-10}
H=$(mktemp -d); trap 'rm -rf "$H"' EXIT
send() { # body file -> 0 when the node answered it with a JSON array/object
  curl -sf -m 300 -X POST -H 'content-type: application/json' --data @"$1" "$RPC" > "$H/resp" && jq -e 'type == "array" or type == "object"' "$H/resp" > /dev/null
}
split -l "$BATCH" -d -a 6 "$Q" "$H/q."
for f in "$H"/q.*; do
  jq -sc . "$f" > "$H/req"
  n=0
  while ! send "$H/req"; do
    n=$((n+1)); [ "$n" -lt 4 ] || break; sleep 3
  done
  if [ "$n" -lt 4 ]; then jq -c 'sort_by(.id) | .[]' "$H/resp"; continue; fi
  while read -r line; do
    printf '%s' "$line" > "$H/one"
    n=0
    until send "$H/one"; do
      n=$((n+1)); [ "$n" -lt 30 ] || { echo "record: rpc failed" >&2; exit 1; }; sleep 3
    done
    jq -c . "$H/resp"
  done < "$f"
done
