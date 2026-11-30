#!/bin/bash
# tests/xe/big.sh's comparison (tests/node/pipe_devnet/run.sh STORE_HOOK):
# REF (the STATE_FILES=full validator that replayed the xe validator's block
# store) answers on port $1 for the block tests/xe/big_send.sh read as the
# biggest ($2.bigb.json's number): eth_getBlockByNumber with its
# transactions and eth_getBlockReceipts, saved as $2.refb.json and
# $2.refr.json, must be the same JSON as the xe validator's ($2.bigb.json,
# $2.bigr.json) once key order is normalized (jq -S); else the fields that
# differ (their names, with how many values differ) are listed.
# usage: big_ref.sh <REF's rpc port> <prefix>
set -eu
PORT=$1; PFX=$2
fail=0
ok() { echo "big_ref: ok   $*"; }
bad() { echo "big_ref: FAIL $*"; fail=1; }
call() { printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}' "$1" "$2" | curl -sf -m 120 -X POST -H 'content-type: application/json' --data-binary @- "http://127.0.0.1:$PORT"; }
bx=$(jq -r '.number // empty' "$PFX.bigb.json" 2> /dev/null || :)
[ -n "$bx" ] || { bad "no block read from the xe validator ($PFX.bigb.json)"; exit 1; }
bn=$((bx))
call eth_getBlockByNumber "[\"$bx\",true]" | jq '.result' > "$PFX.refb.json" || :
call eth_getBlockReceipts "[\"$bx\"]" | jq '.result' > "$PFX.refr.json" || :
# same <what> <xe's> <REF's>
same() {
  local ty; ty=$(jq -r 'type' "$2" 2> /dev/null || :)
  case $ty in object|array) ;; *) bad "$1: no answer from the xe validator to compare"; return ;; esac
  if [ "$(jq -r 'type' "$3" 2> /dev/null || :)" != "$ty" ]; then bad "$1: REF answered $(head -c 120 "$3")"; return; fi
  jq -S . "$2" > "$2.s"; jq -S . "$3" > "$3.s"
  if cmp -s "$2.s" "$3.s"; then ok "$1: the xe validator's and REF's answers are the same JSON ($(wc -c < "$2.s") bytes)"
  else
    # the leaves that differ, grouped by field name: "<field> <count>"
    jq -c 'tostream | select(length == 2)' "$2" | sort > "$2.leaves"
    jq -c 'tostream | select(length == 2)' "$3" | sort > "$3.leaves"
    d=$(comm -3 "$2.leaves" "$3.leaves" | jq -r '.[0] | map(if type == "number" then "[]" else . end) | join(".")' | sort | uniq -c | sort -rn | head -n 8 | awk '{ printf "%s%s (%d)", s, $2, $1; s = ", " }')
    bad "$1: the xe validator's and REF's answers differ: $d"
  fi
}
same "block $bn with its transactions" "$PFX.bigb.json" "$PFX.refb.json"
same "block $bn's receipts" "$PFX.bigr.json" "$PFX.refr.json"
exit $fail
