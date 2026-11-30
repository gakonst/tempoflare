#!/bin/sh
# The requests of tests/node/rpc_pool/limits (regen.sh with RPC, a fresh dev
# chain that mines nothing, BLOCK_TIME=3600s, and W): Tempo's pool-only
# limits, each rejected by eth_sendRawTransaction before execution:
#  - oversized: a legacy transaction over reth's 128 KiB (oversized.sh, as
#    cast cannot carry its data);
#  - 0x76 field limits (validator.rs ensure_aa_field_limits): 257 access
#    list accounts, 257 storage keys in one entry;
#  - valid_after more than 120 s past the wall clock (an expiring nonce
#    valid after a year from now, checked before its execution); its
#    message holds the node's wall clock, which run.sh masks;
# and, beside them, a 100 000-byte legacy transaction and 256 access list
# accounts (inside the limits), accepted.
set -eu
: "${RPC:?}" "${W:?}"
. "$(dirname "$0")/../lib.sh"
# requests through stdin: an oversized transaction is longer than one argument may be
call() { printf '%s' "$1" | curl -s -m 30 -X POST -H 'content-type: application/json' --data-binary @- "$RPC"; }
D1=$(cast calldata 'transfer(address,uint256)' $A1 1)
F="--gas-price 40gwei --priority-gas-price 1gwei"
G="--gas-limit 3000000"
T=--tempo.fee-token
# al N K: an access list of N accounts with K storage keys each, as JSON
al() { awk -v n="$1" -v k="$2" 'BEGIN { printf "["; for (i = 0; i < n; i++) { printf "%s{\"address\":\"0x%040x\",\"storageKeys\":[", (i ? "," : ""), 4096 + i; for (j = 0; j < k; j++) printf "%s\"0x%064x\"", (j ? "," : ""), j; printf "]}" } print "]" }'; }
send q "$(sh "$(dirname "$0")/oversized.sh" $K0 0 131200)"
send q "$(sh "$(dirname "$0")/oversized.sh" $K0 0 100000 3000000)"
send q "$(mk --private-key $K1 --nonce 0 $G $F $T $T1 --access-list "$(al 257 0)" $P $D1)"
send q "$(mk --private-key $K1 --nonce 0 $G $F $T $T1 --access-list "$(al 1 257)" $P $D1)"
send q "$(mk --private-key $K1 --nonce 0 $G $F $T $T1 --access-list "$(al 256 1)" $P $D1)"
NOW=$(date +%s)
Y=$((NOW + 31536000))
send q "$(mk --private-key $K2 --tempo.expiring-nonce --tempo.valid-before $((Y + 10)) --tempo.valid-after $Y $G $F $P $D1)"
pool
