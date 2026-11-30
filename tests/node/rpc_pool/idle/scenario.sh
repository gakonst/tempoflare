#!/bin/sh
# The requests of tests/node/rpc_pool/idle (run by ../regen.sh with RPC, a
# fresh dev chain that mines nothing, and W): every transaction stays in the
# pool, so pending entries, promotions, replacements of pending entries and
# the pending nonce are seen at genesis.
set -eu
: "${RPC:?}" "${W:?}"
. "$(dirname "$0")/../lib.sh"
D1=$(cast calldata 'transfer(address,uint256)' $A1 1)
D3=$(cast calldata 'transfer(address,uint256)' $A3 7)
F="--gas-price 40gwei --priority-gas-price 1gwei"
G="--gas-limit 300000"
ask PH "$(j eth_newPendingTransactionFilter '')"
ask PF "$(j eth_newPendingTransactionFilter 'true')"
send q "$(mk --private-key $K0 --nonce 0 $G $F $P $D1)"
send q "$(mk --private-key $K0 --nonce 1 $G --legacy --gas-price 40gwei $P $D3)"
send q "$(mk --private-key $K0 --nonce 3 $G $F --access-list '[]' $P $D1)"
send q "$(mk --private-key $K1 --nonce 0 $G $F --tempo.fee-token $T1 $P $D1)"
send q "$(mk --private-key $K1 --nonce 0 $G $F --tempo.nonce-key 7 $P $D3)"
send q "$(mk --private-key $K1 --nonce 2 $G $F --tempo.nonce-key 7 $P $D3)"
send q "$(mk --private-key $K2 --tempo.expires 60 $G $F $P $D1)"
send q "$(mk --private-key $K3 --nonce 0 $G --gas-price 1gwei --priority-gas-price 0 $P $D1)"
ask - "$(j eth_getFilterChanges '"@PH@"')"
ask - "$(j eth_getFilterChanges '"@PF@"')"
pool
ask - "$(j eth_getTransactionCount "\"$A0\",\"pending\"")"
ask - "$(j eth_getTransactionCount "\"$A0\",\"latest\"")"
X=$(mk --private-key $K0 --nonce 0 $G $F $P $D1)
ask - "$(j eth_getTransactionByHash "\"$(cast keccak "$X")\"")"
# the gaps filled: promotions
send q "$(mk --private-key $K0 --nonce 2 $G $F $P $D3)"
send q "$(mk --private-key $K1 --nonce 1 $G $F --tempo.nonce-key 7 $P $D1)"
pool
ask - "$(j eth_getTransactionCount "\"$A0\",\"pending\"")"
# a pending entry replaced, underpriced and not
send q "$(mk --private-key $K0 --nonce 1 $G --legacy --gas-price 41gwei $P $D3)"
send q "$(mk --private-key $K0 --nonce 1 $G --legacy --gas-price 45gwei $P $D3)"
send q "$(mk --private-key $K1 --nonce 0 $G --gas-price 44gwei --priority-gas-price 2gwei --tempo.nonce-key 7 $P $D3)"
pool
