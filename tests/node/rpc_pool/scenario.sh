#!/bin/sh
# The requests of tests/node/rpc_pool (run by regen.sh with RPC, a fresh dev
# chain mining a block per pending transaction, and W); lib.sh has the
# helpers.
set -eu
: "${RPC:?}" "${W:?}"
. "$(dirname "$0")/lib.sh"
D1=$(cast calldata 'transfer(address,uint256)' $A1 1)
D3=$(cast calldata 'transfer(address,uint256)' $A3 7)
F="--gas-price 40gwei --priority-gas-price 1gwei"
G="--gas-limit 300000"

ask PH "$(j eth_newPendingTransactionFilter '')"
ask PF "$(j eth_newPendingTransactionFilter 'true')"
pool
# accepted: each kind, mined at once
send p "$(mk --private-key $K0 --nonce 0 $G $F $P $D1)"
ask - "$(j eth_getFilterChanges '"@PH@"')"
ask - "$(j eth_getFilterChanges '"@PF@"')"
send p "$(mk --private-key $K0 --nonce 1 $G --legacy --gas-price 40gwei $P $D3)"
send p "$(mk --private-key $K0 --nonce 2 $G $F --access-list '[]' $P $D1)"
send p "$(mk --private-key $K1 --nonce 0 $G $F --tempo.fee-token $T1 $P $D1)"
send p "$(mk --private-key $K1 --nonce 0 $G $F --tempo.nonce-key 7 $P $D3)"
send p "$(mk --private-key $K2 --tempo.expires 40 $G $F $P $D1)"
ask - "$(j eth_getFilterChanges '"@PH@"')"
ask - "$(j eth_getFilterChanges '"@PF@"')"
pool
# queued: nonce gaps (account and 2D key), a fee below the base fee
send q "$(mk --private-key $K0 --nonce 5 $G $F $P $D1)"
send q "$(mk --private-key $K0 --nonce 4 $G $F $P $D3)"
send q "$(mk --private-key $K1 --nonce 2 $G $F --tempo.nonce-key 7 $P $D3)"
send q "$(mk --private-key $K3 --nonce 0 $G --gas-price 1gwei --priority-gas-price 0 $P $D1)"
L=$(mk --private-key $K0 --nonce 6 $G --legacy --gas-price 40gwei $P $D1)
send q "$L"
ask - "$(j eth_getTransactionByHash "\"$(cast keccak "$L")\"")"
pool
ask - "$(j eth_getFilterChanges '"@PH@"')"
# pool rules
send q "$L"
send q "$(mk --private-key $K0 --nonce 6 $G --legacy --gas-price 43gwei $P $D1)"
send q "$(mk --private-key $K0 --nonce 6 $G --legacy --gas-price 44gwei $P $D1)"
send q "$(mk --private-key $K0 --nonce 5 $G --gas-price 44gwei --priority-gas-price 1gwei $P $D1)"
send q "$(mk --private-key $K0 --nonce 5 $G --gas-price 44gwei --priority-gas-price 2gwei $P $D1)"
pool
# rejected: one of each class
send q 0x
send q 0x1234
X=$(mk --private-key $K0 --nonce 9 $G $F $P $D1)
send q "$(printf '%s' "$X" | cut -c1-60)"
send q "$X"00
send q "$(cast mktx --chain 1 --private-key $K0 --nonce 9 $G $F $P $D1)"
send q "$(mk --private-key $K0 --nonce 9 --gas-limit 21000 $F $P $D1)"
send q "$(mk --private-key $FK --nonce 0 --gas-limit 100000 $F $P $D1)"
send q "$(mk --private-key $FK --nonce 0 $G $F $P $D1)"
send q "$(mk --private-key $K0 --nonce 9 --gas-limit 600000000 $F $P $D1)"
send q "$(mk --private-key $K0 --nonce 9 $G $F --value 1 $P $D1)"
send q "$(mk --private-key $K0 --nonce 9 $G $F --tempo.fee-token 0x20c0000000000000000000000000000000000999 $P $D1)"
send q "$(mk --private-key $K0 --nonce 1 --gas-limit 400000 $F $P $D1)"
send q "$(mk --private-key $K1 --nonce 0 $G $F --tempo.nonce-key 7 $P $D1)"
send q "$(mk --private-key $K2 --tempo.expires 1 $G $F $P $D1)"
send q "$(mk --private-key $K0 --nonce 2 $G $F $P $D1)"
pool
# the gaps filled: everything queued behind them is mined
send p "$(mk --private-key $K0 --nonce 3 $G $F $P $D1)"
n=0; while [ "$(cast nonce --rpc-url "$RPC" $A0)" != 7 ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
send p "$(mk --private-key $K1 --nonce 1 $G $F --tempo.nonce-key 7 $P $D1)"
n=0; while [ "$(call "$(j txpool_status '')" | jq -r .result.queued)" != 0x1 ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
pool
ask - "$(j eth_getFilterChanges '"@PH@"')"
ask - "$(j eth_getFilterChanges '"@PF@"')"
ask - "$(j eth_getTransactionByHash "\"$(cast keccak "$L")\"")"
ask - "$(j txpool_contentFrom '')"
ask - "$(j txpool_contentFrom '"0x12"')"
