#!/bin/sh
# The transactions of tests/node/rpc_ws (run by regen.sh with RPC, a fresh
# dev chain mining a block per pending transaction, and W, while the
# WebSocket client listens): raw transactions of several kinds sent with
# eth_sendRawTransaction, each recorded as a J line at the head it was
# answered at (../rpc_pool/lib.sh), and a nonce gap filled so a promotion
# reaches the hash subscription alone.
set -eu
: "${RPC:?}" "${W:?}"
. "$(dirname "$0")/../rpc_pool/lib.sh"
A2=0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc
D1=$(cast calldata 'transfer(address,uint256)' $A1 1)
D2=$(cast calldata 'transfer(address,uint256)' $A2 5)
F="--gas-price 40gwei --priority-gas-price 1gwei"
G="--gas-limit 300000"
send p "$(mk --private-key $K0 --nonce 0 $G $F $P $D1)"
send p "$(mk --private-key $K0 --nonce 1 $G --legacy --gas-price 40gwei $T1 $D2)"
send p "$(mk --private-key $K1 --nonce 0 $G $F --tempo.fee-token $T1 $P $D2)"
send p "$(mk --private-key $K1 --nonce 0 $G $F --tempo.nonce-key 7 $T1 $D1)"
send p "$(mk --private-key $K2 --tempo.expires 40 $G $F $P $D2)"
send q "$(mk --private-key $K0 --nonce 3 $G $F $P $D2)"
send p "$(mk --private-key $K0 --nonce 2 $G $F $T1 $D1)"
n=0; while [ "$(cast nonce --rpc-url "$RPC" $A0)" != 4 ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
