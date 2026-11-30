#!/bin/sh
# The requests of tests/node/rpc_filter (run by regen.sh with RPC, a fresh
# dev chain mining a block per transaction, and W, where the requests
# ("<head> <request>"), the answers and the filter ids land). ask NAME REQ
# sends REQ with every @X@ replaced by the id filter X got (NAME, unless
# "-", names the id the answer holds); tx sends one TIP-20 transfer (one
# block).
set -eu
: "${RPC:?}" "${W:?}"
K0=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
K1=59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
K2=5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
A1=0x70997970c51812dc3a010c7d01b50e0d17dc79c8
A2=0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc
P=0x20c0000000000000000000000000000000000000
T1=0x20c0000000000000000000000000000000000001
T2=0x20c0000000000000000000000000000000000002
TR=0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
TA1=0x00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c8
TA2=0x0000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc
id=0
call() { curl -s -m 30 -X POST -H 'content-type: application/json' --data "$1" "$RPC"; }
ask() {
  id=$((id + 1)); q=$2
  while read -r n v; do q=$(printf '%s' "$q" | sed "s/@$n@/$v/g"); done < "$W/ids"
  q=$(printf '%s' "$q" | sed "s/\"id\":0,/\"id\":$id,/g")
  h=$(printf '%d' "$(call '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r .result)")
  a=$(call "$q" | jq -c .)
  printf '%s %s\n' "$h" "$q" >> "$W/req"; printf '%s\n' "$a" >> "$W/resp"
  [ "$1" = - ] || printf '%s %s\n' "$1" "$(printf '%s' "$a" | jq -r .result)" >> "$W/ids"
}
j() { printf '{"jsonrpc":"2.0","id":0,"method":"%s","params":[%s]}' "$1" "$2"; }
tx() { cast send --rpc-url "$RPC" --private-key "$1" "$2" 'transfer(address,uint256)' "$3" "$4" > /dev/null; }
changes() { for f in "$@"; do ask - "$(j eth_getFilterChanges "\"@$f@\"")"; done; }
logs() { for f in "$@"; do ask - "$(j eth_getFilterLogs "\"@$f@\"")"; done; }
LF="L1 L2 L3 L4 L5 L6 L7 L8"

# at genesis: every kind of filter, first polls, errors
ask B1 "$(j eth_newBlockFilter '')"
ask L1 "$(j eth_newFilter '{}')"
ask L2 "$(j eth_newFilter "{\"address\":\"$P\"}")"
ask L3 "$(j eth_newFilter "{\"address\":[\"$T1\",\"$T2\"],\"topics\":[\"$TR\"]}")"
ask L4 "$(j eth_newFilter "{\"topics\":[null,null,[\"$TA1\",\"$TA2\"]]}")"
ask L5 "$(j eth_newFilter '{"fromBlock":"0x1","toBlock":"0x3"}')"
ask L6 "$(j eth_newFilter '{"fromBlock":"earliest"}')"
ask L7 "$(j eth_newFilter '{"toBlock":"latest","address":[]}')"
ask L8 "$(j eth_newFilter "{\"fromBlock\":\"pending\",\"topics\":[[\"$TR\"],null,\"$TA2\"]}")"
ask P1 "$(j eth_newPendingTransactionFilter '')"
ask P2 "$(j eth_newPendingTransactionFilter 'true')"
ask P3 "$(j eth_newPendingTransactionFilter 'false')"
ask B2 "$(j eth_newBlockFilter '1')"
changes B1 B1 L1 L5 P1 P2
logs B1 P1 L1 L5 L6
ask - "$(j eth_getFilterChanges '"0x1"')"
ask - "$(j eth_getFilterChanges '1')"
ask - "$(j eth_getFilterChanges '')"
ask - '{"jsonrpc":"2.0","id":0,"method":"eth_getFilterChanges"}'
ask - "$(j eth_getFilterChanges '"0x1",2')"
ask - "$(j eth_getFilterLogs '')"
ask - "$(j eth_uninstallFilter '')"
ask - "$(j eth_newFilter '')"
ask - "$(j eth_newPendingTransactionFilter '"full"')"
ask - "$(j eth_newFilter '{"blockHash":"0x1234567812345678123456781234567812345678123456781234567812345678","fromBlock":"0x1"}')"
ask - "$(j eth_newFilter '{"toBlock":"0x2","blockHash":"0x1234567812345678123456781234567812345678123456781234567812345678"}')"
ask - "$(j eth_uninstallFilter '"@P1@"')"
ask - "$(j eth_uninstallFilter '"@P1@"')"
ask - "$(j eth_uninstallFilter '"@P2@"')"
ask - "$(j eth_uninstallFilter '"@P3@"')"
ask - "$(j eth_uninstallFilter '"0x0"')"

tx $K0 $P $A1 1000
changes $LF B1 B2
logs $LF
tx $K0 $T1 $A2 2000
tx $K1 $P $A2 3000
H2=$(call '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x2",false]}' | jq -r .result.hash)
changes $LF B1
ask L9 "$(j eth_newFilter "{\"blockHash\":\"$H2\"}")"
ask L10 "$(j eth_newFilter '{"blockHash":"0x1234567812345678123456781234567812345678123456781234567812345678"}')"
ask L11 "$(j eth_newFilter '{"toBlock":"0x9"}')"
ask L12 "$(j eth_newFilter '{"fromBlock":"pending","toBlock":"latest"}')"
ask L13 "$(j eth_newFilter '{"fromBlock":"pending","toBlock":"0x1"}')"
ask L14 "$(j eth_newFilter '{"fromBlock":"0x2","toBlock":"pending"}')"
changes L9 L10 L11 L12 L13 L14 L9
logs L9 L10 L11 L12 L13 L14
ask - "[$(j eth_getFilterChanges '"@B2@"'),$(j eth_uninstallFilter '"@L2@"'),$(j eth_getFilterChanges '"@L2@"')]"
tx $K2 $T2 $A1 4000
tx $K0 $P $A2 5000
tx $K1 $T1 $A1 6000
changes $LF B1 B2 L11 L12 L13 L14
logs $LF L11
ask - "$(j eth_uninstallFilter '"@L1@"')"
changes L1
ask - "$(j eth_getBlockByNumber '"latest",false')"
