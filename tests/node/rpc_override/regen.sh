#!/bin/sh
# Rebuilds tests/node/rpc_override's fixture: state and block overrides
# (node/rpc_override.tl) on tests/node/rpc_call's dev chain after block 9.
# Every "latest" eth_call request of that chain's input four ways (eth_call,
# eth_estimateGas, debug_traceCall with prestateTracer diffMode or
# callTracer, trace_call trace + stateDiff), each with one of six overrides
# in turn: the sender's nonce and balance; the block's number, time,
# coinbase, random, base fee, gas limit and blob base fee; the target's
# balance and stateDiff; the target's code (a contract returning the block env and its
# balance); the target's storage replaced; the sender emptied (removed)
# with a blockHash map. Then hand-made cases: BLOCKHASH windows under a
# moved number, EXTCODEHASH of a removed account, eth_createAccessList
# with a state override, code at a Tempo
# precompile, 0x76 batches under overrides, trace_callMany bundles and
# its gas budget, estimates through overridden
# code, repeated keys and every override error (serde columns, both state
# and stateDiff, EIP-7702 code). The Rust answers come from that chain
# imported into tempo v1.18.3 (scripts/node-rpc/devnet.sh import <dir>
# tests/node/rpc_call/input.txt.gz, then start with a long BLOCK_TIME).
# debug_traceCall with txIndex: those requests (every third at txIndex 0 of
# a block 3..9) and, in idx_*, the tests/node/rpc devnet_dev chain's (each
# legacy / 2930 / 1559 tx of a block with several, as a call at its own
# index, the next and the last; TIP-20 balance reads at the first, middle
# and last index, plain and with state and block overrides), from that
# chain imported the same way into a second node at IDX_RPC.
# usage: tests/node/rpc_override/regen.sh <rpc url> <idx rpc url>   (repository root)
set -eu
RPC=$1; IDX_RPC=$2
D=tests/node/rpc_override
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
A0=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
A1=0x70997970c51812dc3a010c7d01b50e0d17dc79c8
A2=0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc
C=0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0
P=0x20c0000000000000000000000000000000000000
X=0x00000000000000000000000000000000000000aa
Z32=0x0000000000000000000000000000000000000000000000000000000000000000
# NUMBER TIMESTAMP GASLIMIT COINBASE PREVRANDAO BASEFEE BLOBBASEFEE CHAINID SELFBALANCE, returned
ENV=0x43600052426020524560405241606052446080524860a0524a60c0524660e05247610100526101206000f3
BH=0x6000354060005260206000f3                       # BLOCKHASH(calldata word)
XH=0x6000353f60005260206000f3                       # EXTCODEHASH(calldata word)
SL=0x6000355460005260015460205260025460405260035460605260806000f3   # SLOAD(word), SLOAD(1..3)
w() { printf '0x%064x' "$1"; }
wa() { printf '0x000000000000000000000000%s' "${1#0x}"; }
gzip -dc tests/node/rpc_call/input.txt.gz | sed -n 's/^J //p' | jq -c 'select(.method == "eth_call" and .params[1] == "latest") | .params[0]' > "$W/calls.jsonl"
{
  jq -c --arg C "$C" --arg EC "$ENV" --arg Z "$Z32" '
    input_line_number as $k | . as $c |
    ($c.from // "0x0000000000000000000000000000000000000000") as $f |
    ($c.to // $C) as $t |
    (if $k % 6 == 0 then {so: {($f): {nonce: "0x77", balance: "0x1234"}}, bo: null}
     elif $k % 6 == 1 then {so: null, bo: {number: "0x100", time: "0x6af90000", coinbase: "0x00000000000000000000000000000000000000cc",
        random: "0x00000000000000000000000000000000000000000000000000000000000000dd", baseFee: "0x3", gasLimit: "0x2000000", blobBaseFee: "0x9"}}
     elif $k % 6 == 2 then {so: {($t): {balance: "0x1", stateDiff: {($Z): "0x0000000000000000000000000000000000000000000000000000000000000007",
        "0x0000000000000000000000000000000000000000000000000000000000000001": "0x00000000000000000000000000000000000000000000000000000000000000ff"}}}, bo: null}
     elif $k % 6 == 3 then {so: {($t): {code: $EC, balance: "0x10"}}, bo: {number: "0x20"}}
     elif $k % 6 == 4 then {so: {($t): {state: {"0x0000000000000000000000000000000000000000000000000000000000000003": "0x0000000000000000000000000000000000000000000000000000000000000004"}}}, bo: null}
     else {so: {($f): {balance: "0x0", nonce: "0x0"}}, bo: {blockHash: {"5": "0x5555555555555555555555555555555555555555555555555555555555555555"}}} end) as $o |
    ({jsonrpc: "2.0", id: (100000 + $k), method: "eth_call", params: [$c, "latest", $o.so, $o.bo]},
     {jsonrpc: "2.0", id: (200000 + $k), method: "eth_estimateGas", params: [$c, "latest", $o.so, $o.bo]},
     {jsonrpc: "2.0", id: (300000 + $k), method: "debug_traceCall", params: [$c, "latest",
        ((if $k % 2 == 0 then {tracer: "prestateTracer", tracerConfig: {diffMode: true}} else {tracer: "callTracer", tracerConfig: {withLog: true}} end)
         + {stateOverrides: $o.so, blockOverrides: $o.bo})]},
     {jsonrpc: "2.0", id: (400000 + $k), method: "trace_call", params: [$c, ["trace", "stateDiff"], "latest", $o.so, $o.bo]})' "$W/calls.jsonl"
  id=500000
  q() { id=$((id + 1)); printf '{"jsonrpc":"2.0","id":%d,"method":"%s","params":%s}\n' $id "$1" "$2"; }
  EC='{"from":"'$A0'","to":"'$X'"}'
  O='{"'$X'":{"code":"'$ENV'"}}'
  # the block env under each override alone and all together
  for b in '{}' '{"number":"0x100"}' '{"blockNumber":"0x7"}' '{"time":"0x1234"}' '{"timestamp":"0x99"}' '{"gasLimit":"0x999"}' \
      '{"coinbase":"0x00000000000000000000000000000000000000cc"}' '{"feeRecipient":"0x00000000000000000000000000000000000000cd"}' \
      '{"random":"0x00000000000000000000000000000000000000000000000000000000000000dd"}' '{"prevRandao":"0x00000000000000000000000000000000000000000000000000000000000000de"}' \
      '{"baseFee":"0x7"}' '{"baseFeePerGas":"0x8"}' '{"baseFee":"0x10000000000000000"}' '{"blobBaseFee":"0x9"}' '{"blobBaseFee":"0x1000000000000000000000000000000000"}' \
      '{"difficulty":"0x5"}' '{"beaconRoot":"'$Z32'"}' '{"foo":1}' 'null' \
      '{"number":"0x100","time":"0x1234","gasLimit":"0x999","coinbase":"0x00000000000000000000000000000000000000cc","random":"0x00000000000000000000000000000000000000000000000000000000000000dd","baseFee":"0x7","blobBaseFee":"0x9","difficulty":"0x5"}'; do
    q eth_call "[$EC,\"latest\",$O,$b]"
    q eth_call "[{\"from\":\"$A0\",\"to\":\"$X\",\"gasPrice\":\"0x1\"},\"latest\",$O,$b]"
    q eth_call "[{\"from\":\"$A0\",\"to\":\"$X\",\"maxFeePerGas\":\"0x100\"},\"latest\",$O,$b]"
    q eth_estimateGas "[$EC,\"latest\",$O,$b]"
    q debug_traceCall "[$EC,\"latest\",{\"tracer\":\"callTracer\",\"stateOverrides\":$O,\"blockOverrides\":$b}]"
    q trace_call "[$EC,[\"trace\",\"vmTrace\"],\"latest\",$O,$b]"
  done
  q eth_call "[{\"from\":\"$A0\",\"to\":\"$X\",\"maxFeePerGas\":\"0x1\"},\"latest\",$O,{\"baseFee\":\"0x7\"}]"
  q eth_estimateGas "[{\"from\":\"$A0\",\"to\":\"$X\",\"maxFeePerGas\":\"0x1\"},\"latest\",$O,{\"baseFee\":\"0x7\"}]"
  q eth_estimateGas "[{\"from\":\"$A0\",\"to\":\"$C\",\"data\":\"0x0c55699c\"},\"latest\",{},{\"gasLimit\":\"0x5000\"}]"
  q eth_estimateGas "[{\"from\":\"$A0\",\"to\":\"$C\",\"data\":\"0x0c55699c\",\"gasPrice\":\"0x10ede43da\"},\"latest\",{},{\"gasLimit\":\"0x6000\"}]"
  # BLOCKHASH: the window under the head and under a moved number, the map
  BHM='{"1":"0x1111111111111111111111111111111111111111111111111111111111111111","8":"0x3333333333333333333333333333333333333333333333333333333333333333","255":"0x2222222222222222222222222222222222222222222222222222222222222222","9":"0x4444444444444444444444444444444444444444444444444444444444444444","300":"0x6666666666666666666666666666666666666666666666666666666666666666"}'
  for n in 0 1 5 8 9 10 255 256 300; do
    for b in '{}' "{\"blockHash\":$BHM}" '{"number":"0x100"}' "{\"number\":\"0x100\",\"blockHash\":$BHM}" "{\"number\":\"0x200\",\"blockHash\":$BHM}" "{\"number\":\"0x3\",\"blockHash\":$BHM}"; do
      q eth_call "[{\"from\":\"$A0\",\"to\":\"$X\",\"data\":\"$(w $n)\"},\"latest\",{\"$X\":{\"code\":\"$BH\"}},$b]"
    done
  done
  # EXTCODEHASH / SLOAD of overridden and removed accounts
  for a in $A0 $A1 $A2 $C $P 0x0000000000000000000000000000000000000077; do
    for s in "{}" "{\"$a\":{\"balance\":\"0x0\",\"nonce\":\"0x0\"}}" "{\"$a\":{\"balance\":\"0x1\"}}" "{\"$a\":{\"nonce\":\"0x5\"}}" "{\"$a\":{\"code\":\"0x\"}}" \
        "{\"$a\":{\"code\":\"0x00\"}}" "{\"$a\":{\"state\":{}}}" "{\"$a\":{\"balance\":\"0x0\",\"nonce\":\"0x0\",\"code\":\"0x\",\"stateDiff\":{\"0x0000000000000000000000000000000000000000000000000000000000000001\":\"0x0000000000000000000000000000000000000000000000000000000000000001\"}}}"; do
      so=$(echo "$s" | jq -c --arg X "$X" --arg XH "$XH" '. + {($X): {code: $XH}}')
      q eth_call "[{\"from\":\"$A0\",\"to\":\"$X\",\"data\":\"$(wa $a)\"},\"latest\",$so]"
    done
    so='{"'$a'":{"code":"'$SL'","stateDiff":{"0x0000000000000000000000000000000000000000000000000000000000000002":"0x0000000000000000000000000000000000000000000000000000000000000022"}}}'
    q eth_call "[{\"from\":\"$A0\",\"to\":\"$a\",\"data\":\"$(w 0)\"},\"latest\",$so]"
    so='{"'$a'":{"code":"'$SL'","state":{"0x0000000000000000000000000000000000000000000000000000000000000002":"0x0000000000000000000000000000000000000000000000000000000000000022"}}}'
    q eth_call "[{\"from\":\"$A0\",\"to\":\"$a\",\"data\":\"$(w 0)\"},\"latest\",$so]"
    q debug_traceCall "[{\"from\":\"$A0\",\"to\":\"$a\",\"data\":\"$(w 0)\"},\"latest\",{\"tracer\":\"prestateTracer\",\"stateOverrides\":$so}]"
    q trace_call "[{\"from\":\"$A0\",\"to\":\"$a\",\"data\":\"$(w 0)\"},[\"stateDiff\"],\"latest\",$so]"
    q eth_createAccessList "[{\"from\":\"$A0\",\"to\":\"$a\",\"data\":\"$(w 0)\"},\"latest\",$so]"
    q eth_createAccessList "[{\"from\":\"$A0\",\"to\":\"$X\",\"data\":\"$(w 0)\"},\"latest\",{\"$X\":{\"code\":\"$SL\"}},{\"number\":\"0x5\"}]"
  done
  # TIP-20 calls with the token's storage, the sender's nonce or code and the
  # contract's code overridden; 0x76 batches; creates
  T='{"from":"'$A0'","to":"'$P'","data":"0xa9059cbb0000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc0000000000000000000000000000000000000000000000000000000000000001"}'
  B='{"from":"'$A0'","to":"'$P'","data":"0x70a08231000000000000000000000000f39fd6e51aad88f6f4ce6ab8827279cfffb92266"}'
  AA='{"from":"'$A0'","calls":[{"to":"'$P'","value":"0x0","input":"0x70a08231000000000000000000000000f39fd6e51aad88f6f4ce6ab8827279cfffb92266"},{"to":"'$C'","value":"0x0","data":"0x0c55699c"}]}'
  for s in '{}' '{"'$P'":{"state":{}}}' '{"'$P'":{"code":"0x604260005260206000f3"}}' '{"'$A0'":{"nonce":"0x1"}}' '{"'$A0'":{"nonce":"0xffffffffffffffff"}}' \
      '{"'$C'":{"code":"0x604260005260206000f3"}}' '{"'$C'":{"state":{}},"'$A0'":{"balance":"0x5"}}' '{"'$A0'":{"code":"0x604260005260206000f3"}}' '{"'$A0'":{"code":"0xef0100'${C#0x}'"}}'; do
    for c in "$T" "$B" "$AA" '{"from":"'$A0'","data":"0x600160005360016000f3"}'; do
      q eth_call "[$c,\"latest\",$s]"
      q eth_estimateGas "[$c,\"latest\",$s]"
    done
    q trace_call "[$T,[\"trace\",\"stateDiff\"],\"latest\",$s]"
    q debug_traceCall "[$AA,\"latest\",{\"tracer\":\"callTracer\",\"stateOverrides\":$s}]"
  done
  # a 0x76 call's validity window against an overridden time
  for b in '{"time":"0x10"}' '{"time":"0xfffffff0"}' '{"time":"0x7000"}'; do
    q eth_call "[{\"from\":\"$A0\",\"to\":\"$P\",\"data\":\"0x06fdde03\",\"validAfter\":\"0x7000\"},\"latest\",null,$b]"
    q eth_call "[{\"from\":\"$A0\",\"to\":\"$P\",\"data\":\"0x06fdde03\",\"validBefore\":\"0x7000\"},\"latest\",null,$b]"
  done
  # repeated keys
  q eth_call "[{\"from\":\"$A0\",\"to\":\"$X\",\"data\":\"$(w 0)\"},\"latest\",{\"$X\":{\"code\":\"$SL\",\"stateDiff\":{\"$Z32\":\"$(w 1)\",\"$Z32\":\"$(w 2)\"}}}]"
  q eth_call "[{\"from\":\"$A0\",\"to\":\"$X\",\"data\":\"$(w 0)\"},\"latest\",{\"$X\":{\"code\":\"$ENV\"},\"$X\":{\"code\":\"$SL\"}}]"
  q eth_call "[{\"from\":\"$A0\",\"to\":\"$X\",\"data\":\"$(w 1)\"},\"latest\",{\"$X\":{\"code\":\"$BH\"}},{\"blockHash\":{\"1\":\"$(w 7)\",\"1\":\"$(w 8)\"}}]"
  # override errors
  for s in '{"'$C'":{"stateDiff":{"0x00":"0x07"}}}' '{"'$C'":{"stateDiff":{"'$Z32'":"0x07"}}}' '{"'$C'":{"state":{},"stateDiff":{}}}' \
      '{"'$X'":{"foo":"0x1"}}' '{"'$X'":{"balance":"0x1","codeHash":"0x1"}}' '[]' '{"0x12":{}}' '{"'$X'":{"code":"0xef01"}}' \
      '{"'$X'":{"code":"0xef0101'${A0#0x}'"}}' '{"'$X'":{"code":"0xef0100'${A0#0x}'"}}' '{"'$X'":{"balance":null,"nonce":null,"code":null,"state":null,"stateDiff":null}}' \
      '{"'$X'":{"movePrecompileToAddress":"0x0000000000000000000000000000000000000099"}}' '{}' 'null'; do
    q eth_call "[$EC,\"latest\",$s]"
    q eth_estimateGas "[$EC,\"latest\",$s]"
    q debug_traceCall "[$EC,\"latest\",{\"tracer\":\"callTracer\",\"stateOverrides\":$s}]"
    q trace_call "[$EC,[\"trace\"],\"latest\",$s]"
  done
  for b in '{"blockHash":{"0x1":"'$Z32'"}}' '{"blockHash":{"01":"'$Z32'"}}' '{"coinbase":"0x12"}' '{"random":"0x12"}'; do
    q eth_call "[$EC,\"latest\",{},$b]"
    q debug_traceCall "[$EC,\"latest\",{\"blockOverrides\":$b}]"
  done
  # extra params
  q eth_call "[$EC,\"latest\",$O,{},5]"
  # trace_callMany: the eth_call requests four to a bundle, each call on
  # the state the ones before it left, with every trace type set in turn
  jq -c -s '[range(0; length; 4) as $i | .[$i:$i + 4]] | to_entries[] | .key as $b |
    {jsonrpc: "2.0", id: (600000 + $b), method: "trace_callMany",
     params: [[.value | to_entries[] | [.value, ([["trace"], ["stateDiff"], ["trace", "stateDiff"], ["vmTrace"], ["trace", "stateDiff", "vmTrace"], []][($b + .key) % 6])]], "latest"]}' "$W/calls.jsonl"
  S='{"from":"'$A0'","to":"'$C'","data":"0x4018d9aa0000000000000000000000000000000000000000000000000000000000000005"}'
  G='{"from":"'$A0'","to":"'$C'","data":"0x0c55699c"}'
  CR='{"from":"'$A0'","data":"0x600160005360016000f3"}'
  q trace_callMany "[[[$S,[\"trace\",\"stateDiff\"]],[$G,[\"trace\",\"stateDiff\"]],[$T,[\"stateDiff\"]],[$T,[\"stateDiff\"]],[$CR,[\"trace\"]],[$CR,[\"trace\",\"stateDiff\"]]]]"
  q trace_callMany "[[[$AA,[\"trace\",\"stateDiff\"]],[$AA,[\"trace\",\"stateDiff\"]]],\"latest\"]"
  # the budget: calls whose limits add past the RPC gas cap, a lowered
  # limit under the intrinsic gas, one running out of gas
  for g1 in 0x2faf000 0x2fa0000 0x2faf080 0x2fa9e38 0x2fa9e39; do
    q trace_callMany "[[[{\"from\":\"$A0\",\"to\":\"$C\",\"data\":\"0x0c55699c\",\"gas\":\"$g1\"},[\"trace\"]],[$G,[\"trace\"]],[$G,[\"trace\"]]]]"
  done
  q trace_callMany "[[[{\"from\":\"$A0\",\"to\":\"$X\",\"gas\":\"0x2fa0000\"},[\"trace\"]],[{\"from\":\"$A0\",\"to\":\"$C\",\"data\":\"0x4018d9aa0000000000000000000000000000000000000000000000000000000000000005\"},[\"trace\"]]]]"
  q trace_callMany "[[$(for i in $(seq 40); do printf '[%s,["trace"]],' "$G"; done)[$G,[]]]]"
  q trace_callMany "[[$(for i in $(seq 1024); do printf '[%s,[]],' "$G"; done)[$G,[]]]]"
  q trace_callMany "[[]]"
  q trace_callMany "[]"
  q trace_callMany "[[[$S,[\"foo\"]]]]"
  q trace_callMany "[[[$S,[\"trace\"]],[{\"from\":\"$A0\",\"to\":\"$C\",\"gas\":\"0x1\"},[\"trace\"]]]]"
  q trace_callMany "[[[$S,[\"trace\"]]],\"0x30\"]"
  q trace_callMany "[[[$S,[\"trace\"]]],\"pending\"]"
  # txIndex
  jq -c 'input_line_number as $k | select($k % 3 == 0) |
    {jsonrpc: "2.0", id: (700000 + $k), method: "debug_traceCall", params: [., ("0x" + (3 + $k % 7 | tostring)),
      ([{tracer: "callTracer", tracerConfig: {withLog: true}}, {tracer: "prestateTracer", tracerConfig: {diffMode: true}}, {tracer: "prestateTracer"}, {}][$k % 4] + {txIndex: 0})]}' "$W/calls.jsonl"
  for b in '"latest"' '"0x5"' '"0x0"' '"0x30"' '{"blockHash":"0x1111111111111111111111111111111111111111111111111111111111111111"}' '"pending"' '"0x9"' '{"blockNumber":"0x8"}' 'null'; do
    for i in 0 1 '"0x0"' '"0x1"'; do
      q debug_traceCall "[$G,$b,{\"tracer\":\"callTracer\",\"txIndex\":$i}]"
    done
  done
  q debug_traceCall "[$G,\"0x5\",{\"tracer\":\"prestateTracer\",\"txIndex\":0,\"stateOverrides\":{\"$C\":{\"stateDiff\":{\"$Z32\":\"$(w 7)\"}}},\"blockOverrides\":{\"number\":\"0x99\"}}]"
  q debug_traceCall "[$G,\"0x5\",{\"txIndex\":-1}]"
  q debug_traceCall "[$G,\"0x5\",{\"txIndex\":0,\"tracer\":\"fooTracer\"}]"
} > "$W/req.jsonl"
ask() { while IFS= read -r l; do printf '%s' "$l" | curl -s -m 120 -X POST -H 'content-type: application/json' --data-binary @- "$RPC" | jq -c .; done < "$1"; }
ask "$W/req.jsonl" > "$W/rust.jsonl"
gzip -9nc "$W/req.jsonl" > "$D/requests.jsonl.gz"
gzip -9nc "$W/rust.jsonl" > "$D/rust.jsonl.gz"
echo "regen: $(wc -l < "$W/req.jsonl") requests, $(grep -c '"error":{' "$W/rust.jsonl") errors"
# txIndex on the devnet_dev chain
n=$(printf '%d' "$(curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$IDX_RPC" | jq -r .result)")
for b in $(seq 1 "$n"); do
  curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["'"$(printf 0x%x "$b")"'",true]}' "$IDX_RPC" |
    jq -c '.result | {n: .number, txs: [.transactions[] | {type, from, to, input, value}]}'
done > "$W/blocks.jsonl"
jq -c --arg P "$P" '. as $b | (.txs | length) as $n | select($n >= 2) |
  ((range(0; $n) as $j | .txs[$j] as $t | select($t.type != "0x76" and $t.type != "0x4") |
    ({from: $t.from, data: $t.input, value: $t.value} + (if $t.to then {to: $t.to} else {} end)) as $c |
    ([$j, ($j + 1), ($n - 1)] | unique | map(select(. < $n)))[] as $k |
    {method: "debug_traceCall", params: [$c, $b.n,
      ([{tracer: "callTracer", tracerConfig: {withLog: true}}, {tracer: "prestateTracer", tracerConfig: {diffMode: true}}, {tracer: "prestateTracer"}, {}, {tracer: "4byteTracer"}][($j + $k) % 5] + {txIndex: $k})]}),
   (([0, ($n / 2 | floor), ($n - 1)] | unique | .[]) as $k | .txs[$k].from as $f |
    {from: $f, to: $P, data: ("0x70a08231000000000000000000000000" + ($f | ltrimstr("0x")))} as $c |
    ({method: "debug_traceCall", params: [$c, $b.n, {tracer: "prestateTracer", txIndex: $k}]},
     {method: "debug_traceCall", params: [$c, $b.n, {tracer: "callTracer", txIndex: $k, stateOverrides: {($f): {nonce: "0x5"}}, blockOverrides: {time: "0x1234"}}]})))
  | {jsonrpc: "2.0", id: 1} + .' "$W/blocks.jsonl" > "$W/ireq.jsonl"
RPC=$IDX_RPC ask "$W/ireq.jsonl" > "$W/irust.jsonl"
gzip -9nc "$W/ireq.jsonl" > "$D/idx_requests.jsonl.gz"
gzip -9nc "$W/irust.jsonl" > "$D/idx_rust.jsonl.gz"
echo "regen: $(wc -l < "$W/ireq.jsonl") txIndex requests on devnet_dev, $(grep -c '"error":{' "$W/irust.jsonl") errors"
