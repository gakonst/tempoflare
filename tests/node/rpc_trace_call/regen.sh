#!/bin/sh
# Rebuilds tests/node/rpc_trace_call's fixture: debug_traceCall and
# trace_call requests on tests/node/rpc_call's dev chain (every eth_call
# request of its input, at "0x5" and "latest" as there, with callTracer
# (withLog), prestateTracer diffMode and trace_call trace + stateDiff, and in
# turn the struct logger, prestateTracer, 4byteTracer, callTracer
# onlyTopCall, trace_call vmTrace, noopTracer; plus struct logger options,
# block tags naming the head, unknown blocks, bad tracers, configs and trace
# types, and absent params) and the Rust node's answers, from that chain
# imported into tempo v1.18.3 (scripts/node-rpc/devnet.sh import <dir>
# tests/node/rpc_call/input.txt.gz, then start with a long BLOCK_TIME).
# usage: tests/node/rpc_trace_call/regen.sh <rpc url>   (repository root)
set -eu
RPC=$1
D=tests/node/rpc_trace_call
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
A0=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
C=0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0
P=0x20c0000000000000000000000000000000000000
H9=$(curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x9",false]}' "$RPC" | jq -r .result.hash)
gzip -dc tests/node/rpc_call/input.txt.gz | sed -n 's/^J //p' | jq -c 'select(.method == "eth_call")' > "$W/calls.jsonl"
{
  # every eth_call request three ways, and a fourth in turn
  jq -c '
    input_line_number as $k | .params[0] as $c | .params[1] as $t |
    ({jsonrpc, id: (100000 + $k), method: "debug_traceCall", params: [$c, $t, {tracer: "callTracer", tracerConfig: {withLog: true}}]},
     {jsonrpc, id: (200000 + $k), method: "debug_traceCall", params: [$c, $t, {tracer: "prestateTracer", tracerConfig: {diffMode: true}}]},
     {jsonrpc, id: (300000 + $k), method: "trace_call", params: [$c, ["trace", "stateDiff"], $t]},
     (if $k % 8 == 0 then {jsonrpc, id: (400000 + $k), method: "debug_traceCall", params: [$c, $t, {}]}
      elif $k % 8 == 1 then {jsonrpc, id: (400000 + $k), method: "debug_traceCall", params: [$c, $t, {tracer: "prestateTracer"}]}
      elif $k % 8 == 2 then {jsonrpc, id: (400000 + $k), method: "debug_traceCall", params: [$c, $t, {tracer: "4byteTracer"}]}
      elif $k % 8 == 3 then {jsonrpc, id: (400000 + $k), method: "debug_traceCall", params: [$c, $t, {tracer: "callTracer", tracerConfig: {onlyTopCall: true}}]}
      elif $k % 8 == 4 then {jsonrpc, id: (400000 + $k), method: "trace_call", params: [$c, ["vmTrace"], $t]}
      elif $k % 8 == 5 then {jsonrpc, id: (400000 + $k), method: "debug_traceCall", params: [$c, $t, {tracer: "prestateTracer", tracerConfig: {disableCode: true, disableStorage: true}}]}
      elif $k % 8 == 6 then {jsonrpc, id: (400000 + $k), method: "trace_call", params: [$c, ["trace", "stateDiff", "vmTrace"], $t]}
      else {jsonrpc, id: (400000 + $k), method: "debug_traceCall", params: [$c, $t, {tracer: "noopTracer"}]} end))' "$W/calls.jsonl"
  id=500000
  q() { id=$((id + 1)); printf '{"jsonrpc":"2.0","id":%d,"method":"%s","params":%s}\n' $id "$1" "$2"; }
  X='{"from":"'$A0'","to":"'$C'","data":"0x0c55699c"}'
  S='{"from":"'$A0'","to":"'$C'","data":"0x4018d9aa0000000000000000000000000000000000000000000000000000000000000005"}'
  T='{"from":"'$A0'","to":"'$P'","data":"0xa9059cbb0000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc0000000000000000000000000000000000000000000000000000000000000001"}'
  # struct logger options
  for c in "$X" "$S" "$T"; do
    for o in '{"enableMemory":true}' '{"enableReturnData":true}' '{"disableStack":true}' '{"disableStorage":true}' '{"enableMemory":true,"disableStack":true,"enableReturnData":true}'; do
      q debug_traceCall "[$c,\"latest\",$o]"
    done
  done
  # block tags naming the head, absent and null ones
  for t in '"latest"' '"pending"' '"safe"' '"finalized"' '"0x9"' '{"blockHash":"'$H9'"}' '{"blockNumber":"0x9"}' 'null'; do
    for c in "$X" "$S" "$T"; do
      q debug_traceCall "[$c,$t,{\"tracer\":\"callTracer\"}]"
      q trace_call "[$c,[\"trace\"],$t]"
    done
  done
  for c in "$X" "$T"; do
    q debug_traceCall "[$c]"
    q debug_traceCall "[$c,\"latest\"]"
    q debug_traceCall "[$c,\"latest\",null]"
    q debug_traceCall "[$c,\"latest\",{\"tracer\":\"callTracer\"},5]"
    q trace_call "[$c,[\"stateDiff\"]]"
    q trace_call "[$c,[]]"
  done
  # unknown blocks, tracers, configs, trace types; absent params
  HX=0x1111111111111111111111111111111111111111111111111111111111111111
  for t in '"0x30"' '"0x030"' '"0xffffffff"' '{"blockHash":"'$HX'"}' '{"blockNumber":"0x30"}'; do
    q debug_traceCall "[$X,$t,{\"tracer\":\"callTracer\"}]"
    q trace_call "[$X,[\"trace\"],$t]"
  done
  q debug_traceCall "[$X,\"latest\",{\"tracer\":\"fooTracer\"}]"
  q debug_traceCall "[$X,\"latest\",{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":\"yes\"}}]"
  q debug_traceCall "[$X,\"latest\",{\"tracer\":\"prestateTracer\",\"tracerConfig\":{\"diffMode\":1}}]"
  q debug_traceCall "[$X,\"latest\",{\"tracer\":\"callTracer\",\"tracerConfig\":{\"diffMode\":1}}]"
  q debug_traceCall '[]'
  q trace_call "[$X]"
  q trace_call '[]'
} > "$W/req.jsonl"
ask() { while IFS= read -r l; do curl -s -m 120 -X POST -H 'content-type: application/json' --data "$l" "$RPC" | jq -c .; done < "$1"; }
ask "$W/req.jsonl" > "$W/rust.jsonl"
gzip -9nc "$W/req.jsonl" > "$D/requests.jsonl.gz"
gzip -9nc "$W/rust.jsonl" > "$D/rust.jsonl.gz"
echo "regen: $(wc -l < "$W/req.jsonl") requests, $(grep -c '"error":{' "$W/rust.jsonl") errors"
