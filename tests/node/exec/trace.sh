#!/bin/sh
# usage: trace.sh <block>... : callTracer (withLog) + receipts per block into ~/node-vectors/exec
RPC=${RPC:-https://rpc.tempo.xyz}
cd ~/node-vectors/exec
for b in "$@"; do h=$(printf 0x%x $b)
 curl -s -m 60 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"debug_traceBlockByNumber\",\"params\":[\"$h\",{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":true}}]}" "$RPC" > ct_$b.json
 curl -s -m 60 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockReceipts\",\"params\":[\"$h\"]}" "$RPC" > rc_$b.json
done

