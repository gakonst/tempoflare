#!/bin/sh
# Rebuilds tests/node/rpc_trace_edge's fixture from a fresh one-node Rust
# dev chain (tempo v1.18.3: scripts/node-rpc/devnet.sh start with
# BLOCK_TIME=0, a block per tx): deploys hand-assembled contracts (raw
# bytecode below, no compiler) and sends the txs that reach the tracer's
# rare paths: SELFDESTRUCT of a contract created earlier (EIP-6780: it
# stays) and of one created in the same tx and in its own constructor,
# recursion until the gas runs out (the 63/64 rule stops it near depth 400:
# the 1024 limit is out of reach under the 16.7M / 50M gas caps), CALL and
# CREATE with value from an empty contract (insufficient balance), CREATE2
# twice at one address (collision), reverts with Error(string) and raw data
# caught and bubbled through nested calls, out of gas inside the sha256,
# ecrecover and TIP-20 precompiles, a write inside a STATICCALL, INVALID,
# a bad jump, stack underflow, RETURNDATACOPY out of bounds, code starting
# with 0xEF, code over the size limit, logs in a reverted frame, top-level
# reverts, halts and out of gas, and the CREATE-heavy calls again with the
# gas they need. input.txt.gz is the follower's input (genesis.sh lines,
# then fetch-live.sh FIN=0 PRE=0); requests.jsonl.gz traces every tx
# (callTracer withLog, prestateTracer with and without diffMode, the struct
# logger, 4byteTracer, trace_replayTransaction trace + stateDiff + vmTrace,
# trace_transaction) and block (debug_traceBlockByNumber callTracer,
# trace_replayBlockTransactions trace + stateDiff), and runs the same calls
# at the head (debug_traceCall callTracer, prestateTracer diffMode and the
# struct logger, trace_call trace + stateDiff + vmTrace); rust.jsonl.gz holds
# the Rust node's answers.
# usage: tests/node/rpc_trace_edge/regen.sh <rpc url> <genesis.json>   (repository root)
set -eu
RPC=$1; G=$2
D=tests/node/rpc_trace_edge
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
K0=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
A0=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
TOK=20c0000000000000000000000000000000000000
PAD() { printf '%-64s' "$1" | tr ' ' 0; }
LPAD() { printf '%64s' "$1" | tr ' ' 0; }
# R2: revert Error("nope") (CODECOPY of the 100 bytes after the code)
R2=6064600a5f3960645ffd08c379a0$(LPAD 20)$(LPAD 4)$(PAD 6e6f7065)
# PO: sha256 with gas 50, TIP-20 balanceOf(caller) with gas 500, ecrecover
# STATICCALL with gas 10, identity with enough, TIP-20 with gas 10
PO=60205f6101005f5f60026032f15f55
PO=$PO"6370a0823160e01b5f5233600452"
PO=$PO"60205f60245f5f73"$TOK"6101f4f1600155"
PO=$PO"60205f60805f6001600afa600255"
PO=$PO"60205f60205f5f600461fffff1600355"
PO=$PO"60205f60245f5f73"$TOK"600af160045500"
# name, runtime code
set -- \
  SD 33ff \
  REC 5f5f5f5f5f305af100 \
  VAL 5f5f5f5f6001335af15f555f5f6001f060015500 \
  C2 5f60015f5ff55f555f60015f5ff560015500 \
  R2 $R2 \
  RB 5f5f5f5f5f5f355af1503d5f5f3e3d5ffd \
  NR 5f5f5f5f5f5f355af15f5560205f5f375f5f60205f5f6020355af16001553d60025500 \
  PO $PO \
  SDF 6b6002600a5f3960025ff333ff5f52600c60145ff05f5f5f5f5f855af15f556001556133ff5f526002601e5ff060025500 \
  SW 5f5f5f5f5f355afa5f5500 \
  SS 600160055500 \
  W 5f5f5f5f5f5f355af15f5500 \
  INV fe \
  JB 600356 \
  UND 01 \
  RDO 60015f5f3e00 \
  EFC 6760ef5f5360015ff35f52600860185ff05f5500 \
  BIG 646160015ff35f526005601b5ff05f5500 \
  LOOPS 5f355b5f5450600190038060025700 \
  LOOPC 5f355b5f5f5f5f5f6020355af150600190038060025700 \
  LG 60aa5f5260205fa05f5ffd \
  LGW 60cc5f5260205fa05f5f5f5f5f5f355af15060205fa000
: > "$W/addrs"
while [ $# -gt 0 ]; do
  h=$(printf '%02x' $(( $(printf %s "$2" | wc -c) / 2 )))
  a=$(cast send --rpc-url "$RPC" --private-key $K0 --gas-limit 3000000 --create 0x60"$h"600a5f3960"$h"5ff3"$2" --json | jq -r .contractAddress)
  echo "$1 $a" >> "$W/addrs"
  shift 2
done
A() { awk -v n=$1 '$1 == n { print $2 }' "$W/addrs"; }
W32() { printf '%064s' "$(echo $1 | sed 's/^0x//')" | tr ' ' 0; }
N32() { printf '%064x' $1; }
# the txs: to, calldata, gas limit
{
  echo "$(A SD) 0x 100000"
  echo "$(A REC) 0x 300000"
  echo "$(A VAL) 0x 300000"
  echo "$(A C2) 0x 300000"
  echo "$(A C2) 0x 300000"
  echo "$(A NR) 0x$(W32 $(A R2))$(W32 $(A RB)) 300000"
  echo "$(A RB) 0x$(W32 $(A R2)) 300000"
  echo "$(A R2) 0x 100000"
  echo "$(A PO) 0x 300000"
  echo "$(A SDF) 0x 300000"
  echo "$(A SW) 0x$(W32 $(A SS)) 300000"
  echo "$(A W) 0x$(W32 $(A INV)) 300000"
  echo "$(A W) 0x$(W32 $(A JB)) 300000"
  echo "$(A W) 0x$(W32 $(A UND)) 300000"
  echo "$(A W) 0x$(W32 $(A RDO)) 300000"
  echo "$(A EFC) 0x 300000"
  echo "$(A BIG) 0x 3000000"
  echo "$(A INV) 0x 100000"
  echo "$(A SD) 0x 100000"
  echo "$(A LOOPC) 0x$(N32 3)$(W32 $(A SS)) 300000"
  echo "$(A LOOPS) 0x$(N32 1000000) 100000"
  echo "$(A W) 0x$(W32 $(A R2)) 300000"
  echo "$(A LGW) 0x$(W32 $(A LG)) 300000"
  echo "$(A W) 0x$(W32 $(A SD)) 300000"
  echo "$(A VAL) 0x 5000000"
  echo "$(A C2) 0x 5000000"
  echo "$(A C2) 0x 5000000"
  echo "$(A SDF) 0x 5000000"
  echo "$(A EFC) 0x 5000000"
} > "$W/txs"
while read -r to data gas; do
  cast send --rpc-url "$RPC" --private-key $K0 --gas-limit $gas $to $data > /dev/null 2>&1 || true
done < "$W/txs"
N=$(cast block-number --rpc-url "$RPC")
EP=$(jq -r .config.epochLength "$G")
{ sh src-tl/node/genesis.sh "$G" "$RPC" | grep -v '^G '
  echo "E $EP"
  FIN=0 PRE=0 EPOCH=$EP sh scripts/node-follow/fetch-live.sh "$RPC" 1 "$N"; } | gzip -9n > "$D/input.txt.gz"
# requests
post() { curl -s -m 120 -X POST -H 'content-type: application/json' --data "$1" "$RPC"; }
id=0
q() { id=$((id + 1)); printf '{"jsonrpc":"2.0","id":%d,"method":"%s","params":%s}\n' $id "$1" "$2"; }
{
  b=1
  while [ $b -le "$N" ]; do
    x=$(printf '0x%x' $b)
    q debug_traceBlockByNumber "[\"$x\",{\"tracer\":\"callTracer\"}]"
    q trace_replayBlockTransactions "[\"$x\",[\"trace\",\"stateDiff\"]]"
    for t in $(post "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$x\",false]}" | jq -r '.result.transactions[]'); do
      q debug_traceTransaction "[\"$t\",{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":true}}]"
      q debug_traceTransaction "[\"$t\",{\"tracer\":\"prestateTracer\",\"tracerConfig\":{\"diffMode\":true}}]"
      q debug_traceTransaction "[\"$t\",{\"tracer\":\"prestateTracer\"}]"
      q debug_traceTransaction "[\"$t\",{\"tracer\":\"4byteTracer\"}]"
      q debug_traceTransaction "[\"$t\",{}]"
      q trace_replayTransaction "[\"$t\",[\"trace\",\"stateDiff\",\"vmTrace\"]]"
      q trace_transaction "[\"$t\"]"
    done
    b=$((b + 1))
  done
  # the same calls at the head
  while read -r to data gas; do
    c="{\"from\":\"$A0\",\"to\":\"$to\",\"data\":\"$data\",\"gas\":\"$(printf '0x%x' $gas)\"}"
    q debug_traceCall "[$c,\"latest\",{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":true}}]"
    q debug_traceCall "[$c,\"latest\",{\"tracer\":\"prestateTracer\",\"tracerConfig\":{\"diffMode\":true}}]"
    q debug_traceCall "[$c,\"latest\",{}]"
    q trace_call "[$c,[\"trace\",\"stateDiff\",\"vmTrace\"],\"latest\"]"
  done < "$W/txs"
} > "$W/req.jsonl"
while IFS= read -r l; do post "$l" | jq -c .; done < "$W/req.jsonl" > "$W/rust.jsonl"
gzip -9nc "$W/req.jsonl" > "$D/requests.jsonl.gz"
gzip -9nc "$W/rust.jsonl" > "$D/rust.jsonl.gz"
echo "regen: $N blocks, $(wc -l < "$W/txs") txs after the deploys, $(wc -l < "$W/req.jsonl") requests, $(grep -c '"error":{' "$W/rust.jsonl") errors"
