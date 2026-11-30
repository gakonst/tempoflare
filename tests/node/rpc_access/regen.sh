#!/bin/sh
# Rebuilds tests/node/rpc_access's fixture: eth_createAccessList requests on
# tests/node/rpc_call's dev chain (every eth_call request of its input as
# eth_createAccessList, at "0x5" and "latest" as there, plus initcode probes
# that BALANCE / EXTCODE* / CALL* / SLOAD / SSTORE candidate addresses and
# keys, seeded lists with the sender, the destination, precompiles and
# others, 0x76 batches, stack underflows and out-of-gas steps) and the Rust
# node's answers, from that chain imported into tempo v1.18.3
# (scripts/node-rpc/devnet.sh import <dir> tests/node/rpc_call/input.txt.gz,
# then start with a long BLOCK_TIME).
# usage: tests/node/rpc_access/regen.sh <rpc url>   (repository root)
set -eu
RPC=$1
D=tests/node/rpc_access
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
A0=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
A1=0x70997970c51812dc3a010c7d01b50e0d17dc79c8
C=0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0
P=0x20c0000000000000000000000000000000000000
CANDS="0000000000000000000000000000000000000001 0000000000000000000000000000000000000009 000000000000000000000000000000000000000a 0000000000000000000000000000000000000011 0000000000000000000000000000000000000012 0000000000000000000000000000000000000100 0000000000000000000000000000000000000101 20c0000000000000000000000000000000000000 20c0000000000000000000000000000000000001 20fc000000000000000000000000000000000000 403c000000000000000000000000000000000000 feec000000000000000000000000000000000000 dec0000000000000000000000000000000000000 4e4f4e4345000000000000000000000000000000 aaaaaaaa00000000000000000000000000000000 0000f90827f1c53a10cb7a02335b175320002935 9fe46736679d2d9a65f0992f2272de9f3c7fa6e0 1111111111111111111111111111111111111111 f39fd6e51aad88f6f4ce6ab8827279cfffb92266 70997970c51812dc3a010c7d01b50e0d17dc79c8"
# initcode: op applied to every candidate (BALANCE 31, EXTCODESIZE 3b,
# EXTCODEHASH 3f: push, op, pop; EXTCODECOPY 3c: 0 0 0 addr; CALL f1,
# CALLCODE f2, STATICCALL fa, DELEGATECALL f4: zero args, gas 0)
probe() {
  c=""
  for a in $CANDS; do
    case $1 in
      31|3b|3f) c="$c"73"$a$1"50;;
      3c) c="$c"60006000600073"$a"3c;;
      f1|f2) c="$c"6000600060006000600073"$a"6000"$1"50;;
      f4|fa) c="$c"600060006000600073"$a"6000"$1"50;;
    esac
  done
  echo 0x"$c"00
}
q() { printf '{"jsonrpc":"2.0","id":%d,"method":"eth_createAccessList","params":[%s,"%s"]}\n' "$1" "$2" "$3"; }
{
  # rpc_call's eth_call requests (ids kept)
  gzip -dc tests/node/rpc_call/input.txt.gz | sed -n 's/^J //p' | jq -c 'select(.method == "eth_call") | .method = "eth_createAccessList"'
  id=100000
  for op in 31 3b 3f 3c f1 fa f4 f2; do
    for from in $A0 $C; do
      id=$((id + 1)); q $id "{\"from\":\"$from\",\"data\":\"$(probe $op)\"}" latest
    done
  done
  # SLOAD / SSTORE keys: slots 0..3 read, 1 and 5 written, a big key read
  SL=0x600054506001545060025450600354506007600155600960055560ff7f1234567890123456789012345678901234567890123456789012345678901234545000
  id=$((id + 1)); q $id "{\"from\":\"$A0\",\"data\":\"$SL\"}" latest
  id=$((id + 1)); q $id "{\"from\":\"$A0\",\"data\":\"$SL\",\"gasPrice\":\"0x0\"}" latest
  # stack underflow (BALANCE, CALL with four items), a JUMP out of code
  for code in 0x31 0x6000600060006000f1 0x6000600060006000600073111111111111111111111111111111111111111131f1 0x600156; do
    id=$((id + 1)); q $id "{\"from\":\"$A0\",\"data\":\"$code\"}" latest
  done
  # gas limits around the contract's SLOAD (x()) and SSTORE (setX(5))
  # running out of gas
  for gas in 0x5248 0x5300 0x5400 0x5500 0x5600 0x5700 0x5800 0x5a00 0x5c00 0x6000 0x6400 0x7000 0x8000 0xa000; do
    id=$((id + 1)); q $id "{\"from\":\"$A0\",\"to\":\"$C\",\"data\":\"0x0c55699c\",\"gas\":\"$gas\"}" latest
    id=$((id + 1)); q $id "{\"from\":\"$A0\",\"to\":\"$C\",\"data\":\"0x4018d9aa0000000000000000000000000000000000000000000000000000000000000005\",\"gas\":\"$gas\"}" latest
  done
  # seeds: the sender, the destination, precompiles and others, with keys
  K1=0x0000000000000000000000000000000000000000000000000000000000000001
  K2=0x00000000000000000000000000000000000000000000000000000000000000ff
  for al in "[{\"address\":\"$A0\",\"storageKeys\":[\"$K1\"]}]" "[{\"address\":\"$C\",\"storageKeys\":[\"$K2\"]}]" \
            "[{\"address\":\"0x0000000000000000000000000000000000000002\",\"storageKeys\":[]},{\"address\":\"0x1111111111111111111111111111111111111111\",\"storageKeys\":[\"$K2\",\"$K1\"]}]" \
            "[{\"address\":\"$P\",\"storageKeys\":[\"$K1\"]},{\"address\":\"$A1\",\"storageKeys\":[]},{\"address\":\"$C\",\"storageKeys\":[]}]"; do
    for body in "\"to\":\"$C\",\"data\":\"0x0c55699c\"" "\"to\":\"$C\",\"data\":\"0x4f2be91f\"" "\"to\":\"$P\",\"data\":\"0x18160ddd\"" "\"data\":\"$SL\""; do
      id=$((id + 1)); q $id "{\"from\":\"$A0\",$body,\"accessList\":$al}" latest
    done
    id=$((id + 1)); q $id "{\"from\":\"$A0\",\"calls\":[{\"to\":\"$C\",\"value\":\"0x0\",\"data\":\"0x0c55699c\"},{\"to\":\"$P\",\"value\":\"0x0\",\"data\":\"0x18160ddd\"}],\"accessList\":$al}" latest
  done
  # 0x76 batches calling the contract and the token in both orders, creates
  B1=$(probe 31)
  for calls in "[{\"to\":\"$C\",\"value\":\"0x0\",\"data\":\"0x0c55699c\"},{\"to\":\"$P\",\"value\":\"0x0\",\"data\":\"0x18160ddd\"}]" \
               "[{\"to\":\"$P\",\"value\":\"0x0\",\"data\":\"0x18160ddd\"},{\"to\":\"$C\",\"value\":\"0x0\",\"data\":\"0x0c55699c\"}]" \
               "[{\"value\":\"0x0\",\"data\":\"$SL\"}]" \
               "[{\"value\":\"0x0\",\"data\":\"$B1\"}]"; do
    id=$((id + 1)); q $id "{\"from\":\"$A0\",\"calls\":$calls}" latest
    id=$((id + 1)); q $id "{\"from\":\"$A0\",\"calls\":$calls,\"feeToken\":\"$P\"}" latest
  done
} > "$W/req.jsonl"
ask() { while IFS= read -r l; do curl -s -m 120 -X POST -H 'content-type: application/json' --data "$l" "$RPC" | jq -c .; done < "$1"; }
ask "$W/req.jsonl" > "$W/rust.jsonl"
gzip -9nc "$W/req.jsonl" > "$D/requests.jsonl.gz"
gzip -9nc "$W/rust.jsonl" > "$D/rust.jsonl.gz"
echo "regen: $(wc -l < "$W/req.jsonl") requests, $(grep -c '"error":{' "$W/rust.jsonl") errors"
