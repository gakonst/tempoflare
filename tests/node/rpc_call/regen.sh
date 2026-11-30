#!/bin/sh
# Rebuilds tests/node/rpc_call's fixture from a fresh one-node Rust dev chain
# (tempo node --dev, blocks mined on demand) at RPC: sends the traffic of
# blocks 1..9 with cast, records the follower input (genesis.sh, then
# fetch-live.sh FIN=0 PRE=0) with the J requests of gen_requests.sh after
# block 5 (an eighth of them, at "0x5") and block 9, and the Rust node's
# answers. Needs cast, forge (T.sol, solc 0.8.28), jq and curl.
# usage: tests/node/rpc_call/regen.sh <rpc url> <genesis.json>   (repository root)
set -eu
RPC=$1; G=$2
D=tests/node/rpc_call
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
K0=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
K1=59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
A1=0x70997970C51812dc3A010C7d01b50e0d17dc79C8
A2=0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC
P=0x20c0000000000000000000000000000000000000
T1=0x20C0000000000000000000000000000000000001
mkdir -p "$W/sol/src"; cp "$D/T.sol" "$W/sol/src/"
printf '[profile.default]\nsrc = "src"\nout = "out"\noffline = true\nsolc = "0.8.28"\nevm_version = "cancun"\n' > "$W/sol/foundry.toml"
(cd "$W/sol" && forge build > /dev/null)
BC=$(jq -r .bytecode.object "$W/sol/out/T.sol/T.json")
S="cast send --rpc-url $RPC"
$S --private-key $K0 $P 'transfer(address,uint256)' $A1 1000000000 > /dev/null
$S --private-key $K0 $T1 'transfer(address,uint256)' $A2 5000000 > /dev/null
C=$($S --private-key $K0 --create "$BC" --json | jq -r .contractAddress)
$S --private-key $K0 "$C" 'setX(uint256)' 9 > /dev/null
$S --private-key $K1 "$C" 'put(address,uint256)' $A2 123 > /dev/null
$S --private-key $K0 --gas-limit 200000 "$C" 'nope()' > /dev/null 2>&1 || true
$S --private-key $K0 $P 'approve(address,uint256)' "$C" 77777 > /dev/null
$S --private-key $K0 --tempo.fee-token $T1 $P 'transfer(address,uint256)' $A2 4242 > /dev/null
cast batch-send --rpc-url "$RPC" --private-key $K0 --call "$P::transfer(address,uint256):$A1,11" --call "$P::transfer(address,uint256):$A2,22" > /dev/null
[ "$(cast block-number --rpc-url "$RPC")" = 9 ] || { echo "regen: expected 9 blocks" >&2; exit 1; }
RPC=$RPC C=$C BC=$BC sh "$D/gen_requests.sh" > "$W/req.jsonl"
awk 'NR % 8 == 1 || NR % 8 == 2' "$W/req.jsonl" | sed 's/"latest"\]}$/"0x5"]}/' > "$W/mid.jsonl"
ask() { while IFS= read -r l; do curl -s -m 120 -X POST -H 'content-type: application/json' --data "$l" "$RPC" | jq -c .; done < "$1"; }
{ ask "$W/mid.jsonl"; ask "$W/req.jsonl"; } | gzip -9n > "$D/expected.jsonl.gz"
EP=$(jq -r .config.epochLength "$G")
{ sh src-tl/node/genesis.sh "$G" "$RPC" | grep -v '^G '
  echo "E $EP"
  FIN=0 PRE=0 EPOCH=$EP sh scripts/node-follow/fetch-live.sh "$RPC" 1 9; } > "$W/s.txt"
L=$(grep -n '^R ' "$W/s.txt" | sed -n 6p | cut -d: -f1)
{ head -n "$L" "$W/s.txt"; sed 's/^/J /' "$W/mid.jsonl"; tail -n +$((L + 1)) "$W/s.txt"; sed 's/^/J /' "$W/req.jsonl"; } | gzip -9n > "$D/input.txt.gz"
echo "regen: $(gzip -dc "$D/input.txt.gz" | grep -c '^J ') requests"
