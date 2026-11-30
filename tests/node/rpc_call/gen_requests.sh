#!/bin/sh
# eth_call / eth_estimateGas requests for tests/node/rpc_call (one JSON-RPC
# request per line, each method in turn), run by regen.sh with RPC (the dev
# chain), C (the test contract T.sol) and BC (its creation code).
set -eu
: "${RPC:?}" "${C:?}" "${BC:?}"
CT=$(mktemp); trap 'rm -f "$CT"' EXIT
A0=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
A1=0x70997970c51812dc3a010c7d01b50e0d17dc79c8
A2=0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc
U=0x1111111111111111111111111111111111111111
P=0x20c0000000000000000000000000000000000000
T1=0x20c0000000000000000000000000000000000001
BF=$(cast to-hex "$(cast block --rpc-url "$RPC" latest --field baseFeePerGas)")
cd_() { cast calldata "$@"; }
id=0
emit() { # method fields-json
  id=$((id + 1))
  printf '{"jsonrpc":"2.0","id":%d,"method":"%s","params":[%s,"latest"]}\n' "$id" "$1" "$2"
}
both() { emit eth_call "$1"; emit eth_estimateGas "$1"; }
# calls: "to data" pairs
calls() {
  echo "$P $(cd_ 'balanceOf(address)' $A0)"
  echo "$P $(cd_ 'balanceOf(address)' $A2)"
  echo "$P $(cd_ 'balanceOf(address)' $U)"
  echo "$T1 $(cd_ 'balanceOf(address)' $A2)"
  echo "$P $(cd_ 'transfer(address,uint256)' $A2 0)"
  echo "$P $(cd_ 'transfer(address,uint256)' $A2 1)"
  echo "$P $(cd_ 'transfer(address,uint256)' $A2 1000000000)"
  echo "$P $(cd_ 'transfer(address,uint256)' $A2 57896044618658097711785492504343953926634992332820282019728792003956564819968)"
  echo "$T1 $(cd_ 'transfer(address,uint256)' $A1 100)"
  echo "$P $(cd_ 'approve(address,uint256)' $C 5)"
  echo "$P $(cd_ 'allowance(address,address)' $A0 $C)"
  echo "$P $(cd_ 'transferFrom(address,address,uint256)' $A0 $A2 10)"
  echo "$P $(cd_ 'name()')"
  echo "$P $(cd_ 'symbol()')"
  echo "$P $(cd_ 'decimals()')"
  echo "$P $(cd_ 'totalSupply()')"
  echo "$P $(cd_ 'currency()')"
  echo "$P 0x12345678"
  echo "$P 0x"
  echo "$C $(cd_ 'answer()')"
  echo "$C $(cd_ 'add(uint256,uint256)' 1 2)"
  echo "$C $(cd_ 'sub(uint256,uint256)' 1 2)"
  echo "$C $(cd_ 'div(uint256,uint256)' 1 0)"
  echo "$C $(cd_ 'nope()')"
  echo "$C $(cd_ 'bare()')"
  echo "$C $(cd_ 'custom()')"
  echo "$C $(cd_ 'longReason()')"
  echo "$C $(cd_ 'assertFail()')"
  echo "$C $(cd_ 'setX(uint256)' 5)"
  echo "$C $(cd_ 'clearX()')"
  echo "$C $(cd_ 'put(address,uint256)' $A1 7)"
  echo "$C $(cd_ 'burn(uint256)' 10)"
  echo "$C $(cd_ 'burn(uint256)' 1000)"
  echo "$C $(cd_ 'loop()')"
  echo "$C $(cd_ 'bal(address,address)' $P $A0)"
  echo "$C $(cd_ 'pay(address,address,uint256)' $P $A2 5)"
  echo "$C $(cd_ 'sender()')"
  echo "$C $(cd_ 'gasInfo()')"
  echo "$C $(cd_ 'selfCall(uint256)' 50)"
  echo "$C $(cd_ 'raw(bytes)' 0x68656c6c6f20776f726c64)"
  echo "$C $(cd_ 'raw(bytes)' 0xff00ff)"
  echo "$C $(cd_ 'raw(bytes)' $(cast calldata 'Error(string)' 'raw reason'))"
  echo "$C $(cd_ 'raw(bytes)' $(cast calldata 'Panic(uint256)' 17))"
  echo "$C $(cd_ 'raw(bytes)' $(cast calldata 'Panic(uint256)' 99))"
  echo "$C $(cd_ 'raw(bytes)' $(cast calldata 'PolicyForbids()'))"
  echo "$C $(cd_ 'raw(bytes)' $(cast calldata 'InsufficientBalance(uint256,uint256,address)' 1 2 $T1))"
  echo "$C $(cd_ 'raw(bytes)' 0x)"
  echo "$C $(cd_ 'returnBig(uint256)' 100)"
  echo "$C $(cd_ 'x()')"
  echo "$C $(cd_ 'm(address)' $A2)"
  echo "$C $(cd_ 'name()')"
  echo "$C 0x"
  echo "$U $(cd_ 'answer()')"
  echo "$U 0x"
  echo "- $BC"
  echo "- 0x600160005260206000f3"
  echo "- 0xfe"
  echo "- 0x6080"
  echo "- 0x"
  echo "- 0x60ef60005360016000f3"
  echo "- 0x5b600056"
}
calls > "$CT"
# senders x calls, no fee, no gas
for from in $A0 $A1 $U; do
  while read -r to data; do
    if [ "$to" = - ]; then both "{\"from\":\"$from\",\"data\":\"$data\"}"
    else both "{\"from\":\"$from\",\"to\":\"$to\",\"data\":\"$data\"}"; fi
  done < "$CT"
done
# no from; the contract as sender; input instead of data
while read -r to data; do
  [ "$to" = - ] && continue
  both "{\"to\":\"$to\",\"input\":\"$data\"}"
  both "{\"from\":\"$C\",\"to\":\"$to\",\"data\":\"$data\"}"
done < "$CT"
# fees and gas on a few calls
T="\"to\":\"$P\",\"data\":\"$(cd_ 'transfer(address,uint256)' $A2 1)\""
B="\"to\":\"$C\",\"data\":\"$(cd_ 'burn(uint256)' 200)\""
R="\"to\":\"$C\",\"data\":\"$(cd_ 'nope()')\""
G="\"to\":\"$C\",\"data\":\"$(cd_ 'gasInfo()')\""
for from in $A0 $A2 $U; do
  for body in "$T" "$B" "$R" "$G"; do
    for fee in "" ",\"gasPrice\":\"$BF\"" ",\"gasPrice\":\"0x1\"" ",\"maxFeePerGas\":\"$BF\"" ",\"maxFeePerGas\":\"0x4a817c801\",\"maxPriorityFeePerGas\":\"0x1\"" ",\"maxPriorityFeePerGas\":\"0x5\"" ",\"maxFeePerGas\":\"0x1\"" ",\"maxFeePerGas\":\"0x5000000000\",\"maxPriorityFeePerGas\":\"0x6000000000\"" ",\"gasPrice\":\"0x1\",\"maxFeePerGas\":\"0x1\""; do
      both "{\"from\":\"$from\",$body$fee}"
    done
    for gas in 0x5208 0x7530 0x186a0 0xf4240 0x3938700 0x2faf081; do
      both "{\"from\":\"$from\",$body,\"gas\":\"$gas\"}"
      both "{\"from\":\"$from\",$body,\"gas\":\"$gas\",\"gasPrice\":\"$BF\"}"
    done
  done
done
# value, access lists
both "{\"from\":\"$A0\",\"to\":\"$A1\",\"value\":\"0x1\"}"
both "{\"from\":\"$A0\",\"to\":\"$A1\",\"value\":\"0x0\"}"
both "{\"from\":\"$A0\",\"to\":\"$A1\"}"
both "{\"from\":\"$U\",\"to\":\"$A1\"}"
both "{\"from\":\"$U\",\"to\":\"$C\"}"
both "{\"from\":\"$A0\",$T,\"accessList\":[{\"address\":\"$P\",\"storageKeys\":[\"0x0000000000000000000000000000000000000000000000000000000000000001\"]}]}"
both "{\"from\":\"$A0\",$B,\"accessList\":[{\"address\":\"$C\",\"storageKeys\":[]}],\"gasPrice\":\"$BF\"}"
both "{\"from\":\"$A0\",$B,\"accessList\":[{\"address\":\"$C\",\"storageKeys\":[]}],\"maxFeePerGas\":\"$BF\"}"
# Tempo AA requests (feeToken, nonceKey, calls, validity window)
XF=$(cd_ 'transfer(address,uint256)' $A2 1)
BA=$(cd_ 'balanceOf(address)' $A0)
NO=$(cd_ 'nope()')
BU=$(cd_ 'burn(uint256)' 300)
for from in $A0 $A1 $A2 $U; do
  for ft in "" ",\"feeToken\":\"$P\"" ",\"feeToken\":\"$T1\"" ",\"feeToken\":\"0x1234000000000000000000000000000000000001\""; do
    for c in "\"to\":\"$P\",\"data\":\"$XF\"" "\"to\":\"$P\",\"data\":\"$BA\"" "\"to\":\"$C\",\"data\":\"$NO\"" "\"to\":\"$C\",\"data\":\"$BU\"" \
             "\"calls\":[{\"to\":\"$P\",\"value\":\"0x0\",\"input\":\"$BA\"},{\"to\":\"$T1\",\"value\":\"0x0\",\"input\":\"$XF\"}]" \
             "\"calls\":[{\"to\":\"$C\",\"value\":\"0x0\",\"data\":\"$BU\"},{\"to\":\"$C\",\"value\":\"0x0\",\"data\":\"$NO\"}]"; do
      [ -z "$ft" ] && case "$c" in \"to\"*) continue;; esac
      both "{\"from\":\"$from\",$c$ft}"
      both "{\"from\":\"$from\",$c$ft,\"gasPrice\":\"$BF\"}"
      both "{\"from\":\"$from\",$c$ft,\"gas\":\"0x9c40\"}"
    done
  done
  both "{\"from\":\"$from\",\"to\":\"$P\",\"data\":\"$BA\",\"nonceKey\":\"0x5\"}"
  both "{\"from\":\"$from\",\"to\":\"$P\",\"data\":\"$XF\",\"nonceKey\":\"0x5\",\"gasPrice\":\"$BF\"}"
  both "{\"from\":\"$from\",\"to\":\"$P\",\"data\":\"$BA\",\"nonceKey\":\"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\"}"
  both "{\"from\":\"$from\",\"to\":\"$P\",\"data\":\"$BA\",\"nonceKey\":\"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\",\"validBefore\":\"0xffffffff\"}"
  both "{\"from\":\"$from\",\"to\":\"$P\",\"data\":\"$BA\",\"validAfter\":\"0xffffffff\"}"
  both "{\"from\":\"$from\",\"to\":\"$P\",\"data\":\"$BA\",\"validBefore\":\"0x1\"}"
  both "{\"from\":\"$from\",\"calls\":[{\"value\":\"0x0\",\"data\":\"0x600160005260206000f3\"}]}"
  both "{\"from\":\"$from\",\"calls\":[{\"value\":\"0x0\",\"data\":\"$BC\"}],\"feeToken\":\"$P\"}"
  both "{\"from\":\"$from\",\"calls\":[{\"to\":\"$P\",\"data\":\"$BA\"}]}"
  both "{\"from\":\"$from\",\"to\":\"$P\",\"value\":\"0x1\",\"feeToken\":\"$T1\"}"
  both "{\"from\":\"$from\",\"feeToken\":\"$T1\"}"
  both "{\"from\":\"$from\",\"to\":\"$P\",\"data\":\"$BA\",\"feeToken\":\"$T1\",\"gas\":\"0x5208\"}"
  both "{\"from\":\"$from\",\"to\":\"$P\",\"data\":\"$XF\",\"feeToken\":\"$T1\",\"maxFeePerGas\":\"$BF\",\"maxPriorityFeePerGas\":\"0x0\"}"
done

