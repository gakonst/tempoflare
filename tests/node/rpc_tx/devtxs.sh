#!/bin/sh
# Sends the transaction kinds presto and moderato lack to a fresh
# "tempo node --dev" chain (chain 1337, T14), for tests/node/rpc_tx: legacy
# with and without EIP-155 and a create, 0x1 with an access list, 0x2 with an
# access list and a create, 0x4, and hand-built 0x76 transactions: key
# authorizations with a witness, a bound account, limits with periods and
# call scopes, a configurableAccount key type and a configurable account's
# signature; aaAuthorizationList with secp256k1 and keychain entries; a
# fee payer; keychain V2 over secp256k1 and over a configurable account; a
# transaction sent by a configurable account.
# usage: tests/node/rpc_tx/devtxs.sh <rpc url>   (needs cast, jq)
# Then restart the node (keyIds the pool cached are not persisted) and run
# record.sh.
set -eu
export ETH_RPC_URL=$1
PK=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80    # dev account 0
PK2=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d   # dev account 1
A=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
B=0x70997970c51812dc3a010c7d01b50e0d17dc79c8
T0=0x20c0000000000000000000000000000000000000
DEAD=0x000000000000000000000000000000000000dead
SDOM=$(printf %s "tempo:configurable-account:signature" | od -An -tx1 | tr -d ' \n')
ADOM=$(printf %s "tempo:configurable-account:account" | od -An -tx1 | tr -d ' \n')
hx() { v=$(printf %x "$1"); [ "$v" = 0 ] && { echo 0x; return; }; [ $((${#v} % 2)) -eq 1 ] && v=0$v; echo 0x$v; }
nonce() { hx "$(cast nonce "$1")"; }
ok() { grep -Eq '"status": ?"0x1"' && echo "ok $1" || { echo "FAIL $1"; exit 1; }; }
# Tempo fields before the fee payer slot and after it: tx_fields <nonce> <calls> <access list> <auths> <key auth json or empty>
tx_fields() { echo '"0x0539","0x3b9aca00","0x04a817c800","0x5b8d80",'"$2,$3"',"0x","'"$1"'","0x","0x","'$T0'","0x",'"$4$5"; }
publish76() { cast publish "0x76$(cast to-rlp "[$1,\"$2\"]" | sed 's/^0x//')" | ok "$3"; sleep 1.5; }
sighash76() { cast keccak "0x76$(cast to-rlp "[$1]" | sed 's/^0x//')"; }
# a configurable account (owner OW, weight 1, threshold 1, version 0, salt SALT)
OW=$(cast keccak rpc-tx-owner1); SALT=$(cast keccak rpc-tx-salt1)
O=$(cast wallet address "$OW" | tr A-F a-f)
ACC=0x$(cast keccak "0x$ADOM${SALT#0x}0101${O#0x}01" | cut -c27-66)
ca_sig() {  # ca_sig <inner digest>: the 0x05-less RLP of the account's signature over it
  D=$(cast keccak "0x$SDOM${1#0x}${ACC#0x}0000000000000000")
  cast to-rlp '["'$ACC'",["'$SALT'","0x","0x01",[["'$O'","0x01"]]],["'"$(cast wallet sign --no-hash "$D" --private-key "$OW")"'"]]'
}
s() { cast send --json "$@" | ok "$*"; }

s --private-key $PK --legacy $DEAD
s --private-key $PK --legacy --create 0x600160005260206000f3
s --private-key $PK --legacy --access-list '[{"address":"'$T0'","storageKeys":["0x0000000000000000000000000000000000000000000000000000000000000001","0x00000000000000000000000000000000000000000000000000000000000000ff"]}]' $DEAD
s --private-key $PK --access-list '[{"address":"'$T0'","storageKeys":["0x0000000000000000000000000000000000000000000000000000000000000001"]},{"address":"'$DEAD'","storageKeys":[]}]' $DEAD
s --private-key $PK --create 0x600160005260206000f3
s --private-key $PK --tempo.fee-token $T0 --access-list '[{"address":"'$T0'","storageKeys":["0x0000000000000000000000000000000000000000000000000000000000000001"]}]' --tempo.valid-after 1000 --tempo.valid-before $(( $(date +%s) + 3000 )) $DEAD
s --private-key $PK --gas-limit 300000 --tempo.sponsor $B --tempo.sponsor-signer private-key://$PK2 $DEAD
yes | cast send --json --private-key $PK --auth "$(cast wallet sign-auth $DEAD --private-key $PK2 --nonce "$(cast nonce $B)")" $DEAD | ok 7702
# pre-EIP-155 legacy from B
F='"'$(nonce $B)'","0x04a817c800","0x07a120","'$DEAD'","0x","0x"'
SG=$(cast wallet sign --no-hash "$(cast keccak "$(cast to-rlp "[$F]")")" --private-key $PK2)
R=$(echo "$SG" | cut -c3-66 | sed 's/^0*//'); S=$(echo "$SG" | cut -c67-130 | sed 's/^0*//'); V=$(echo "$SG" | cut -c131-132)
cast publish "$(cast to-rlp "[$F,\"0x$V\",\"0x$R\",\"0x$S\"]")" | ok pre155; sleep 1.5
# key authorizations (root-signed, in root-signed 0x76 txs)
CALL1='[["'$DEAD'","0x","0x"]]'
i=0
for opts in "--witness 0x2222222222222222222222222222222222222222222222222222222222222222" "--bind-account $A" \
  "--key-type p256 --expiry 99999999999 --enforce-limits --limit $T0:1000:3600 --limit 0x20c0000000000000000000000000000000000001:5 --scope $T0:0xa9059cbb@$DEAD --scope 0x000000000000000000000000000000000000bEEF"; do
  i=$((i + 1)); K=$(cast keccak "rpc-tx-k$i")
  KA=$(cast key-auth sign --chain-id 1337 "$(cast wallet address "$K")" $opts --private-key $PK)
  F=$(tx_fields "$(nonce $A)" "$CALL1" '[]' '[]' ",$(cast from-rlp "$KA")")
  publish76 "$F" "$(cast wallet sign --no-hash "$(sighash76 "$F")" --private-key $PK)" "keyauth $opts"
done
# keychain V2 with the first key (cast)
cast send --json --tempo.access-key "$(cast keccak rpc-tx-k1)" --tempo.root-account $A $DEAD | ok keychain
# aaAuthorizationList: B's secp256k1 entry and A's keychain V2 entry (key k3, not authorized)
AH=$(cast keccak "0x05$(cast to-rlp '["0x0539","'$DEAD'","'$(nonce $B)'"]' | sed 's/^0x//')")
NA=$(hx $(( $(cast nonce $A) + 1 )))
AH2=$(cast keccak "0x05$(cast to-rlp '["0x","0x000000000000000000000000000000000000beef","'$NA'"]' | sed 's/^0x//')")
SK=$(cast wallet sign --no-hash "$(cast keccak "0x04${AH2#0x}${A#0x}")" --private-key "$(cast keccak rpc-tx-k3)")
AU='[["0x0539","'$DEAD'","'$(nonce $B)'","'"$(cast wallet sign --no-hash "$AH" --private-key $PK2)"'"],["0x","0x000000000000000000000000000000000000beef","'$NA'","0x04'"${A#0x}${SK#0x}"'"]]'
F=$(tx_fields "$(nonce $A)" '[["'$DEAD'","0x","0x"],["0x000000000000000000000000000000000000beef","0x","0x1234"]]' '[["'$T0'",[]],["'$DEAD'",["0x0000000000000000000000000000000000000000000000000000000000000003"]]]' "$AU" "")
publish76 "$F" "$(cast wallet sign --no-hash "$(sighash76 "$F")" --private-key $PK)" aa_auths
# the configurable account: funded, then a tx it signs
cast send --json --private-key $PK $T0 'transfer(address,uint256)' $ACC 100000000000 | ok fund
F=$(tx_fields "$(nonce $ACC)" "$CALL1" '[]' '[]' "")
publish76 "$F" "0x05$(ca_sig "$(sighash76 "$F")" | sed 's/^0x//')" ca_tx
# the account authorizes a key with its own signature (limits, scope, expiry)
KAJ='["0x0539","0x","'$(cast wallet address "$(cast keccak rpc-tx-k4)")'","0x174876e7ff",[["'$T0'","0x0f4240"]],[["'$DEAD'",[]]]]'
KS=$(ca_sig "$(cast keccak "$(cast to-rlp "$KAJ")")")
F=$(tx_fields "$(nonce $ACC)" "$CALL1" '[]' '[]' ",[$KAJ,\"0x05${KS#0x}\"]")
publish76 "$F" "0x05$(ca_sig "$(sighash76 "$F")" | sed 's/^0x//')" ca_keyauth
# A grants the configurable account as a configurableAccount key, then a V2 keychain tx over it
KAJ='["0x0539","0x03","'$ACC'"]'
F=$(tx_fields "$(nonce $A)" "$CALL1" '[]' '[]' ",[$KAJ,\"$(cast wallet sign --no-hash "$(cast keccak "$(cast to-rlp "$KAJ")")" --private-key $PK)\"]")
publish76 "$F" "$(cast wallet sign --no-hash "$(sighash76 "$F")" --private-key $PK)" ca_grant
F=$(tx_fields "$(nonce $A)" "$CALL1" '[]' '[]' "")
I=$(cast keccak "0x04$(sighash76 "$F" | sed 's/^0x//')${A#0x}")
publish76 "$F" "0x04${A#0x}05$(ca_sig "$I" | sed 's/^0x//')" keychain_ca
