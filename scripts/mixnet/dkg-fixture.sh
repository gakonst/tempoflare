#!/bin/sh
# The DKG fixture of a devnet for src-tl/drivers/dkg_outcome.tl on stdout:
# L (epoch length), G (genesis extra data), V (the genesis alloc's
# validator config V2 storage), optionally S (a dealer's ed25519 secret,
# hex), then every block from 1 to LAST with extra data, as X (a dealer
# log) or O (an epoch's last block: the next outcome), read from an RPC
# node's canonical (finalized) chain.
# usage: scripts/mixnet/dkg-fixture.sh <genesis.json> <rpc url> <last height> [secret hex]
set -eu
G=$1; RPC=$2; LAST=$3; S=${4:-}
L=$(jq -r .config.epochLength "$G")
echo "L $L"
echo "G $(jq -r .extraData "$G" | cut -c3-)"
[ -z "$S" ] || echo "S $S"
jq -r '.alloc["0xcccccccc00000000000000000000000000000001"].storage // {} | to_entries[] | "V \(.key | .[2:]) \(.value | .[2:])"' "$G" | sort
h=1
while [ "$h" -le "$LAST" ]; do
  x=$(curl -sf -m 30 -X POST -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$(printf 0x%x "$h")\",false]}" "$RPC" | jq -r .result.extraData)
  if [ "$x" != 0x ] && [ "$x" != null ]; then
    if [ $(((h + 1) % L)) = 0 ]; then echo "O $h ${x#0x}"; else echo "X $h ${x#0x}"; fi
  fi
  h=$((h + 1))
done
