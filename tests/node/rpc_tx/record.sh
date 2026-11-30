#!/bin/sh
# Rebuilds tests/node/rpc_tx's fixture: for each "<chain> <number>" line of
# blocks.txt (presto: https://rpc.tempo.xyz, moderato:
# https://rpc.moderato.tempo.xyz), debug_getRawBlock into raw.txt.gz ("R <hex>")
# and eth_getBlockByNumber(full=true)'s transactions into rust.jsonl.gz, in
# blocks.txt order. With DEV_RPC=<url> (a "tempo node --dev" chain that
# devtxs.sh filled and that was restarted since, so that no keyId the pool
# cached is served) every non-empty block of it replaces blocks.txt's dev
# lines. The presto/moderato blocks were picked by scanning both chains for
# one block (the smallest found) per transaction shape: type, signature kind,
# key authorization fields, fee payer, aaAuthorizationList, validity window,
# access list, multiple calls, create, nonce key, fee token.
# usage: tests/node/rpc_tx/record.sh   (repo root; needs curl, jq)
set -eu
D=tests/node/rpc_tx
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
url() { case $1 in presto) echo https://rpc.tempo.xyz;; moderato) echo https://rpc.moderato.tempo.xyz;; dev) echo "$DEV_RPC";; esac; }
grep -v '^dev ' $D/blocks.txt > "$W/blocks"
if [ -n "${DEV_RPC:-}" ]; then
  h=$(curl -s "$DEV_RPC" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r .result)
  n=1
  while [ $n -le $((h)) ]; do
    c=$(curl -s "$DEV_RPC" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockTransactionCountByNumber","params":["'$(printf 0x%x $n)'"]}' | jq -r .result)
    [ "$c" = 0x0 ] || echo "dev $n" >> "$W/blocks"
    n=$((n + 1))
  done
else
  grep '^dev ' $D/blocks.txt >> "$W/blocks" || true
fi
: > "$W/raw"; : > "$W/rust"
while read -r c n; do
  q=$(printf 0x%x "$n")
  curl -s -m 60 "$(url "$c")" -H 'content-type: application/json' \
    -d '[{"jsonrpc":"2.0","id":1,"method":"debug_getRawBlock","params":["'$q'"]},{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["'$q'",true]}]' > "$W/r"
  jq -e '.[0].result and .[1].result' "$W/r" > /dev/null || { echo "record: $c $n: no answer"; exit 1; }
  jq -r '.[0].result' "$W/r" | sed 's/^0x/R /' >> "$W/raw"
  jq -c '.[1].result.transactions[]' "$W/r" >> "$W/rust"
done < "$W/blocks"
gzip -9n < "$W/raw" > $D/raw.txt.gz
gzip -9n < "$W/rust" > $D/rust.jsonl.gz
cp "$W/blocks" $D/blocks.txt
echo "record: $(wc -l < "$W/blocks") blocks, $(wc -l < "$W/rust") txs"
