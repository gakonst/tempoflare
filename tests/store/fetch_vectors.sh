#!/bin/sh
# Refetch the state-root test vectors verbatim into tests/store/vectors/.
# Usage: sh tests/store/fetch_vectors.sh   (from the repository root)
set -eu
cd "$(dirname "$0")/vectors"
ET=https://raw.githubusercontent.com/ethereum/tests/develop/TrieTests
for f in trietest.json trieanyorder.json trietest_secureTrie.json \
         trieanyorder_secureTrie.json hex_encoded_securetrie_test.json \
         trietestnextprev.json; do
    curl -fsSL "$ET/$f" -o "$f"
done
RLP=https://raw.githubusercontent.com/ethereum/tests/develop/RLPTests
curl -fsSL "$RLP/rlptest.json" -o rlptest.json
curl -fsSL "$RLP/invalidRLPTest.json" -o invalidRLPTest.json
curl -fsSL "$RLP/RandomRLPTests/example.json" -o rlp_random_example.json
RETH=https://raw.githubusercontent.com/paradigmxyz/reth/main/crates/chainspec/res/genesis
for n in mainnet sepolia holesky; do
    curl -fsSL "$RETH/$n.json" -o "genesis_$n.json"
done
TEMPO=https://raw.githubusercontent.com/tempoxyz/tempo/main/crates/chainspec/src/genesis
for n in presto moderato dev; do
    curl -fsSL "$TEMPO/$n.json" -o "tempo_$n.json" || echo "missing: tempo $n" >&2
done

# Expected genesis state roots (state_roots.txt, 'file-stem 0xroot', not
# fetched by this script; 'unknown' when no source gives one):
#   genesis_mainnet: reth's mainnet.json "stateRoot" and block 0 from
#     https://eth.drpc.org and https://rpc.flashbots.net (eth_getBlockByNumber
#     ["0x0", false]; hash 0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3)
#   genesis_sepolia: reth's sepolia.json "stateRoot" and block 0 from
#     https://ethereum-sepolia-rpc.publicnode.com
#     (hash 0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9)
#   genesis_holesky: reth's holesky.json "stateRoot" (no free public holesky
#     RPC answered)
#   tempo_presto: block 0 from https://rpc.tempo.xyz (eth_chainId 0x1079 =
#     4217, presto's chainId; hash 0x49d7ec7085e77bf5a403d0fcb4cfc42a4084a89dfff60477579c5e09c9e03c54)
#   tempo_moderato: block 0 from https://rpc.moderato.tempo.xyz (eth_chainId
#     0xa5bf = 42431; hash 0xba49153e6f3996a340f3fe3d69e7c0826b717ae672cb115cf0527cada0b78e9e)
#   tempo_dev: unknown (a local dev chain, no public RPC)
# Refetch one with:
#   curl -s -H 'content-type: application/json' \
#     -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x0",false]}' URL
