#!/bin/sh
# eth_sendRawTransaction, txpool_*, eth_getTransactionCount at "pending" and
# pending transaction filters (src-tl/node/rpc_pool.tl) against the Rust
# tempo node, offline, over two dev chains with the raw transactions, pool
# queries and filter polls of their scenarios as "J" lines between blocks:
#   . (scenario.sh): a chain mined a block per pending transaction:
#     accepted transactions of every type (0x0, 0x1, 0x2, 0x76 with a fee
#     token, a 2D nonce key and an expiring nonce), queued nonce gaps on the
#     account and a 2D key and a fee cap below the base fee, duplicate and
#     replacement rules, each rejection class (empty, undecodable and
#     trailing bytes, chain id, intrinsic gas, the gas limit cap, funds,
#     value, fee token, account and 2D nonce too low), and the gaps filled;
#   idle (idle/scenario.sh): a chain that mines nothing, so pending entries,
#     promotions, replaced pending entries and the pending nonce are seen;
#   limits (limits/scenario.sh, also mining nothing): the pool-only limits,
#     an oversized transaction (over 128 KiB, built by limits/oversized.py),
#     0x76 access lists over 256 accounts and 256 keys in one entry, and a
#     valid_after over 120 s past the wall clock (whose bound, the node's
#     clock, is masked), beside the same kinds inside the limits.
# tests/node/rpc_filter/run.sh replays them: every answer must be Rust's
# byte for byte. regen.sh rebuilds a fixture.
# usage: tests/node/rpc_pool/run.sh <tlc>   (from the repository root)
set -eu
exec sh tests/node/rpc_filter/run.sh "$1" tests/node/rpc_pool tests/node/rpc_pool/idle tests/node/rpc_pool/limits
