#!/bin/sh
# Head-relative JSON-RPC requests for a chain whose head is block H, one
# per line (ids from 1), on the dev chain's accounts (the anvil key 0
# sender, pathUSD and its first slots): at every height eth_blockNumber,
# the gas-price oracle (eth_gasPrice, eth_maxPriorityFeePerGas,
# eth_blobBaseFee), the counts, state methods, eth_call and eth_feeHistory
# under latest, pending, safe and finalized, and the block methods under
# pending (no block: null, or -32001 for debug_getRaw*); at every third
# height the bulky block, receipt and log methods under one of the four
# tags in turn; eth_getLogs from earliest to a tag while that range is
# short (H <= 12), and the earliest block every 20 heights.
# usage: scripts/node-rpc/heads.sh <H> > requests.jsonl
set -eu
H=$1
jq -nc --argjson h "$H" '
  def q($m; $p): {jsonrpc: "2.0", method: $m, params: $p};
  "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266" as $k0
  | "0x20c0000000000000000000000000000000000000" as $tok
  | ["latest", "pending", "safe", "finalized"] as $tags
  | (if $h % 3 == 0 then $tags[($h / 3 | floor) % 4] else "" end) as $big
  | [ q("eth_blockNumber"; []), q("eth_gasPrice"; []), q("eth_maxPriorityFeePerGas"; []),
      q("eth_blobBaseFee"; []), q("eth_gasPrice"; ["0x1"]),
      ($tags[] as $t
        | (if $t == $big then q("eth_getBlockByNumber"; [$t, false]), q("eth_getBlockByNumber"; [$t, true]) else empty end),
          q("eth_getBlockTransactionCountByNumber"; [$t]), q("eth_getUncleCountByBlockNumber"; [$t]),
          (if $t == $big or $t == "pending" then
            q("eth_getBlockReceipts"; [$t]), q("eth_getHeaderByNumber"; [$t]),
            q("eth_getTransactionByBlockNumberAndIndex"; [$t, "0x0"]),
            q("eth_getUncleByBlockNumberAndIndex"; [$t, "0x0"]),
            q("debug_getRawHeader"; [$t]), q("debug_getRawBlock"; [$t]), q("debug_getRawReceipts"; [$t])
          else empty end),
          q("eth_feeHistory"; ["0x4", $t, [25, 75]]),
          (if $t == $big then q("eth_getLogs"; [{fromBlock: $t, toBlock: $t}]) else empty end),
          (if $h <= 12 then q("eth_getLogs"; [{fromBlock: "earliest", toBlock: $t}]) else empty end),
          (if $t == $big then q("eth_getLogs"; [{fromBlock: $t}]) else empty end),
          q("eth_getBalance"; [$k0, $t]), q("eth_getTransactionCount"; [$k0, $t]),
          q("eth_getCode"; [$tok, $t]), q("eth_getStorageAt"; [$tok, "0x0", $t]),
          q("eth_getStorageAt"; [$tok, "0x1", $t]),
          q("eth_call"; [{to: $tok, data: "0x18160ddd"}, $t]),
          q("eth_getTransactionCount"; [$k0, {blockNumber: $t}])),
      (if $h % 20 == 0 then
        q("eth_getBlockByNumber"; ["earliest", false]), q("eth_getHeaderByNumber"; ["earliest"]),
        q("eth_getBlockTransactionCountByNumber"; ["earliest"]), q("debug_getRawHeader"; ["earliest"]),
        q("eth_feeHistory"; ["0x1", "earliest", [50]])
      else empty end),
      q("eth_getLogs"; [{fromBlock: "earliest", toBlock: "earliest"}]),
      (if $big != "" then q("eth_getLogs"; [{toBlock: "latest"}]), q("eth_getLogs"; [{}]) else empty end)
    ] | to_entries[] | .value + {id: (.key + 1)}'
