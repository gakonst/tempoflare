#!/bin/sh
# Genesis vectors for the import driver: block 0 of a chain with the
# chainspec genesis it must match.
#   C <chain id>
#   V <fork ordinal> <timestamp>              per scheduled hardfork (forks.sh)
#   V g <gas>                                 config.generalGasLimit (forks.sh)
#   G <nonce> <timestamp> <gas limit> <base fee> <extra data> <mix hash> <coinbase>
#   B 0 <hash> 0
#   A <addr> <balance32> <nonce> <code>     per genesis alloc account
#   S <addr> <slot32> <value32>             per alloc storage slot
#   R <debug_getRawBlock hex of block 0>
#   E <nonce> <timestamp> <gas limit> <base fee> <flags> <blob gas used>
#     <excess blob gas> <difficulty, 32 bytes> <mix hash> <coinbase> <extra>
#                                           with rpc url "-", in place of
#     B 0 and R: block 0's header fields from genesis.json alone, which the
#     full-state validator (node/val_glue.tl vg_gen_synth) builds block 0
#     from over the alloc's state root; flags: 1 base fee (London at block
#     0; genesis baseFeePerGas, else 1 gwei), 2 Shanghai, 4 Cancun, 8 Prague
#     active at the genesis timestamp (Amsterdam is refused)
# usage: genesis.sh <genesis.json> <rpc url | -> [count] > vectors.txt
# (rpc url may be a file holding block 0 as fetch.sh lines, B and R)
# (tempoxyz/tempo crates/chainspec/src/genesis/{presto,moderato}.json). With
# count > 1, blocks 1..count-1 follow as fetch.sh lines (PRE=1 prestate).
set -eu
# jq reads genesis.json: without it every vector below is missing, so stop
# here rather than print a partial genesis a caller's pipeline would hide.
command -v jq > /dev/null || { echo "genesis.sh: jq not found (apt-get install jq)" >&2; exit 2; }
G=$1; RPC=$2; COUNT=${3:-1}
D=$(dirname "$0")
TMP=$(mktemp)
jq -r '
  def pad: ltrimstr("0x") | if length < 16 then ("0" * (16 - length)) + . else . end;
  def num: if type == "number" then . else (ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 elif $c >= 65 then $c - 55 else $c - 48 end))) end;
  "C \(.config.chainId)",
  "G \(.nonce | pad) \(.timestamp | num) \(.gasLimit | num) \(.baseFeePerGas | num) \(.extraData // "0x") \(.mixHash // "0x00") \(.coinbase // "0x0000000000000000000000000000000000000000")"' "$G"
sh "$D/forks.sh" "$G"
if [ "$RPC" = - ]; then
  [ "$COUNT" = 1 ] || { echo "genesis.sh: no rpc, no blocks after 0" >&2; exit 2; }
  jq -r '
    def num: if type == "number" then . else (ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 elif $c >= 65 then $c - 55 else $c - 48 end))) end;
    def hexw($n): ltrimstr("0x") | ascii_downcase | if length < $n then ("0" * ($n - length)) + . else . end;
    def on($k): (.config[$k] // null) as $v | $v != null and ($v | num) <= (.timestamp | num);
    if (.number // 0 | num) != 0 or ((.parentHash // "0x0") | hexw(64)) != ("0" * 64) then error("genesis.sh: a genesis number or parent hash is not supported")
    elif on("amsterdamTime") then error("genesis.sh: Amsterdam at genesis is not supported")
    else
      (if (.config.londonBlock // null) != null and (.config.londonBlock | num) == 0 then 1 else 0 end) as $f1
      | "E 0x\(.nonce // "0x0" | hexw(16)) \(.timestamp | num) \(.gasLimit | num) \(.baseFeePerGas // "0x3b9aca00" | num) \($f1 + (if on("shanghaiTime") then 2 else 0 end) + (if on("cancunTime") then 4 else 0 end) + (if on("pragueTime") then 8 else 0 end)) \(.blobGasUsed // 0 | num) \(.excessBlobGas // 0 | num) 0x\(.difficulty // "0x0" | hexw(64)) 0x\(.mixHash // "0x0" | hexw(64)) 0x\(.coinbase // "0x0" | hexw(40)) \(.extraData // "0x" | ascii_downcase | if startswith("0x") then . else "0x" + . end)"
    end' "$G"
  : > "$TMP"
elif [ -f "$RPC" ]; then cp "$RPC" "$TMP"; else sh "$D/fetch.sh" "$RPC" 0 1 > "$TMP"; fi
grep '^B' "$TMP" || :
jq -r '
  def pad64: ltrimstr("0x") | if length < 64 then ("0" * (64 - length)) + . else . end;
  def num: if type == "number" then . else (ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 elif $c >= 65 then $c - 55 else $c - 48 end))) end;
  def addr: ascii_downcase | if startswith("0x") then . else "0x" + . end;
  .alloc | to_entries[] | (.key | addr) as $a
  | "A \($a) \((.value.balance // "0x0") | pad64) \((.value.nonce // 0) | num) \(.value.code // "0x")",
    ((.value.storage // {}) | to_entries[] | "S \($a) \(.key | pad64) \(.value | pad64)")' "$G"
grep '^R' "$TMP" || :
rm -f "$TMP"
if [ "$COUNT" -gt 1 ]; then PRE=1 sh "$D/fetch.sh" "$RPC" 1 $((COUNT - 1)); fi
