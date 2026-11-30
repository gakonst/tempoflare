#!/bin/sh
# eth_call / eth_estimateGas (src-tl/node/rpc_call.tl) against the Rust tempo
# node, offline. input.txt.gz is a one-node dev chain (tempo v1.18.3,
# tempo node --dev) from genesis: genesis.sh lines and fetch-live.sh
# (FIN=0 PRE=0) blocks 1..9 (TIP-20 transfers, a contract created and
# called, a revert, an approve, a 0x76 tx paying in another token and a
# 0x76 batch), with "J <JSON-RPC request>" lines after block 5 (at "0x5")
# and after block 9 (at "latest"); expected.jsonl.gz holds the Rust node's
# responses to them, in order. drivers/rpc_call_check.tl (the live
# follower plus J lines) answers each, and every response must equal the
# Rust one byte for byte; every block must still import with state=ok
# after the calls in between (the calls leave the state as it was).
# Requests: TIP-20 balanceOf / transfer / approve / transferFrom from
# funded, unfunded and contract senders and without one, contract views,
# reverts (reason strings, custom errors, panics, Tempo precompile errors,
# raw bytes), halts, creates, value, fee fields (gasPrice, 1559, conflicts,
# below the base fee), gas limits too low and above the cap, access lists,
# and Tempo requests (feeToken, nonceKey, expiring nonces, validity windows,
# calls batches, creates). regen.sh rebuilds the fixture.
# usage: tests/node/rpc_call/run.sh <tlc>   (from the repository root)
set -eu
TLC=$1
S=src-tl
D=tests/node/rpc_call
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
export FIN=1 STATE_FILES=full
. "$S/node/sources.sh" > /dev/null
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl \
  $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $FINS $S/node/import.tl \
  $S/node/follow.tl $S/node/snap.tl $S/node/rpc_json.tl $S/node/rpc_err_stub.tl $S/node/rpc_call.tl \
  $S/drivers/rpc_call_check.tl -o "$OUT/rcc" > /dev/null
gzip -dc "$D/input.txt.gz" > "$OUT/in.txt"
"$OUT/rcc" < "$OUT/in.txt" > "$OUT/out.txt"
grep '^rpc ' "$OUT/out.txt" | cut -c5- > "$OUT/tl.jsonl" || true
gzip -dc "$D/expected.jsonl.gz" > "$OUT/rust.jsonl"
grep '^J ' "$OUT/in.txt" | sed 's/.*"method":"\([A-Za-z_]*\)".*/\1/' > "$OUT/methods"
blocks=$(grep -c '^blk [1-9]' "$OUT/out.txt" || true)
sok=$(grep -c '^blk [1-9].* state=ok' "$OUT/out.txt" || true)
nt=$(wc -l < "$OUT/tl.jsonl")
nr=$(wc -l < "$OUT/rust.jsonl")
paste -d'\t' "$OUT/methods" "$OUT/rust.jsonl" "$OUT/tl.jsonl" | awk -F'\t' -v b="$blocks" -v s="$sok" -v nt="$nt" -v nr="$nr" '
  { n[$1]++; if ($2 == $3) ok[$1]++; else if (bad++ < 5) print "mismatch " NR ": rust " substr($2, 1, 200) " tl " substr($3, 1, 200) }
  END {
    printf "rpc_call: eth_call %d/%d, estimateGas %d/%d match, blocks state=ok %d/%d\n", ok["eth_call"], n["eth_call"], ok["eth_estimateGas"], n["eth_estimateGas"], s, b
    if (nt != nr || ok["eth_call"] != n["eth_call"] || ok["eth_estimateGas"] != n["eth_estimateGas"] || s != b || b != 9) exit 1
  }'
