#!/bin/sh
# Transaction JSON parity with the Rust tempo node (node/rpc_tx.tl).
# usage: tests/node/rpc_tx/run.sh <tlc>   (from the repo root)
#
# Builds drivers/rpc_tx_check.tl with the live follower's sources (the
# list of scripts/node-follow/build.sh, FIN=1, STATE_FILES=full, with
# node/rpc_json.tl + node/rpc_tx.tl + the driver in place of
# drivers/node_follow.tl), feeds it the recorded raw blocks
# (raw.txt.gz: "R <debug_getRawBlock hex>" lines, from presto, moderato and a
# local "tempo node --dev" chain) and compares every transaction object it
# prints with the one the Rust node served for it (rust.jsonl.gz: each
# block's eth_getBlockByNumber(full=true) transactions, one per line, in
# block order), both canonicalised by jq -S (key order free, values exact).
# Prints each mismatch and, last,
#   rpc_tx: <ok>/<n> txs match (types: 0x0 <n>, ...; sigs: secp256k1 <n>, ...)
# exit 1 on any mismatch. record.sh rebuilds the fixture.
set -eu
TLC=$1
S=src-tl
D=tests/node/rpc_tx
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
export FIN=1
STATE_FILES=${STATE_FILES:-full}
export STATE_FILES
. "$S/node/sources.sh" > /dev/null
case " $ST " in *"/state_full.tl "*) SNAP=$S/node/snap.tl;; *) SNAP=$S/node/snap_stub.tl;; esac
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl \
  $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $FINS $S/node/import.tl \
  $S/node/follow.tl $SNAP $S/node/rpc_json.tl $S/node/rpc_tx.tl $S/drivers/rpc_tx_check.tl -o "$OUT/check" > /dev/null
gzip -dc $D/raw.txt.gz | "$OUT/check" > "$OUT/tl.jsonl"
gzip -dc $D/rust.jsonl.gz | jq -c -S . > "$OUT/rust.jsonl"
jq -c -S . "$OUT/tl.jsonl" > "$OUT/tl.sorted.jsonl" 2> "$OUT/jq.err" || { echo "rpc_tx: driver output is not JSON: $(head -c 300 "$OUT/jq.err")"; exit 1; }
n=$(wc -l < "$OUT/rust.jsonl")
m=$(wc -l < "$OUT/tl.sorted.jsonl")
paste -d '\n' "$OUT/rust.jsonl" "$OUT/tl.sorted.jsonl" | awk -v out="$OUT" '
  NR % 2 == 1 { r = $0; next }
  { i = NR / 2; if ($0 == r) ok++; else { bad++; if (bad <= 5) { print "MISMATCH tx " i; print "  rust " substr(r, 1, 2000); print "  tl   " substr($0, 1, 2000) } } }
  END { print ok + 0 > out "/ok" }'
ok=$(cat "$OUT/ok")
sum=$(jq -r 'def sk(s): if s == null then "none" elif (s|type) == "string" then "configurableAccount" elif s.type then s.type else "keychain" + (s.version // "v1") end; "t " + .type, "s " + (if .type == "0x76" then sk(.signature) else "secp256k1" end)' "$OUT/rust.jsonl" | sort | uniq -c | awk '
  $2 == "t" { t = t (t == "" ? "" : ", ") $3 " " $1 } $2 == "s" { s = s (s == "" ? "" : ", ") $3 " " $1 }
  END { printf "types: %s; sigs: %s", t, s }')
if [ "$m" -ne "$n" ]; then echo "rpc_tx: driver printed $m txs, recorded $n"; fi
echo "rpc_tx: $ok/$n txs match ($sum)"
[ "$n" -gt 0 ] && [ "$ok" -eq "$n" ] && [ "$m" -eq "$n" ]
