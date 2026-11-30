#!/bin/sh
# decode_bench.sh: the RPC intake decode microbenchmark (docs/engine/microbench.md,
# "RPC intake decode"). Signs N transactions shaped as txgen's tip20 preset
# (drivers/node_load.tl kind 8: a 0x76 tx with one TIP-20 transfer call, an
# expiring nonce, a direct secp256k1 signature, pathUSD fees; accounts from
# drivers/node_keys.tl), builds drivers/engine_decode.tl with the follower's
# sources, runs it, checks tx 0's decoded fields and sender, and prints one
# line per stage:
#   decode <stage> <best ns/tx> <median ns/tx>
# (process CPU time, RUNS passes over all N txs; the stages are listed at the
# top of src-tl/drivers/engine_decode.tl).
# usage: scripts/engine/decode_bench.sh [OUT]   (OUT: also the raw output there)
# env: N (transactions, default 20000), RUNS (default 7), CPU (taskset -c CPU,
#      e.g. 0; default none), SYS (1: also the per-request syscall loops over
#      TCP loopback), TXGEN (a txgen ndjson, e.g. bench's tip20 workload: its
#      raw txs instead of node_load's), W (binaries and inputs, default
#      ~/.cache/tl-decode-bench), TLC (default tests/crypto/tlc.sh, over seed/tlc)
# Works from any checkout with seed/tlc (a bench box too: scripts/engine/run_box.sh
# step decode).
set -eu
R=$(cd "$(dirname "$0")/../.." && pwd)
cd "$R"
N=${N:-20000}; RUNS=${RUNS:-7}; SYS=${SYS:-0}; CPU=${CPU:-}
W=${W:-$HOME/.cache/tl-decode-bench}; TLC=${TLC:-tests/crypto/tlc.sh}
mkdir -p "$W"
SRC=$(cat src-tl/*.tl src-tl/*/*.tl scripts/node-follow/build.sh src-tl/node/*.sh | sha256sum | cut -c1-12)
B=$W/bin-$SRC; mkdir -p "$B"
one() { # one <out> <files under src-tl>
  o=$1; shift
  [ -x "$o" ] && return 0
  for x in "$@"; do cat "src-tl/$x"; printf '\n\034'; done | "${TL0C:-seed/tlc}" build0 > "$o.tmp" && chmod +x "$o.tmp" && mv "$o.tmp" "$o"
}
one "$B/keys" rt.tl sys.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl crypto/ecrecover.tl drivers/node_keys.tl
one "$B/load" rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl drivers/node_load.tl
if [ ! -x "$B/decode" ]; then
  DRIVER=src-tl/drivers/engine_decode.tl sh scripts/node-follow/build.sh "$TLC" "$B/decode.tmp" > /dev/null
  mv "$B/decode.tmp" "$B/decode"
fi
# the input: one "0x<raw>" line per tx, and tx 0's sender
if [ -n "${TXGEN:-}" ]; then
  IN=$W/txgen-$(head -c 4096 "$TXGEN" | sha256sum | cut -c1-12)-$N
  if [ ! -s "$IN" ]; then
    grep -o '"raw":"0x[0-9a-fA-F]*"' "$TXGEN" | head -n "$N" | sed 's/"raw":"\(.*\)"/\1/' > "$IN.tmp"; mv "$IN.tmp" "$IN"
  fi
  FROM=$(head -1 "$TXGEN" | grep -o '"sender":"0x[0-9a-fA-F]*"' | sed 's/.*"0x\(.*\)"/\1/' | tr A-F a-f)
else
  # txgen's tip20 preset: chain 1337, 100 gwei max and priority fees, gas
  # 300000, valid_before now + 25 s, transfers of 0x20c0..01 paying fees in
  # pathUSD (0x20c0..00), 1000 senders round robin
  KEY=$(echo "dec1 $N $(sha256sum < "$B/load") $(sha256sum < "$B/keys")" | sha256sum | cut -c1-12)
  IN=$W/in-$KEY
  if [ ! -s "$IN" ]; then
    NK=1000; [ "$N" -lt 2000 ] && NK=$((N / 2))
    "$B/keys" 0 $NK > "$W/keys-$KEY"
    { echo "C 1337 100000000000 300000 1795684700 $N 0 25 0 0 0 0 0 0 0x20c0000000000000000000000000000000000001 0x20c0000000000000000000000000000000000000 0 0 1"
      cat "$W/keys-$KEY"; } | "$B/load" | grep '^X ' > "$IN.x"
    s0=$(awk 'NR == 1 { print $2 }' "$IN.x")
    awk -v s="$s0" 'NR == s + 1 { print $3 }' "$W/keys-$KEY" > "$IN.from"
    awk '{ print $4 }' "$IN.x" > "$IN.tmp"
    rm -f "$IN.x"; mv "$IN.tmp" "$IN"
  fi
  FROM=$(cat "$IN.from")
fi
TS=; [ -n "$CPU" ] && TS="taskset -c $CPU"
OUTF=$W/out.$$
$TS "$B/decode" "$N" "$RUNS" "$SYS" < "$IN" > "$OUTF" 2>&1 || { cat "$OUTF" >&2; rm -f "$OUTF"; echo "decode_bench: driver failed" >&2; exit 1; }
[ -z "${1:-}" ] || cp "$OUTF" "$1"
# tx 0 has txgen's tip20 shape
chk=$(grep '^decode check ' "$OUTF")
ok=1
FF=$(printf 'ff%.0s' $(seq 32))
for want in "type=118 " " calls=1 " " sel=a9059cbb " " input=68 " " nonce_key=$FF " " fee_token=20c0000000000000000000000000000000000000 " " sig=65/0/0 " " sender=$FROM "; do
  case "$chk" in *"$want"*) ;; *) echo "decode_bench: tx 0 lacks '$want'" >&2; ok=0 ;; esac
done
grep '^decode ' "$OUTF" | grep -v '^decode check \|^decode answer0 '
echo "$chk" | sed 's/^decode check /decode_check /'
grep '^decode answer0 ' "$OUTF" | sed 's/^decode answer0 /decode_answer0 /'
echo "decode_bench: src=$SRC input=$IN cpu=${CPU:-any} shape_ok=$ok"
rm -f "$OUTF"
[ $ok = 1 ]
