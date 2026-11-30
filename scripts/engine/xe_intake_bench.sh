#!/bin/sh
# xe_intake_bench.sh: xe's intake front end offline (src-tl/xe/xe_fe.tl,
# docs/engine/xe_intake.md section 5). The same inputs as
# scripts/engine/decode_bench.sh (N transactions shaped as txgen's tip20
# preset, drivers/node_load.tl kind 8, or a txgen ndjson's raw txs), each as
# the HTTP request txgen's bench send sends; builds drivers/xe_intake.tl with
# the follower's sources plus xe's, runs it (MODE 0) and prints one line per
# stage:
#   xe_intake <stage> <best ns/tx> <median ns/tx>
# (process CPU time, RUNS passes over all N; the stages are listed at the top
# of src-tl/drivers/xe_intake.tl: fe_head, fe_json_hex, fe_walk, fe_stage,
# fe_hash, fe_recover, fe_seen, fe_answer, fe_keccak, fe_parse, fe_total),
# checks that tx 0 is staged hot with the expected sender, and with CMP=1
# (default) runs scripts/engine/decode_bench.sh on the same input and N for
# the same stages through today's code (its "decode <stage>" lines: http_head,
# json, hex, keccak, decode, sighash, recover_b256, replay, answer).
# usage: scripts/engine/xe_intake_bench.sh [OUT]   (OUT: also the raw output there)
# env: N (default 20000), RUNS (default 7), CPU (taskset -c CPU), TXGEN (a
#      txgen ndjson), MEMO (percent of node_load's transactions that call
#      transferWithMemo instead of transfer, default 0: txgen's tip20; 55 is
#      the public mix's share; both hot), CMP (1: also decode_bench.sh, on
#      its own tip20 input), W (binaries and inputs,
#      default ~/.cache/tl-xe-intake-bench), TLC (default tests/crypto/tlc.sh)
# Works from any checkout with seed/tlc (a bench box too: scripts/engine/run_box.sh
# step xe_intake).
set -eu
R=$(cd "$(dirname "$0")/../.." && pwd)
cd "$R"
N=${N:-20000}; RUNS=${RUNS:-7}; CPU=${CPU:-}; CMP=${CMP:-1}; MEMO=${MEMO:-0}
W=${W:-$HOME/.cache/tl-xe-intake-bench}; TLC=${TLC:-tests/crypto/tlc.sh}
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
if [ ! -x "$B/xi" ]; then
  DRIVER="src-tl/xe/xe_rec.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_mem.tl src-tl/xe/xe_fe.tl src-tl/drivers/xe_intake.tl" sh scripts/node-follow/build.sh "$TLC" "$B/xi.tmp" > /dev/null
  mv "$B/xi.tmp" "$B/xi"
fi
# the input: one "0x<raw>" line per tx, and tx 0's sender (decode_bench.sh's)
if [ -n "${TXGEN:-}" ]; then
  IN=$W/txgen-$(head -c 4096 "$TXGEN" | sha256sum | cut -c1-12)-$N
  if [ ! -s "$IN" ]; then
    grep -o '"raw":"0x[0-9a-fA-F]*"' "$TXGEN" | head -n "$N" | sed 's/"raw":"\(.*\)"/\1/' > "$IN.tmp"; mv "$IN.tmp" "$IN"
  fi
  FROM=$(head -1 "$TXGEN" | grep -o '"sender":"0x[0-9a-fA-F]*"' | sed 's/.*"0x\(.*\)"/\1/' | tr A-F a-f)
  CHAIN=${CHAIN:-1337}
else
  # txgen's tip20 preset: chain 1337, 100 gwei max and priority fees, gas
  # 300000, valid_before now + 25 s, transfers of 0x20c0..01 paying fees in
  # pathUSD (0x20c0..00), 1000 senders round robin
  KEY=$(echo "dec1 $N $(sha256sum < "$B/load") $(sha256sum < "$B/keys")" | sha256sum | cut -c1-12)
  [ "$MEMO" = 0 ] || KEY=$KEY-memo$MEMO
  IN=$W/in-$KEY
  if [ ! -s "$IN" ]; then
    NK=1000; [ "$N" -lt 2000 ] && NK=$((N / 2))
    "$B/keys" 0 $NK > "$W/keys-$KEY"
    { echo "C 1337 100000000000 300000 1795684700 $N 0 25 0 0 0 0 0 0 0x20c0000000000000000000000000000000000001 0x20c0000000000000000000000000000000000000 0 0 1"
      cat "$W/keys-$KEY"
      [ "$MEMO" = 0 ] || echo "Z 1 $((100 - MEMO)) $MEMO 0 0 0 0"; } | "$B/load" | grep '^X ' > "$IN.x"
    s0=$(awk 'NR == 1 { print $2 }' "$IN.x")
    awk -v s="$s0" 'NR == s + 1 { print $3 }' "$W/keys-$KEY" > "$IN.from"
    awk '{ print $4 }' "$IN.x" > "$IN.tmp"
    rm -f "$IN.x"; mv "$IN.tmp" "$IN"
  fi
  FROM=$(cat "$IN.from")
  CHAIN=1337
fi
TS=; [ -n "$CPU" ] && TS="taskset -c $CPU"
OUTF=$W/out.$$
trap 'rm -f "$OUTF"' EXIT
$TS "$B/xi" "$N" "$RUNS" 0 "$CHAIN" < "$IN" > "$OUTF" 2>&1 || { cat "$OUTF" >&2; echo "xe_intake_bench: driver failed" >&2; exit 1; }
if [ "$CMP" = 1 ]; then
  N=$N RUNS=$RUNS CPU=$CPU TXGEN=${TXGEN:-} TLC=$TLC sh scripts/engine/decode_bench.sh >> "$OUTF" 2>&1 || echo "xe_intake_bench: decode_bench.sh failed" >> "$OUTF"
fi
[ -z "${1:-}" ] || cp "$OUTF" "$1"
grep '^xe_intake \|^decode \|^decode_bench\|^xe_intake_bench' "$OUTF" | grep -v '^xe_intake check '
chk=$(grep '^xe_intake check ' "$OUTF" || true)
ok=1
case "$chk" in *"hot=1 "*) ;; *) echo "xe_intake_bench: tx 0 is not hot" >&2; ok=0 ;; esac
case "$chk" in *" sender=$FROM "*) ;; *) echo "xe_intake_bench: tx 0's sender is not $FROM" >&2; ok=0 ;; esac
echo "$chk" | sed 's/^xe_intake check /xe_intake_check /'
echo "xe_intake_bench: src=$SRC input=$IN cpu=${CPU:-any} shape_ok=$ok"
[ $ok = 1 ]
