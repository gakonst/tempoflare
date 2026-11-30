#!/bin/sh
# admit_bench.sh: the RPC admission microbenchmark (docs/engine/microbench.md,
# "RPC admission"). Funds K accounts (drivers/node_keys.tl) as genesis slots
# with pathUSD and AlphaUSD (drivers/node_build.tl's F lines) over GENESIS,
# signs N transactions shaped as txgen's tip20 preset by them
# (drivers/node_load.tl kind 8: a 0x76 tx with one TIP-20 transfer call, an
# expiring nonce, a direct secp256k1 signature, pathUSD fees), builds
# drivers/engine_admit.tl with the validator's sources
# (scripts/node-witness/build-valrpc.sh, STATE_FILES=full) twice, as timed
# and with drivers/engine_admit_state.tl counting the state calls, runs both
# and prints their lines:
#   admit <stage> <best ns/tx> <median ns/tx>     (process CPU time)
#   admit block_<x> <best us> <median us> pooled=<n> per_tx_40k=<ns>
#   admit reads <stage> <kind>=<per tx> ...       (state calls per tx)
#   admit read0 <kind> <stage> <address> <slot>   (tx 0's, one by one)
#   admit ring_<pass> <best ns/tx> <median ns/tx> (vr_fr_one: the validator's
#                                                  serial part, entries staged
#                                                  by node/rpc_fw.tl fw_sender)
#   admit dup r=1 msg=already known
# (the stages are listed at the top of src-tl/drivers/engine_admit.tl).
# usage: scripts/engine/admit_bench.sh [OUT]   (OUT: also the raw output there)
# env: N (transactions, default 40000: a 40,000-transaction block's pool
#      for the block_* lines; at most 49152, below the pending subpool's cap), RUNS (default 7), K
#      (senders, default 1000, at most 1024), CPU (taskset -c CPU, e.g. 0;
#      default none), COUNT (0: skip the count build, default 1), GENESIS
#      (default tests/node/val_full/genesis.json.gz, chain 1337, timestamp
#      0), W (binaries and inputs, default ~/.cache/tl-admit-bench), TLC
#      (default tests/crypto/tlc.sh, over seed/tlc)
set -eu
R=$(cd "$(dirname "$0")/../.." && pwd)
cd "$R"
N=${N:-40000}; RUNS=${RUNS:-7}; K=${K:-1000}; CPU=${CPU:-}; COUNT=${COUNT:-1}
GENESIS=${GENESIS:-tests/node/val_full/genesis.json.gz}
W=${W:-$HOME/.cache/tl-admit-bench}; TLC=${TLC:-tests/crypto/tlc.sh}
mkdir -p "$W"
SRC=$(cat src-tl/*.tl src-tl/*/*.tl scripts/node-witness/build-valrpc.sh src-tl/node/*.sh | sha256sum | cut -c1-12)
B=$W/bin-$SRC; mkdir -p "$B"
one() { # one <out> <files under src-tl>
  o=$1; shift
  [ -x "$o" ] && return 0
  for x in "$@"; do cat "src-tl/$x"; printf '\n\034'; done | "${TL0C:-seed/tlc}" build0 > "$o.tmp" && chmod +x "$o.tmp" && mv "$o.tmp" "$o"
}
one "$B/keys" rt.tl sys.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl crypto/ecrecover.tl drivers/node_keys.tl
one "$B/load" rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl drivers/node_load.tl
# the two driver builds, at once
pids=
if [ ! -x "$B/admit" ]; then
  ( DRIVER=src-tl/drivers/engine_admit.tl sh scripts/node-witness/build-valrpc.sh "$TLC" "$B/admit.tmp" > "$B/admit.log" 2>&1 && mv "$B/admit.tmp" "$B/admit" ) &
  pids="$pids $!"
fi
if [ "$COUNT" = 1 ] && [ ! -x "$B/admit_count" ]; then
  ( STATE_API=src-tl/drivers/engine_admit_state.tl DRIVER=src-tl/drivers/engine_admit.tl sh scripts/node-witness/build-valrpc.sh "$TLC" "$B/admit_count.tmp" > "$B/admit_count.log" 2>&1 && mv "$B/admit_count.tmp" "$B/admit_count" ) &
  pids="$pids $!"
fi
for p in $pids; do wait "$p" || :; done
[ -x "$B/admit" ] || { tail -20 "$B/admit.log" >&2; echo "admit_bench: build failed" >&2; exit 1; }
[ "$COUNT" != 1 ] || [ -x "$B/admit_count" ] || { tail -20 "$B/admit_count.log" >&2; echo "admit_bench: count build failed" >&2; exit 1; }
# the input: genesis lines, F per sender, X per transaction (txgen's tip20
# preset: chain 1337, 100 gwei max and priority fees, gas 300000,
# valid_before genesis + 25 s, transfers of AlphaUSD 0x20c0..01 paying fees
# in pathUSD 0x20c0..00, K senders round robin)
GTS=$(case $GENESIS in *.gz) gzip -dc "$GENESIS" ;; *) cat "$GENESIS" ;; esac | jq -r '.timestamp' | xargs printf '%d')
KEY=$(echo "adm1 $N $K $GTS $(sha256sum < "$GENESIS") $(sha256sum < "$B/load") $(sha256sum < "$B/keys")" | sha256sum | cut -c1-12)
IN=$W/in-$KEY
if [ ! -s "$IN" ]; then
  case $GENESIS in *.gz) gzip -dc "$GENESIS" > "$W/genesis.json" ;; *) cp "$GENESIS" "$W/genesis.json" ;; esac
  sh src-tl/node/genesis.sh "$W/genesis.json" - > "$W/genesis.v" || { echo "admit_bench: genesis.sh failed" >&2; exit 1; }
  "$B/keys" 0 "$K" > "$W/keys-$KEY"
  { cat "$W/genesis.v"
    awk '{ print "F", $3 }' "$W/keys-$KEY"
    { echo "C 1337 100000000000 300000 $GTS $N 0 25 0 0 0 0 0 0 0x20c0000000000000000000000000000000000001 0x20c0000000000000000000000000000000000000 0 0 1"
      cat "$W/keys-$KEY"; } | "$B/load" | grep '^X '
  } > "$IN.tmp"
  mv "$IN.tmp" "$IN"
fi
TS=; [ -n "$CPU" ] && TS="taskset -c $CPU"
OUTF=$W/out.$$
trap 'rm -f "$OUTF" "$OUTF.c"' EXIT
$TS "$B/admit" "$N" "$RUNS" 0 < "$IN" > "$OUTF" 2>&1 || { cat "$OUTF" >&2; echo "admit_bench: driver failed" >&2; exit 1; }
if [ "$COUNT" = 1 ]; then
  $TS "$B/admit_count" "$N" 1 1 < "$IN" > "$OUTF.c" 2>&1 || { cat "$OUTF.c" >&2; echo "admit_bench: count run failed" >&2; exit 1; }
  grep '^admit read' "$OUTF.c" >> "$OUTF"
fi
[ -z "${1:-}" ] || cp "$OUTF" "$1"
grep '^admit ' "$OUTF"
ok=1
grep -q '^admit FAIL' "$OUTF" && ok=0
grep -q '^admit dup r=1 msg=already known$' "$OUTF" || ok=0
echo "admit_bench: src=$SRC input=$IN cpu=${CPU:-any} ok=$ok"
[ $ok = 1 ]
