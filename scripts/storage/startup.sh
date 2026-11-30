#!/bin/sh
# Storage scorecard axes "startup" and "rss": open a populated datadir and
# serve (docs/ARCHITECTURE.md, "Storage scorecard").
#   scripts/storage/startup.sh <impl> <dataset>
#   COLD=1 MEM_CAP=<size> scripts/storage/startup.sh ...   (scripts/storage/cold.sh)
# Starts the node on the datadir import.sh (or setup.sh, for mainnet) left,
# without peers, as a follower of an upstream that is not there (the one
# node mode reth and zempo share: no signing keys), and times it to the
# first eth_blockNumber answer on its JSON-RPC (ready_s). tempolang's front
# ($TL_FRONT, a STATE_FILES=disk3 bundle, pack.sh's default: the node opens the v2
# store and walks nothing) starts as a lone validator instead (below).
# tempolang's current path has no datadir: it loads the
# whole-state snapshot snap.bin (U line), imports the first block after it
# (blocks.txt) and serves the JSON-RPC (H line); ready means eth_blockNumber
# answers that block, so ready_s there is snapshot load + one block.
# Then it samples the RSS of the process tree every second for STEADY_S
# (default 60) seconds: steady_rss_bytes is their median, peak_rss_bytes the
# peak since the start (steady_samples: how many; zempo's node stops after 20 s
# without an upstream answer, so it has about 20). ok=0 when it is not ready within READY_TIMEOUT
# (default 1800) seconds or exits.
set -eu
. "$(dirname "$0")/lib.sh"; . "$(dirname "$0")/impl.sh"
impl=$1; ds=$2
bin=$(impl_bin "$impl"); dd=$(impl_datadir "$impl" "$ds")
[ "$ds" != mainnet ] || [ "$impl" != reth ] || dd=$SD/mainnet/reth
[ "$ds" != mainnet ] || [ "$impl" != zempo ] || dd=$SD/mainnet/zempo
SB_IMPL_VERSION=$(sb_impl_version "$impl" "$bin")
PORT=${PORT:-18545}; STEADY_S=${STEADY_S:-60}; READY_TIMEOUT=${READY_TIMEOUT:-1800}
mkdir -p "$SD/logs"; log=$SD/logs/startup-$impl-$ds-$(date +%s).log
url=http://127.0.0.1:$PORT
[ -z "$(sb_head "$url")" ] || sb_die "startup: something already answers on $url"
want=0
why=$(impl_node_unsupported "$impl" "$ds")
[ -z "$why" ] || { echo "storage: startup $impl $ds: $why" >&2; sb_emit startup "$impl" "$ds" supported 0 bool; exit 0; }
up=
if [ "$impl" = tempolang ] && impl_cli "$impl"; then
  # tempolang's front ($TL_FRONT, a STATE_FILES=disk3 bundle, pack.sh's default) runs validators
  # only, so its node is the one validator of a generate-devnet genesis (plain
  # keys; generate-localnet's are age-encrypted) that regenesis wrote into the
  # v2 datadir import.sh left, as the benchmark does. That setup runs once per datadir, unmeasured; ready_s is then the
  # node's start to its first eth_blockNumber answer, as for reth. No peers:
  # it serves RPC and proposes alone.
  [ -d "$dd" ] || { sb_emit startup "$impl" "$ds" supported 0 bool; exit 0; }
  nd=$(impl_lone_devnet "$ds" "$log"); keys=$nd/127.0.0.1:8000
  if [ ! -f "$dd/.sb-regenesis" ]; then
    "$bin" regenesis --chain "$nd/genesis.json" --datadir "$dd" --sync-validator-config-v2 > "$log.regenesis" 2>&1 ||
      sb_die "startup: regenesis failed ($log.regenesis)"
    : > "$dd/.sb-regenesis"
  fi
  "$bin" --version > /dev/null 2>&1 || : # the bundle unpacks itself once, before the clock
  SB_DIR=$dd sb_start "$log" "$bin" node --chain "$nd/genesis.json" --datadir "$dd" \
    --consensus.signing-key "$keys/signing.key" --consensus.signing-share "$keys/signing.share" \
    --consensus.listen-address 127.0.0.1:8000 \
    --http --http.addr 127.0.0.1 --http.port "$PORT" ${NODE_ARGS:-}
elif impl_cli "$impl"; then
  [ -d "$dd" ] || { sb_emit startup "$impl" "$ds" supported 0 bool; exit 0; }
  # the follow upstream: a listener that accepts and never answers, so neither
  # node gets blocks nor gives up (zempo stops when the upstream refuses)
  python3 -I -c '
import socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(64); held = []
while True: c, _ = s.accept(); held.append(c)' $((PORT + 20)) &
  up=$!
  SB_DIR=$dd sb_start "$log" "$bin" node --chain "$(impl_chain "$ds")" --datadir "$dd" \
    --http --http.addr 127.0.0.1 --http.port "$PORT" --http.api eth \
    --disable-discovery --max-outbound-peers 0 --max-inbound-peers 0 \
    --port $((PORT + 10)) --authrpc.port $((PORT + 11)) --metrics 127.0.0.1:$((PORT + 12)) \
    --tempo.bootnodes-endpoint none --follow ws://127.0.0.1:$((PORT + 20)) ${NODE_ARGS:-}
else
  snap=$SD/$ds/snap.bin; blocks=$SD/$ds/block1.txt
  [ -f "$snap" ] && [ -f "$blocks" ] && [ -n "${TL_FOLLOW:-}" ] || { sb_emit startup tempolang "$ds" supported 0 bool; exit 0; }
  sb_counts "$SD/$ds"; want=$((BLOCK + 1))
  gen=$SB_ROOT/tests/node/vectors/presto_genesis.txt.gz
  SB_DIR=$SD/$ds sb_start "$log" sh -c '
    { gzip -dc "$1" | awk "/^[CEV] / { print } /^B / { exit }"
      echo "Q 100000 1 1"; echo "H $2"; echo "U $3"; cat "$4"; exec sleep 1000000; } | "$5"' \
    _ "$gen" "$PORT" "$snap" "$blocks" "$TL_FOLLOW"
fi
ok=0; t_ready=
end=$(( $(sb_now_ms) + READY_TIMEOUT * 1000 ))
while kill -0 "$SB_PID" 2> /dev/null && [ "$(sb_now_ms)" -lt $end ]; do
  sb_sample > /dev/null
  h=$(sb_head "$url")
  if [ -n "$h" ] && [ "$h" -ge "$want" ]; then t_ready=$(( $(sb_now_ms) - SB_T0 )); ok=1; break; fi
  sleep "$SB_TICK"
done
steady=
if [ $ok = 1 ]; then
  i=0; : > "$log.rss"
  while [ $i -lt "$STEADY_S" ] && kill -0 "$SB_PID" 2> /dev/null; do sb_sample >> "$log.rss"; sleep 1; i=$((i + 1)); done
  steady=$(sb_median < "$log.rss"); nsteady=$(wc -l < "$log.rss")
fi
sb_stop
[ -z "$up" ] || kill "$up" 2> /dev/null || :
[ $ok = 1 ] || { echo "storage: startup $impl $ds not ready (log $log):" >&2; tail -5 "$log" >&2; }
sb_emit startup "$impl" "$ds" ok $ok bool
sb_emit startup "$impl" "$ds" oom "$SB_OOM" bool
sb_emit startup "$impl" "$ds" ready_s "$(sb_div "$t_ready" 1000)" s
sb_emit rss "$impl" "$ds" peak_rss_bytes "$SB_PEAK_RSS" B
sb_emit rss "$impl" "$ds" steady_rss_bytes "$steady" B
sb_emit rss "$impl" "$ds" steady_samples "${nsteady:-0}" 1 # zempo stops ~20 s after its silent upstream
sb_emit rss "$impl" "$ds" cgroup_peak_bytes "$SB_CG_PEAK" B
sb_emit startup "$impl" "$ds" read_bytes "$SB_RCG" B
