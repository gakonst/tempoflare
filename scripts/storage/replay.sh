#!/bin/sh
# Storage scorecard axis "replay": execute the K mainnet blocks after the
# dataset's snapshot block from local files, every state root checked
# (docs/ARCHITECTURE.md, "Storage scorecard").
#   scripts/storage/replay.sh <impl> mainnet
#   COLD=1 MEM_CAP=<size> scripts/storage/replay.sh ...   (scripts/storage/cold.sh)
# Blocks: $SD/mainnet/blocks.txt (scripts/node-replay/fetch.sh "R <raw block>"
# lines, blocks B+1..B+K) and blocks.rlp (the same blocks, raw RLP back to back).
#   tempolang (current path): node_follow loads snap.bin (U line) and replays
#     blocks.txt; its summary gives blocks_per_s and mgas_per_s over the
#     blocks' own wall time (drivers/node_follow.tl), wall_s includes the load.
#   reth / zempo: tempo import of blocks.rlp into a copy (reflink when the
#     filesystem has it) of the mainnet datadir at B: blocks_per_s and
#     mgas_per_s over the import's wall time, which includes opening the
#     datadir (startup.sh measures that alone). REPLAY_CMD overrides the argv
#     after the binary when an impl's bulk-import command differs.
#   zempo: supported=0 (it has no import of block files, only following).
#   reth: supported=0 unless REPLAY_CMD: tempo import of blocks.rlp into a
#     snapshot datadir fails at block 1's static files (measured: 320 s,
#     52.8 GB written, then "missing static file data for block number: 1",
#     and the datadir's state unwound: which is why it never runs in place).
# Also peak_rss_bytes, device_write_bytes and write_amp (device writes over
# the blocks' gas, bytes per Mgas).
set -eu
. "$(dirname "$0")/lib.sh"; . "$(dirname "$0")/impl.sh"
impl=$1; ds=${2:-mainnet}
bin=$(impl_bin "$impl")
SB_IMPL_VERSION=$(sb_impl_version "$impl" "$bin")
sb_counts "$SD/$ds"
[ -f "$SD/$ds/blocks.txt" ] || sb_die "replay: no $SD/$ds/blocks.txt (scripts/storage/setup.sh)"
K=$(wc -l < "$SD/$ds/blocks.txt"); GAS=$(cat "$SD/$ds/gas" 2> /dev/null || echo)
mkdir -p "$SD/logs"; log=$SD/logs/replay-$impl-$ds-$(date +%s).log
bps= mps=
if [ "$impl" = tempolang ] && ! impl_cli tempolang; then
  [ -n "${TL_FOLLOW:-}" ] && [ -f "$SD/$ds/snap.bin" ] || { sb_emit replay tempolang "$ds" supported 0 bool; exit 0; }
  gen=$SB_ROOT/tests/node/vectors/presto_genesis.txt.gz
  SB_DIR=$SD/$ds sb_run "$log" sh -c '
    { gzip -dc "$1" | awk "/^[CEV] / { print } /^B / { exit }"
      echo "Q $2 1 1"; echo "U $3"; cat "$4"; } | "$5"' \
    _ "$gen" "$K" "$SD/$ds/snap.bin" "$SD/$ds/blocks.txt" "$TL_FOLLOW"
  # the last summary line: "summary blocks=<n> ... all_ok=<n> ... blocks_per_s_x100=<v> ... mgas_per_s_x100=<v>"
  s=$(grep '^summary ' "$log" | tail -n 1)
  sk() { echo "$s" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  bps=$(sb_div "$(sk blocks_per_s_x100)" 100 2); mps=$(sb_div "$(sk mgas_per_s_x100)" 100 2)
  allok=$(sk all_ok)
  [ "$allok" = "$K" ] || SB_STATUS=${SB_STATUS:-1}
else
  src=$SD/$ds/$impl; [ -d "$src" ] || { sb_emit replay "$impl" "$ds" supported 0 bool; exit 0; }
  # reth's tempo import starts from block 1's static files, which a snapshot
  # datadir does not have ("missing static file data for block number: 1")
  [ "$impl" != reth ] || [ -n "${REPLAY_CMD:-}" ] || { echo "storage: replay reth: tempo import needs static files from block 1 (a snapshot datadir has none); give REPLAY_CMD" >&2; sb_emit replay reth "$ds" supported 0 bool; exit 0; }
  # zempo has no import of block files: it executes blocks only as a follower of an upstream
  [ "$impl" != zempo ] || { echo "storage: replay zempo: no import of local blocks (follower only)" >&2; sb_emit replay zempo "$ds" supported 0 bool; exit 0; }
  # always a copy: a failed import unwinds the datadir's state
  dd=$SD/dd/replay-$impl-$ds; rm -rf "$dd"; mkdir -p "$SD/dd"
  cp -a --reflink=auto "$src" "$dd"
  [ "${COLD:-0}" != 1 ] || sb_drop_caches || :
  # shellcheck disable=SC2086
  SB_DIR=$dd sb_run "$log" "$bin" ${REPLAY_CMD:-import --chain mainnet --datadir "$dd" "$SD/$ds/blocks.rlp"}
  w=$(sb_div "$SB_WALL_MS" 1000)
  [ "$SB_STATUS" != 0 ] || { bps=$(sb_div "$K" "$w" 2); [ -z "$GAS" ] || mps=$(sb_div "$GAS" "$(awk -v w="$w" 'BEGIN { print w * 1000000 }')" 2); }
  rm -rf "$dd"
fi
ok=1; [ "$SB_STATUS" = 0 ] || ok=0
[ $ok = 1 ] || { echo "storage: replay $impl $ds exit $SB_STATUS (log $log):" >&2; tail -5 "$log" >&2; }
sb_emit replay "$impl" "$ds" ok $ok bool
sb_emit replay "$impl" "$ds" oom "$SB_OOM" bool
sb_emit replay "$impl" "$ds" blocks "$K" 1
sb_emit replay "$impl" "$ds" wall_s "$(sb_div "$SB_WALL_MS" 1000)" s
sb_emit replay "$impl" "$ds" blocks_per_s "$bps" 1/s
sb_emit replay "$impl" "$ds" mgas_per_s "$mps" Mgas/s
sb_emit replay "$impl" "$ds" peak_rss_bytes "$SB_PEAK_RSS" B
sb_emit writeamp "$impl" "$ds" replay_device_write_bytes "$SB_WDEV" B
sb_emit writeamp "$impl" "$ds" replay_proc_write_bytes "$SB_WPROC" B
[ -z "$GAS" ] || sb_emit writeamp "$impl" "$ds" replay_bytes_per_mgas "$(sb_div "${SB_WDEV:-$SB_WPROC}" "$(sb_div "$GAS" 1000000 6)" 0)" B/Mgas
