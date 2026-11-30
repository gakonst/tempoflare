#!/bin/sh
# Parallel sender recovery for the replay (scripts/node-replay/run.sh
# SENDERS=<n>): drivers/node_senders.tl turns each "R <raw block hex>" line
# into "N <senders> <raw block hex>", which drivers/node_follow.tl imports
# without recovering the senders itself.
# usage: scripts/node-replay/senders.sh build <tlc> <out binary>   (from the repository root)
#        scripts/node-replay/senders.sh run <binary> <n>
# run: stdin lines to stdout in the same order, line k to worker k mod n
# (each prints one line per line read); stdout may carry empty lines once a
# worker has no more input. The splitter flushes each line as it writes it:
# a line held in its buffer for one worker while it blocks on another
# worker (whose output paste is not reading yet) deadlocks the pipeline.
set -eu
case "$1" in
build)
  TLC=$2; OUTB=$3
  S=src-tl
  FIN=0
  . "$S/node/sources.sh" > /dev/null
  "$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl \
    $S/node/sig.tl $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/drivers/node_senders.tl -o "$OUTB" > /dev/null
  ;;
run)
  BIN=$2; N=$3
  W=$(mktemp -d)
  trap 'rm -rf "$W"' EXIT
  i=0; outs=""
  while [ "$i" -lt "$N" ]; do
    mkfifo "$W/i$i" "$W/o$i"
    "$BIN" < "$W/i$i" > "$W/o$i" &
    outs="$outs $W/o$i"
    i=$((i + 1))
  done
  # paste reads one line from each worker in turn; awk runs in the
  # foreground so it keeps this script's stdin, and opens every worker's
  # input first so a short stream still ends every worker
  paste -d '\n' $outs &
  awk -v n="$N" -v w="$W" 'BEGIN { for (k = 0; k < n; k++) printf "" > (w "/i" k) } { f = w "/i" ((NR - 1) % n); print > f; fflush(f) }'
  wait
  ;;
*)
  echo "usage: senders.sh build <tlc> <out> | run <binary> <n>" >&2; exit 2
  ;;
esac
