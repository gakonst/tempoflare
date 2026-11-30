#!/bin/sh
# Storage scorecard axis "cold": an axis rerun with a cold page cache and a
# memory cap below the state's size (docs/ARCHITECTURE.md, "Storage scorecard").
#   scripts/storage/cold.sh <import|startup|replay> <impl> <dataset> [cap]
# Drops the page cache (sync; drop_caches) and runs the axis script in a
# cgroup with memory.max = cap and no swap (needs root: a box). The default
# cap is half the dataset's state: half the dump for a state-bloat dataset,
# half the reth state tables for mainnet ($SD/<dataset>/counts STATE_BYTES).
# Every metric it prints carries cold=1 and mem_cap; an implementation that
# holds the state in memory shows oom=1 / ok=0 here, which is the point.
set -eu
. "$(dirname "$0")/lib.sh"; . "$(dirname "$0")/impl.sh"
axis=$1; impl=$2; ds=$3
sb_counts "$SD/$ds"
cap=${4:-}
if [ -z "$cap" ]; then
  case $ds in mainnet) cap=$(( ${STATE_BYTES:-0} / 2 )) ;; *) cap=$(( ${DUMP_BYTES:-0} / 2 )) ;; esac
fi
[ "$(sb_bytes "$cap")" -gt 0 ] || sb_die "cold: no cap: give one, or run scripts/storage/setup.sh for $SD/$ds/counts"
COLD=1 MEM_CAP=$cap exec sh "$(dirname "$0")/$axis.sh" "$impl" "$ds"
