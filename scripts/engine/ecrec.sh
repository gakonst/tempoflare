#!/usr/bin/env bash
# ecrec.sh: tempolang sender recovery on the box: ecrecover_bench (one at a
# time, ecrecover_address incl. the keccak address; tl0 code and jit code)
# and ecrecover_batch_bench (ec_recover_batch, 8-lane AVX-512 IFMA engine
# when cpuid has it; batches 1/8/16/64/256), 1 core (CPU 0), then 8 copies
# on CPUs 0-7 at once. N rounds. Process CPU time (the drivers' own clocks).
#   scripts/engine/ecrec.sh BINDIR BENCH_TXT
set -u
B=${1:?bindir}; T=${2:?bench.txt}; N=${N:-3}
"$B/ecrec_batch" 1 cmp < "$T" | tail -1
for r in $(seq 1 $N); do
  echo "round $r one core"
  taskset -c 0 "$B/ecrec_bench" 4000 < "$T" | tail -1
  taskset -c 0 "$B/ecrec_bench" 4000 jit < "$T" | tail -1
  taskset -c 0 "$B/ecrec_batch" 4096 < "$T" | grep '^batch'
  taskset -c 0 "$B/ecrec_batch" 4096 jit < "$T" | grep '^batch'
  echo "round $r eight cores (batch jit, one process per CPU 0-7)"
  for c in 0 1 2 3 4 5 6 7; do taskset -c $c "$B/ecrec_batch" 4096 jit < "$T" | grep '^batch' | sed "s/^/cpu$c /" > /tmp/ec8.$c & done; wait; cat /tmp/ec8.*
  for c in 0 1 2 3 4 5 6 7; do taskset -c $c "$B/ecrec_bench" 4000 jit < "$T" | tail -1 | sed "s/^/cpu$c /" > /tmp/ec8b.$c & done; wait; cat /tmp/ec8b.*
done
