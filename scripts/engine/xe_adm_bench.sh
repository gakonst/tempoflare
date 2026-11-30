#!/bin/sh
# xe_adm_bench.sh: xe admission's cost per transaction (src-tl/xe/xe_adm.tl,
# docs/engine/xe_intake.md section 5): builds src-tl/drivers/xe_adm_bench.tl
# and runs it for each batch size, printing its lines
#   xe_adm_bench run=i n= b= k= pool= admit_ns= pop_ns= fin_ns= admitted=
# (wall ns per transaction of xe_adm_batch, xe_adm_pop and xe_adm_fin with
# about POOL transactions pooled) and then one line per batch size with the
# median of the runs:
#   xe_adm b=<B> admit_ns=<median> pop_ns=<median> fin_ns=<median>
# usage: scripts/engine/xe_adm_bench.sh
# env: N (transactions per run, default 1000000), BS (batch sizes, default
#      "64 256"), K (senders, default 1000), POOL (default 40000), RUNS
#      (default 5), CPU (taskset -c CPU; default none), TL0C (the compiler)
set -eu
R=$(cd "$(dirname "$0")/../.." && pwd)
cd "$R"
N=${N:-1000000}; BS=${BS:-64 256}; K=${K:-1000}; POOL=${POOL:-40000}; RUNS=${RUNS:-5}; CPU=${CPU:-}
T=$(mktemp -d "${TMPDIR:-/tmp}/xeadm.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
sh tests/crypto/tlc.sh build0 src-tl/rt.tl src-tl/sys.tl src-tl/xe/xe_rec.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_mem.tl src-tl/xe/xe_aix.tl src-tl/xe/xe_adm.tl src-tl/drivers/xe_adm_bench.tl -o "$T/bench"
TS=; [ -n "$CPU" ] && TS="taskset -c $CPU"
for b in $BS; do
  $TS "$T/bench" "$N" "$b" "$K" "$POOL" "$RUNS" | tee "$T/out.$b"
  med() { sed -n "s/.* $1=\([0-9]*\).*/\1/p" "$T/out.$b" | sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }
  echo "xe_adm b=$b admit_ns=$(med admit_ns) pop_ns=$(med pop_ns) fin_ns=$(med fin_ns)"
done
