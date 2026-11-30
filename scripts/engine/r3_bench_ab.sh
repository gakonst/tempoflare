#!/bin/sh
# r3's write-set feed against its base on the scoreboard's workload
# (store/drivers/r3_bench.tl): r3_bench from BASE (a git ref, default
# origin/main) with SLOT records, and from this checkout with SLOT
# records (WS 0) and through the write set (WS 1, store/r3.tl WSR
# records), the same seed and arguments, N rounds interleaved after one
# discarded warm-up run of each. Results count only from the bench box
# (m4-metal-large, governor performance), N >= 3.
#
#   sh scripts/engine/r3_bench_ab.sh [BASE [N]]
#
# Env as scripts/engine/r3_bench.sh: R (8), TXS (40000), BLOCKS (10), RING
# (3000000), WINDOW (1000000), BLOAT (0: one shape), HOLDERS (2000), FLUSH
# (16384), PACE (400), AHK (4), SEED (1), CPUS (taskset list). Each run
# prints its per-worker lines (this checkout's binary only: ns per
# transaction of apply, hash-ahead, phase 1, barrier, phase 2, root and
# process CPU, records per 1000 transactions, entries skipped by kind)
# and its summary line; then per config the median and range of
# root_ms_med, cpu_us_tx, exec_ns_tx and the workers' apply, ahead,
# phase1, phase2 and total us per transaction.
set -u
cd "$(dirname "$0")/../.."
BASE=${1:-origin/main}
N=${2:-3}
T=${TMPDIR:-/tmp}/r3ab.$$
mkdir -p "$T/base"
trap 'rm -rf "$T"' EXIT
git archive "$BASE" src-tl scripts seed | tar -x -C "$T/base" || { echo "r3_bench_ab: cannot read $BASE"; exit 1; }
S=src-tl/store
F="src-tl/rt.tl src-tl/lib/layout.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/rlp.tl $S/mpt.tl $S/pages.tl $S/r3_sys.tl $S/r3.tl $S/drivers/r3_bench.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl"
# shellcheck disable=SC2086
(cd "$T/base" && sh scripts/build0.sh -o "$T/r3b_base" $F) || { echo "r3_bench_ab: base build FAILED"; exit 1; }
# shellcheck disable=SC2086
sh scripts/build0.sh -o "$T/r3b_head" $F || { echo "r3_bench_ab: build FAILED"; exit 1; }
pin=
[ -n "${CPUS:-}" ] && pin="taskset -c $CPUS"
echo "r3_bench_ab base=$(git rev-parse --short "$BASE") head=$(git rev-parse --short HEAD) host=$(hostname) cores=$(nproc) governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null)"
run() { # run BIN WS
    $pin "$1" ${R:-8} ${TXS:-40000} ${BLOCKS:-10} ${RING:-3000000} ${WINDOW:-1000000} ${BLOAT:-0} ${HOLDERS:-2000} ${FLUSH:-16384} ${SEED:-1} 0 ${PACE:-400} ${AHK:-4} 0 "$2"
}
run "$T/r3b_base" 0 > /dev/null
run "$T/r3b_head" 1 > /dev/null
i=1
while [ "$i" -le "$N" ]; do
    for cfg in base:0 head:0 head:1; do
        bin=${cfg%:*}
        ws=${cfg#*:}
        out=$(run "$T/r3b_$bin" "$ws")
        echo "$out" | grep '^r3_bench worker=' | sed "s/^/round=$i $bin ws=$ws /"
        sum=$(echo "$out" | tail -1)
        echo "round=$i $bin ws=$ws $sum"
        echo "$sum" >> "$T/runs.$bin.$ws"
    done
    i=$((i + 1))
done
for cfg in base:0 head:0 head:1; do
    bin=${cfg%:*}
    ws=${cfg#*:}
    awk -v cfg="$bin ws=$ws" '
      { for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
        r[NR] = v["root_ms_med"]; c[NR] = v["cpu_us_tx"]; e[NR] = v["exec_ns_tx"]; a[NR] = v["apply"]; h[NR] = v["ahead"]; p[NR] = v["phase1"]; q[NR] = v["phase2"]; t[NR] = v["total"] }
      function med(x, n,   i, j, s, b) { for (i = 1; i <= n; i++) b[i] = x[i]; for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (b[j] + 0 < b[i] + 0) { s = b[i]; b[i] = b[j]; b[j] = s } return b[int((n + 1) / 2)] " (" b[1] "-" b[n] ")" }
      END { print "r3_bench_ab summary " cfg " N=" NR " root_ms_med=" med(r, NR) " cpu_us_tx=" med(c, NR) " exec_ns_tx=" med(e, NR) " apply=" med(a, NR) " ahead=" med(h, NR) " phase1=" med(p, NR) " phase2=" med(q, NR) " total=" med(t, NR) }' "$T/runs.$bin.$ws"
done
