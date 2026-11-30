#!/bin/sh
# The r3 root engine (src-tl/store/r3.tl, docs/engine/r3.md) under the
# scoreboard's write pattern (store/drivers/r3_bench.tl): expiring-nonce
# inserts, ring updates and deletes plus token balance writes per tx, into
# tries shaped like a bloated state (virtual token tries of BLOAT leaves each).
# Results count only from the bench box (m4-metal-large, EPYC 9254), N >= 3.
#
#   sh scripts/engine/r3_bench.sh [N]       N rounds (default 3)
#
# Configs run interleaved, one of each per round (after one discarded
# warm-up run), so drift over a session lands on every config alike. Every
# run uses the same seed (SEEDS=rot: round i uses seed i, which changes the
# workload's keys too).
# Env: R (workers, default 8), TXS (per block, 40000), BLOCKS (10), RING
# (3000000), WINDOW (1000000), BLOATS ("0 41000000 420000000": none, the
# 10 GiB and the 100 GiB shapes, per token), NOHOTS ("0": hot-leaf deferral
# on; "0 1" compares), WSS ("0": SLOT records; "0 1" also runs the write-set
# path: store/r3.tl WSR records, r3_bench.tl WS 1), HOLDERS (2000), FLUSH (writes per worker between
# hash-ahead passes, 16384), PACE (block ms the producer spreads each block's
# writes over, 400; 0: as fast as it can), AHK (hash-ahead depth cutoff, 4),
# CPUS (taskset list).
# Prints each run's summary line, then per config the median and range.
# Set the cpufreq governor to performance first (the header prints it):
# under schedutil a paced run's idle gaps let the clock drop, and the same
# config differed by up to 30% between runs on the bench box (2026-11-26).
set -u
cd "$(dirname "$0")/../.."
N=${1:-3}
T=${TMPDIR:-/tmp}/r3bench.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
sh scripts/build0.sh -o "$T/r3b" src-tl/rt.tl src-tl/lib/layout.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/rlp.tl $S/mpt.tl $S/pages.tl $S/r3_sys.tl $S/r3.tl $S/drivers/r3_bench.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl || { echo "r3_bench build FAILED"; exit 1; }
pin=
[ -n "${CPUS:-}" ] && pin="taskset -c $CPUS"
head=$(git rev-parse --short HEAD 2>/dev/null || cat .r3_head 2>/dev/null || echo unknown)
echo "r3_bench head=$head host=$(hostname) cpu=\"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')\" cores=$(nproc) thp=$(cat /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null | sed 's/.*\[\(.*\)\].*/\1/') governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null)"
run() { # run BLOAT NOHOT SEED [WS]
    $pin "$T/r3b" ${R:-8} ${TXS:-40000} ${BLOCKS:-10} ${RING:-3000000} ${WINDOW:-1000000} $1 ${HOLDERS:-2000} ${FLUSH:-16384} $3 0 ${PACE:-400} ${AHK:-4} $2 ${4:-0} | tail -1
}
set -- ${BLOATS:-0 41000000 420000000}
run "$1" 0 1 > /dev/null
i=1
while [ $i -le "$N" ]; do
    seed=1
    [ "${SEEDS:-same}" = rot ] && seed=$i
    for bloat in ${BLOATS:-0 41000000 420000000}; do
        for nh in ${NOHOTS:-0}; do
            for ws in ${WSS:-0}; do
                out=$(run $bloat $nh $seed $ws)
                echo "round=$i nohot=$nh ws=$ws $out"
                echo "$out" >> "$T/runs.$bloat.$nh.$ws"
            done
        done
    done
    i=$((i + 1))
done
for bloat in ${BLOATS:-0 41000000 420000000}; do
    for nh in ${NOHOTS:-0}; do
      for ws in ${WSS:-0}; do
        awk -v bloat=$bloat -v nh=$nh -v ws=$ws '
          { for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] } r[NR] = v["root_ms_med"]; c[NR] = v["cpu_us_tx"]; h[NR] = v["hashes_tx"] }
          function med(a, n,   i, j, t, b) { for (i = 1; i <= n; i++) b[i] = a[i]; for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (b[j] + 0 < b[i] + 0) { t = b[i]; b[i] = b[j]; b[j] = t } return b[int((n + 1) / 2)] " (" b[1] "-" b[n] ")" }
          END { print "r3_bench summary bloat=" bloat " nohot=" nh " ws=" ws " N=" NR " root_ms_med=" med(r, NR) " cpu_us_tx=" med(c, NR) " hashes_tx=" med(h, NR) }' "$T/runs.$bloat.$nh.$ws"
      done
    done
done
