#!/bin/sh
# X-M2 benchmark (docs/engine/xe_parallel.md, "The kernel"): xe's sharded
# parallel kernel (src-tl/xe/xe_par.tl: xe_par_block on P pinned shards of
# a pool forked once, src-tl/xe/xe_pool.tl) against its serial twin
# (xe_ser_block, the kernel's xe_batch on one core), on blocks of TXS
# TIP-20 transfers in the steady state (the 3,000,000-slot ring full of
# expired hashes: every transaction evicts one). Driver:
# src-tl/xe/drivers/xe_parbench.tl. Results count only from the bench box
# (EPYC 9254; CPUs 0-5 share one L3, 6-11 the next), N >= 3.
#
#   sh scripts/engine/xe_par.sh            N rounds (env N, default 3)
#
# First the check (xe_parbench 1: bench-shaped blocks through xe_par_block
# on 1, 2, 4 and 8 shards and xe_ser_block on twin states give the same
# results, balances, ring and fees, nothing flagged); a failure stops the
# run. Then the configs, interleaved one of each per round after one
# discarded warm-up run: per account count, ser (P=0) and par for each P
# and PMODE (account ownership: 0 idx % P, 1 contiguous ranges). Prints
# every run's line, then per config:
#   xe_par summary bench=par accounts=20000 P=8 pmode=0 N=3 ns_tx_med=... range=...-... txs_s_med=... a_ns=... m_ns=... b_ns=... l_ns=... wait_ns=... flagged_max=... faults_max=... wfaults_max=...
# (phases per block, ns, medians: a route and phase A, m the merge check
# and L's decision, b both write phases, l L's serial part; wait the time
# a shard spent at the barriers, per block; faults and wfaults: page
# faults in the timed blocks of L and of the workers, which must be 0: the
# state, records and the pool's regions are one xe_mem.tl mapping, mapped
# and prefaulted before the fork and attached in every worker), and per
# account count, P and
# PMODE:
#   xe_par overhead accounts=20000 P=8 pmode=0 ser_ns=... par_ns=... speedup=...
#
# Env: N (3), TXS (20000), ACCTS ("20000 1000000"), PS ("1 2 4 6 8"),
# PMODES ("0 1"), BLOCKS (20 timed blocks a run, after WARM (3)), WS (0;
# 1 also emits the write set), CPUS (the CPU list, default 0-7: shard i on
# its i-th CPU, the serial run on the first), HUGE (1: 2 MiB pages,
# reserving HUGEPAGES (520) with sudo -n sysctl vm.nr_hugepages when fewer
# are free and restoring the old count on exit; the line's huge= says what
# the state got).
set -u
cd "$(dirname "$0")/../.."
N=${N:-3}
TXS=${TXS:-20000}
ACCTS=${ACCTS:-20000 1000000}
PS=${PS:-1 2 4 6 8}
PMODES=${PMODES:-0 1}
BLOCKS=${BLOCKS:-20}
WARM=${WARM:-3}
WS=${WS:-0}
HUGE=${HUGE:-1}
CPUS=${CPUS:-0-7}
T=${TMPDIR:-/tmp}/xepar.$$
mkdir -p "$T"
restore=
cleanup() {
    [ -n "$restore" ] && sudo -n sysctl -q -w vm.nr_hugepages="$restore" > /dev/null 2>&1
    rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
# CPUS as a list: 0-7 or 0,2,4-6
cpus=$(echo "$CPUS" | tr ',' '\n' | awk -F- '{ if (NF == 2) { for (i = $1; i <= $2; i++) printf "%d ", i } else printf "%d ", $1 }')
sh scripts/build0.sh -o "$T/xpb" src-tl/rt.tl src-tl/sys.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_mem.tl src-tl/xe/xe_rec.tl src-tl/xe/xe_kern.tl src-tl/xe/xe_pool.tl src-tl/xe/xe_par.tl src-tl/xe/drivers/xe_parbench.tl || { echo "xe_par build FAILED"; exit 1; }
if [ "$HUGE" = 1 ]; then
    need=${HUGEPAGES:-520}
    free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo)
    free=${free:-0}
    if [ "$free" -lt "$need" ]; then
        old=$(cat /proc/sys/vm/nr_hugepages 2>/dev/null || echo 0)
        if sudo -n sysctl -q -w vm.nr_hugepages=$((old + need - free)) > /dev/null 2>&1; then
            restore=$old
        fi
    fi
fi
# shellcheck disable=SC2086
"$T/xpb" 1 $cpus > "$T/check" 2>&1 || { cat "$T/check"; echo "xe_par check FAILED"; exit 1; }
first=$(echo $cpus | cut -d' ' -f1)
head=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
echo "xe_par head=$head host=$(hostname) cpu=\"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')\" cpus=\"$cpus\" governor=$(cat /sys/devices/system/cpu/cpu$first/cpufreq/scaling_governor 2>/dev/null || echo unknown) hugepages_free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo) txs=$TXS blocks=$BLOCKS warm=$WARM ws=$WS check=$(grep -c ' ok' "$T/check")/$(wc -l < "$T/check")"
# the configs: "A P PMODE" (P 0: serial)
for a in $ACCTS; do
    echo "$a 0 0"
    for p in $PS; do for pm in $PMODES; do echo "$a $p $pm"; done; done
done > "$T/configs"
run() { # run A P PMODE
    hg=0
    [ "$HUGE" = 1 ] && hg=1
    # shellcheck disable=SC2086
    "$T/xpb" 0 "$TXS" "$1" "$2" "$hg" "$BLOCKS" "$WARM" "$3" "$WS" $cpus
}
run "$(echo $ACCTS | cut -d' ' -f1)" 0 0 > /dev/null
i=1
while [ "$i" -le "$N" ]; do
    while read -r a p pm; do
        run "$a" "$p" "$pm" | while read -r line; do
            echo "round=$i $line"
            echo "$line" >> "$T/runs"
        done
    done < "$T/configs"
    i=$((i + 1))
done
awk '
  function sortv(key, name,   n, i, j, t) {
      n = cnt[key]
      for (i = 1; i <= n; i++) b[i] = v[key, name, i]
      for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (b[j] + 0 < b[i] + 0) { t = b[i]; b[i] = b[j]; b[j] = t }
      return n
  }
  function med(key, name,   n) { n = sortv(key, name); return b[int((n + 1) / 2)] }
  function lo(key, name) { sortv(key, name); return b[1] }
  function hi(key, name,   n) { n = sortv(key, name); return b[n] }
  {
      delete f
      for (i = 1; i <= NF; i++) { split($i, kv, "="); f[kv[1]] = kv[2] }
      key = "bench=" f["bench"] " accounts=" f["accounts"] " P=" f["P"] " pmode=" f["pmode"]
      if (!(key in cnt)) order[++nk] = key
      cnt[key]++
      split("ns_tx txs_s a_ns m_ns b_ns l_ns wait_ns flagged faults wfaults", names, " ")
      for (k in names) v[key, names[k], cnt[key]] = f[names[k]]
      if (f["bench"] == "ser") ser[f["accounts"]] = key
      else { par[f["accounts"], f["P"], f["pmode"]] = key; if (!((f["accounts"], f["P"], f["pmode"]) in pseen)) { pseen[f["accounts"], f["P"], f["pmode"]] = 1; porder[++np] = f["accounts"] SUBSEP f["P"] SUBSEP f["pmode"] } }
  }
  END {
      for (k = 1; k <= nk; k++) {
          key = order[k]
          printf "xe_par summary %s N=%d ns_tx_med=%s range=%s-%s txs_s_med=%s a_ns=%s m_ns=%s b_ns=%s l_ns=%s wait_ns=%s flagged_max=%s faults_max=%s wfaults_max=%s\n", key, cnt[key], med(key, "ns_tx"), lo(key, "ns_tx"), hi(key, "ns_tx"), med(key, "txs_s"), med(key, "a_ns"), med(key, "m_ns"), med(key, "b_ns"), med(key, "l_ns"), med(key, "wait_ns"), hi(key, "flagged"), hi(key, "faults"), hi(key, "wfaults")
          ns[key] = med(key, "ns_tx")
      }
      for (k = 1; k <= np; k++) {
          split(porder[k], x, SUBSEP)
          sk = ser[x[1]]
          pkey = par[x[1], x[2], x[3]]
          if (sk == "" || ns[pkey] + 0 == 0) continue
          printf "xe_par overhead accounts=%s P=%s pmode=%s ser_ns=%s par_ns=%s speedup=%.2f\n", x[1], x[2], x[3], ns[sk], ns[pkey], ns[sk] / ns[pkey]
      }
  }' "$T/runs"
