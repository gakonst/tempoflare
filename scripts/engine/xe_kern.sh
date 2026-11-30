#!/bin/sh
# X-M0 kernel microbenchmark (docs/engine/xe_kernel_shape.md): the xe
# engine's serial execution kernel (src-tl/xe/xe_kern.tl: the TIP-20
# transfer, its fee and the expiring nonce over struct-of-arrays state in
# shared memory) on one core, and the keccak of the slot keys the design
# still needs. Driver: src-tl/xe/drivers/xe_kernbench.tl. Results count only
# from the bench box (m4-metal-large, EPYC 9254), N >= 3.
#
#   sh scripts/engine/xe_kern.sh            N rounds (env N, default 3)
#
# First the correctness check (xe_kernbench 1: hand-built transactions with
# a failing debit, a replay, a ring eviction and wrap, a full ring, policy
# and TIP-1060 fallbacks, colliding seen cells, a hash in two ring slots); a
# failure stops the run.
# Then the configs, interleaved one of each per round after one discarded
# warm-up run, so drift over a session lands on every config alike:
#   bench=kernel  ACCTS x PFS x MEMO with every part on (parts=7), and at PF_PARTS
#                 each part off in turn (parts=6 no fee, 5 no transfer, 3
#                 no nonce) and all off (parts=0: the loop and the record
#                 stream alone): a part's cost is parts=7 less its parts=
#                 (the parts runs at MEMO's first value)
#   bench=keccak  the slot keys per transaction: set=slot (5 x 64 B
#                 mapping keys nothing caches: seen[h], seen[old],
#                 ring[ptr], balances[from], balances[to]), set=seen (the 1
#                 that cannot be cached: seen[h]), set=root (6 x 32 B
#                 secure-trie paths of the written slots); way=1 keccak256
#                 one at a time, way=8 keccak256_many
# Prints every run's line, then per config a summary line:
#   xe_kern summary bench=kernel accounts=20000 pf=8 parts=7 toks=1 memo=0 huge=2 N=3 ns_tx_med=... range=...-...
# and per account count the parts' costs from the medians:
#   xe_kern parts accounts=20000 pf=8 base_ns=... fee_ns=... xfer_ns=... nonce_ns=... all_ns=...
#
# Env: N (3), TXS (transactions a run, 1000000), ACCTS ("20000 1000000"),
# PFS ("0 8 16": records prefetched ahead, 0 none), PF_PARTS (8), TOKS (1:
# transfers alternate pathUSD (the fee token) and AlphaUSD; 0 all pathUSD,
# 2 all AlphaUSD), MEMO ("0": the percents of transfers that are
# transferWithMemo, one config each, e.g. "0 55 100"), KECCAK (1: run the
# keccak configs), CPU (the core to pin
# to; default the first of CPUS, else 0), HUGE (1: 2 MiB pages, reserving
# HUGEPAGES (180) with sudo -n sysctl vm.nr_hugepages when fewer are free and
# restoring the old count on exit; without sudo or pages the driver falls
# back to 4 KiB pages and its lines say huge=0 or 1; 0: 4 KiB pages).
# TL_ALIGN_FN, TL_ALIGN_LOOP, TL_TEXT_PAD: the build's code layout
# (scripts/build0.sh; the header prints it).
# Set the cpufreq governor to performance first (the header prints it).
set -u
cd "$(dirname "$0")/../.."
N=${N:-3}
TXS=${TXS:-1000000}
ACCTS=${ACCTS:-20000 1000000}
PFS=${PFS:-0 8 16}
PF_PARTS=${PF_PARTS:-8}
TOKS=${TOKS:-1}
MEMO=${MEMO:-0}
HUGE=${HUGE:-1}
KECCAK=${KECCAK:-1}
CPU=${CPU:-$(echo "${CPUS:-0}" | sed 's/[-,].*//')}
T=${TMPDIR:-/tmp}/xekern.$$
mkdir -p "$T"
restore=
cleanup() {
    [ -n "$restore" ] && sudo -n sysctl -q -w vm.nr_hugepages="$restore" > /dev/null 2>&1
    rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
sh scripts/build0.sh -o "$T/xkb" src-tl/rt.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_rec.tl src-tl/xe/xe_kern.tl src-tl/xe/drivers/xe_kernbench.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl || { echo "xe_kern build FAILED"; exit 1; }
"$T/xkb" 1 || { echo "xe_kern check FAILED"; exit 1; }
if [ "$HUGE" = 1 ]; then
    need=${HUGEPAGES:-180}
    free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo)
    free=${free:-0}
    if [ "$free" -lt "$need" ]; then
        old=$(cat /proc/sys/vm/nr_hugepages 2>/dev/null || echo 0)
        if sudo -n sysctl -q -w vm.nr_hugepages=$((old + need - free)) > /dev/null 2>&1; then
            restore=$old
        fi
    fi
fi
head=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
echo "xe_kern head=$head host=$(hostname) cpu=\"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')\" pin=$CPU governor=$(cat /sys/devices/system/cpu/cpu$CPU/cpufreq/scaling_governor 2>/dev/null || echo unknown) hugepages_free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo) shmem_thp=$(cat /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null | sed 's/.*\[\(.*\)\].*/\1/') txs=$TXS layout=fn${TL_ALIGN_FN:-0}/loop${TL_ALIGN_LOOP:-0}/pad${TL_TEXT_PAD:-0}"
# the configs: one per line, "kernel A PF PARTS MEMO" or "keccak"
m0=$(echo $MEMO | cut -d' ' -f1)
for a in $ACCTS; do
    for mp in $MEMO; do
        for pf in $PFS; do echo "kernel $a $pf 7 $mp"; done
    done
    for p in 6 5 3 0; do echo "kernel $a $PF_PARTS $p $m0"; done
done | awk '!seen[$0]++' > "$T/configs"
[ "$KECCAK" = 1 ] && echo keccak >> "$T/configs"
run() { # run CONFIG...
    if [ "$1" = keccak ]; then
        taskset -c "$CPU" "$T/xkb" 2 "$TXS"
    else
        taskset -c "$CPU" "$T/xkb" 0 "$TXS" "$2" "$3" "$4" "$HUGE" "$TOKS" 1 1 "$5"
    fi
}
run kernel "$(echo $ACCTS | cut -d' ' -f1)" "$PF_PARTS" 7 "$m0" > /dev/null
i=1
while [ "$i" -le "$N" ]; do
    while read -r c; do
        run $c | while read -r line; do
            echo "round=$i $line"
            echo "$line" >> "$T/runs"
        done
    done < "$T/configs"
    i=$((i + 1))
done
awk -v pfp="$PF_PARTS" -v m0="$m0" '
  function med(key,   n, i, j, t, b) {
      n = cnt[key]
      for (i = 1; i <= n; i++) b[i] = v[key, i]
      for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (b[j] + 0 < b[i] + 0) { t = b[i]; b[i] = b[j]; b[j] = t }
      lo[key] = b[1]; hi[key] = b[n]
      return b[int((n + 1) / 2)]
  }
  {
      delete f
      for (i = 1; i <= NF; i++) { split($i, kv, "="); f[kv[1]] = kv[2] }
      if (f["bench"] == "kernel") {
          key = "bench=kernel accounts=" f["accounts"] " pf=" f["pf"] " parts=" f["parts"] " toks=" f["toks"] " memo=" f["memo"] " huge=" f["huge"]
          acc[f["accounts"]] = 1
          if (f["memo"] == m0) part[f["accounts"], f["pf"], f["parts"]] = key
      } else {
          key = "bench=keccak set=" f["set"] " way=" f["way"] " k64=" f["k64"] " k32=" f["k32"]
      }
      if (!(key in cnt)) order[++nk] = key
      cnt[key]++
      v[key, cnt[key]] = f["ns_tx"]
  }
  END {
      for (k = 1; k <= nk; k++) {
          key = order[k]
          m[key] = med(key)
          printf "xe_kern summary %s N=%d ns_tx_med=%s range=%s-%s\n", key, cnt[key], m[key], lo[key], hi[key]
      }
      for (a in acc) {
          k7 = part[a, pfp, 7]; k6 = part[a, pfp, 6]; k5 = part[a, pfp, 5]; k3 = part[a, pfp, 3]; k0 = part[a, pfp, 0]
          if (k7 == "" || k6 == "" || k5 == "" || k3 == "" || k0 == "") continue
          printf "xe_kern parts accounts=%s pf=%s base_ns=%.2f fee_ns=%.2f xfer_ns=%.2f nonce_ns=%.2f all_ns=%.2f\n", a, pfp, m[k0], m[k7] - m[k6], m[k7] - m[k5], m[k7] - m[k3], m[k7]
      }
  }' "$T/runs"
