#!/bin/sh
# Allocation and layout microbenchmarks for the xe engine
# (docs/EXEC_ENGINE.md, "Allocation and layout"; src-tl/xe/xe_mem.tl).
# Results count only from the bench box (m4-metal-large, EPYC 9254), N >= 3,
# governor performance (scripts/engine/hwinfo.sh prints it).
#
#   sh scripts/engine/xe_mem.sh [N]       N rounds (default 3, or env N)
#
# Parts (BENCHES, default "faults seen lines aix"):
#   faults  tests/xe_mem on hugetlb and on plain pages: page faults per
#           steady-state block in the process that mapped the plan, in an
#           attached child and in a child that skipped the attach
#   seen    the expiring-nonce seen table's cell layout (xe_mem_seen.c):
#           cells of 16 B (today's kernel), 8 B (expiry in a ring-parallel
#           column) and 4 B (fingerprint), 1 thread and THREADS partitions
#           by hash on CPUS, prefetch 0 and 16, hugetlb and 4 KiB pages
#   lines   the kernel's state traffic per transaction (xe_kernbench under
#           perf stat): DRAM fills, L1 and L2 dTLB misses and instructions
#           of parts=7 less parts=0 at the same TXS, so the record stream
#           and the generator cancel; hugetlb and 4 KiB, ACCTS accounts
#   aix     the account index (src-tl/xe/drivers/xe_aixbench.tl): ns per
#           lookup, one at a time (xai_find) and in batches of 256
#           (xai_find_many), uniform over AIX_ACCTS accounts and over a hot
#           set of 20,000 of them, hugetlb and plain shared pages
# Prints every run's line, then per config the median over rounds:
#   xe_mem summary bench=seen cell=8 threads=8 pf=16 pages=hugetlb N=3 ns_op_med=..
#   xe_mem summary bench=lines accts=20000 huge=1 N=3 dram_lines_tx=.. l1tlb_tx=.. l2tlb_tx=.. ins_tx=..
#
# Env: N (3), CPU (2: the single-core runs), CPUS (0-7), THREADS (8),
# OPS (4000000 seen operations per thread), TXS (3000000), ACCTS
# ("20000 1000000"), HUGEPAGES (1024, reserved with sudo -n sysctl and
# restored on exit). perf runs through sudo -n when the user may not count.
set -u
cd "$(dirname "$0")/../.."
N=${1:-${N:-3}}
CPU=${CPU:-2}
THREADS=${THREADS:-8}
OPS=${OPS:-4000000}
TXS=${TXS:-3000000}
ACCTS=${ACCTS:-20000 1000000}
BENCHES=${BENCHES:-faults seen lines aix}
AIX_ACCTS=${AIX_ACCTS:-20000 1000000 8000000}
AIX_LOOKUPS=${AIX_LOOKUPS:-4194304}
T=${TMPDIR:-/tmp}/xemem.$$
mkdir -p "$T"
HP_OLD=$(cat /proc/sys/vm/nr_hugepages 2>/dev/null || echo 0)
cleanup() { sudo -n sysctl -q -w vm.nr_hugepages="$HP_OLD" >/dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
sudo -n sysctl -q -w vm.nr_hugepages="${HUGEPAGES:-1024}" >/dev/null 2>&1 || echo "xe_mem: no sudo: hugetlb configs fall back"
expand() { echo "$1" | tr ',' '\n' | awk -F- 'NF == 2 { for (i = $1; i <= $2; i++) printf "%d ", i; next } NF == 1 && $1 != "" { printf "%d ", $1 }'; }
CPUL=$(expand "${CPUS:-0-7}")
echo "xe_mem header commit=$(git rev-parse --short=8 HEAD 2>/dev/null) governor=$(cat /sys/devices/system/cpu/cpu$CPU/cpufreq/scaling_governor 2>/dev/null) hugepages=$(cat /proc/sys/vm/nr_hugepages) thp=$(cat /sys/kernel/mm/transparent_hugepage/enabled) shmem_thp=$(cat /sys/kernel/mm/transparent_hugepage/shmem_enabled)"
PERF=perf
perf stat -e instructions true >/dev/null 2>&1 || PERF="sudo -n perf"
med() { sort -n | awk '{ a[NR] = $1 } END { if (NR) print a[int((NR + 1) / 2)] }'; }

case " $BENCHES " in *" faults "*)
    sh scripts/build0.sh -o "$T/xmt" src-tl/rt.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_rec.tl src-tl/xe/xe_kern.tl src-tl/xe/xe_mem.tl src-tl/tests/xe_mem.tl || { echo "xe_mem: test build FAILED"; exit 1; }
    for pg in 1 0; do taskset -c "$CPU" "$T/xmt" 16 8192 "$pg"; echo "xe_mem faults pages=$pg rc=$?"; done ;;
esac

case " $BENCHES " in *" seen "*)
    ${CC:-gcc} -O2 -march=native -pthread -o "$T/xms" scripts/engine/xe_mem_seen.c || { echo "xe_mem: seen build FAILED"; exit 1; }
    r=1
    while [ "$r" -le "$N" ]; do
        for pg in 2 0; do for c in 16 8 4; do for t in 1 "$THREADS"; do for pf in 0 16; do
            if [ "$t" = 1 ]; then cp=$CPU; else cp=$CPUL; fi
            # shellcheck disable=SC2086
            taskset -c "$(echo $cp | tr ' ' ',')" "$T/xms" "$c" 23 "$t" "$pf" "$pg" "$OPS" "$r" $cp | sed "s/^/round=$r /" | tee -a "$T/seen"
        done; done; done; done
        r=$((r + 1))
    done
    awk '{ for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] } print v["cell"], v["threads"], v["pf"], v["got"] }' "$T/seen" | sort -u | while read -r c t pf got; do
        m=$(awk -v c="$c" -v t="$t" -v p="$pf" -v g="$got" '{ for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] } if (v["cell"] == c && v["threads"] == t && v["pf"] == p && v["got"] == g) print v["ns_op"] }' "$T/seen" | med)
        echo "xe_mem summary bench=seen cell=$c threads=$t pf=$pf pages=$got N=$N ns_op_med=$m"
    done ;;
esac

case " $BENCHES " in *" lines "*)
    sh scripts/build0.sh -o "$T/kb" src-tl/rt.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_rec.tl src-tl/xe/xe_kern.tl src-tl/xe/drivers/xe_kernbench.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl || { echo "xe_mem: kernbench build FAILED"; exit 1; }
    EV=instructions,ls_any_fills_from_sys.dram_io_all,ls_l1_d_tlb_miss.all,dTLB-load-misses
    r=1
    while [ "$r" -le "$N" ]; do
        for a in $ACCTS; do for h in 1 0; do for p in 7 0; do
            v=$($PERF stat -x, -e "$EV" taskset -c "$CPU" "$T/kb" 0 "$TXS" "$a" 8 "$p" "$h" 1 "$r" 1 2>&1 | awk -F, 'NF > 3 && $1 ~ /^[0-9]+$/ { printf "%s=%s ", $3, $1 }')
            echo "round=$r accts=$a huge=$h parts=$p $v" | tee -a "$T/lines"
        done; done; done
        r=$((r + 1))
    done
    for a in $ACCTS; do for h in 1 0; do
        awk -v a="$a" -v h="$h" -v n="$TXS" '
            { for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
              if (v["accts"] != a || v["huge"] != h) next
              k = v["round"]; s = (v["parts"] == 7) ? 1 : -1
              d[k] += s * v["ls_any_fills_from_sys.dram_io_all"]; l1[k] += s * v["ls_l1_d_tlb_miss.all"]
              l2[k] += s * v["dTLB-load-misses"]; ins[k] += s * v["instructions"] }
            END { for (k in d) printf "%.3f %.3f %.4f %.1f\n", d[k] / n, l1[k] / n, l2[k] / n, ins[k] / n }' "$T/lines" | sort -n | awk -v a="$a" -v h="$h" -v N="$N" '
            { r[NR] = $0 } END { split(r[int((NR + 1) / 2)], m, " "); printf "xe_mem summary bench=lines accts=%s huge=%s N=%s dram_lines_tx=%s l1tlb_tx=%s l2tlb_tx=%s ins_tx=%s\n", a, h, N, m[1], m[2], m[3], m[4] }'
    done; done ;;
esac

case " $BENCHES " in *" aix "*)
    sh scripts/build0.sh -o "$T/xab" src-tl/rt.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_mem.tl src-tl/xe/xe_aix.tl src-tl/xe/drivers/xe_aixbench.tl || { echo "xe_mem: aix bench build FAILED"; exit 1; }
    r=1
    while [ "$r" -le "$N" ]; do
        for a in $AIX_ACCTS; do for pg in 1 0; do for m in 1 0; do for hot in 0 20000; do
            [ "$hot" -lt "$a" ] || [ "$hot" = 0 ] || continue
            taskset -c "$CPU" "$T/xab" "$a" "$pg" "$AIX_LOOKUPS" "$hot" "$m" "$r" | sed "s/^/round=$r /" | tee -a "$T/aix"
        done; done; done; done
        r=$((r + 1))
    done
    awk '{ for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] } print v["accts"], v["got"], v["mode"], v["hot"] }' "$T/aix" | sort -u | while read -r a got m hot; do
        md=$(awk -v a="$a" -v g="$got" -v m="$m" -v h="$hot" '{ for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] } if (v["accts"] == a && v["got"] == g && v["mode"] == m && v["hot"] == h) print v["ns_lookup"] }' "$T/aix" | med)
        echo "xe_mem summary bench=aix accts=$a got=$got mode=$m hot=$hot N=$N ns_lookup_med=$md"
    done ;;
esac
