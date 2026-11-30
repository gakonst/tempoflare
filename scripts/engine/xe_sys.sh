#!/bin/sh
# X-M0 systems microbenchmarks for the xe execution engine: what the
# engine's building blocks cost in tl0 (src-tl/xe/drivers/xe_sysbench.tl on
# src-tl/xe/xe_sys.tl) next to the C floor (scripts/engine/xe_sys.c, gcc -O2
# -march=native, the same algorithms and data), as ns per operation:
#
#   probe  account index (address -> u32 idx), open addressing at load 0.5
#   bal    per-transfer read-modify-write of balance columns by idx
#   ring   SPSC ring handoff between two pinned processes
#   bar    generation barrier over P pinned processes, spin and futex
#   fault  first-touch page fault vs prefaulted pages, per 4 KiB
#   qring  xe_ring.tl's SPSC ring (src-tl/xe/drivers/xe_ringbench.tl): ns per
#          batch and entry, entries/s, ping-pong one-way latency, by entry
#          size, batch and CPU pair
#   qarena xe_ring.tl's byte arena with a ring of (offset, length) records
#   qbar   xe_ring.tl's generation barrier, flat and central, spin or futex
#   qwake  one entry's one-way latency: consumer asleep in a futex vs polling
#   qloop  qring's two ends in one process: the API and copy cost per entry (cpu_ns)
#   qaloop qarena's two sides in one process (cpu_ns per record)
#
# Results count only from the bench box (m4-metal-large, EPYC 9254), N >= 3.
#
#   sh scripts/engine/xe_sys.sh [N]        N rounds (default 3, or env N)
#
# Every config runs once per round, tl and C back to back, rounds
# interleaved, so drift lands on every config alike. Each run's lines are
# printed with round=i; at the end one summary line per config:
#   xe_sys bench=probe size=16M pages=hugetlb got=hugetlb cell=32 mode=pf16 lang=tl N=3 ns_med=.. range=..-.. ...
# got= is what the mapping actually got (hugetlb; thp: MADV_HUGEPAGE
# accepted; 4k: MADV_NOHUGEPAGE accepted; plain), huge_mb what
# /proc/self/smaps_rollup counted as huge pages.
#
# Env (defaults in brackets):
#   CPUS [0-7]          the node's CPUs: bar uses the first P; probe, bal and fault run on A_CPU
#   A_CPU, B_CPU        [first and second of CPUS] the ring pair
#   RING_PAIRS          ["A_CPU:B_CPU"] ring pairs, e.g. "0:1 0:4" (same CCD, cross CCD: read lscpu -e)
#   BENCHES             [probe bal ring bar fault]
#   SIZES [1048576 16777216] accounts (powers of two)   PAGES [0 1 2 3]: 4k thp hugetlb shm
#   CELLS [32 16]  QUERIES [4194304]   WS [8 16 32]  HOTS [0 20000]  TRANSFERS [4194304]
#   BS [1 16 64 256]  RECORDS [16777216] (pingpong runs use RECORDS/16)  PPS [0 1]
#   WAITS [spin pause]  CAP [4096] ring records
#   PS [2 4 8]  ROUNDS [1000000]  BARWAITS [spin futex]  FSPIN [20000] TSC ticks of spinning before a futex sleep
#   FAULT_MB [1024]
#   HUGEPAGES [1536]    2 MiB pages to reserve (sudo -n sysctl vm.nr_hugepages), restored at exit;
#                       without sudo or free memory the hugetlb configs fall back (got=thp or plain)
#   LANGS [tl c]
#   xe_ring benches (the C side implements the same protocols):
#   QPAIRS ["$RING_PAIRS"]  e.g. "0:1 0:6" (same CCD, across CCDs on the bench box)
#   ESZS [4 64 256]  QBS [1 16 64 256]  QPPS [0 1]  QPOLLS [1000000] polls before a futex sleep
#   QNTS [0 1]  (1: XQ_O_NT, non-temporal payload stores, for qring and qarena)
#   QRUNS [0 1]  (1: whole pieces through xq_wbase / xq_rbase; 0: xq_slot / xq_at per entry)
#   FENCES [1]  (0: XQ_O_NOFENCE)  QCAP [4096]  QRECORDS [4194304] (ping-pong runs use QRECORDS/64)
#   QPROF [0]   (1: qring splits each side's time: p_wait, p_wr, c_wait, c_rd ns per entry, peek; tl only)
#   QLENS ["100:600 1000:3840"] arena record lengths  QARECORDS [1048576]  QASIZE [4194304]  QAB [64]
#   QPS [2 4 6 8]  QKINDS [0 1] (flat central)  QBARPOLLS ["1000000000 2000"] (spin; futex after 2000 polls)  QROUNDS [200000]
#   QWAKES [0 1] (futex spin)  QWROUNDS [2000]
# TL_ALIGN_FN, TL_ALIGN_LOOP, TL_TEXT_PAD: the tl build's code layout
# (scripts/build0.sh; the header prints it).
# A full default run (2 sizes x 4 page modes, every variant) takes several
# minutes per round; trim with the variables above. Set the cpufreq governor
# to performance first (the header prints it).
set -u
cd "$(dirname "$0")/../.."
N=${1:-${N:-3}}
T=${TMPDIR:-/tmp}/xesys.$$
mkdir -p "$T"
HP_OLD=$(cat /proc/sys/vm/nr_hugepages 2>/dev/null || echo 0)
HP_SET=
cleanup() {
    if [ -n "$HP_SET" ]; then
        sudo -n sysctl -q -w vm.nr_hugepages="$HP_OLD" >/dev/null 2>&1
    fi
    rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

sh scripts/build0.sh -o "$T/xe_tl" src-tl/rt.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_ring.tl src-tl/xe/drivers/xe_ringbench.tl src-tl/xe/drivers/xe_sysbench.tl || { echo "xe_sys tl build FAILED"; exit 1; }
LANGS=${LANGS:-tl c}
case " $LANGS " in
*" c "*)
    if ! ${CC:-gcc} -O2 -march=native -o "$T/xe_c" scripts/engine/xe_sys.c; then
        echo "xe_sys: C build failed, tl only"
        LANGS=tl
    fi ;;
esac

# "0-3,8,10-11" -> "0 1 2 3 8 10 11"
expand() {
    echo "$1" | tr ',' '\n' | awk -F- 'NF == 2 { for (i = $1; i <= $2; i++) printf "%d ", i; next } NF == 1 && $1 != "" { printf "%d ", $1 }'
}
CPUL=$(expand "${CPUS:-0-7}" | sed 's/ *$//')
set -- $CPUL
A_CPU=${A_CPU:-$1}
B_CPU=${B_CPU:-${2:-$1}}
RING_PAIRS=${RING_PAIRS:-$A_CPU:$B_CPU}
pin=
command -v taskset > /dev/null 2>&1 && pin="taskset -c $A_CPU"

HUGEPAGES=${HUGEPAGES:-1536}
if [ "$HUGEPAGES" -gt "$HP_OLD" ]; then
    if sudo -n sysctl -q -w vm.nr_hugepages="$HUGEPAGES" >/dev/null 2>&1; then
        HP_SET=1
    else
        echo "xe_sys: could not reserve $HUGEPAGES hugepages (sudo -n sysctl failed): hugetlb configs fall back"
    fi
fi
thp=$(cat /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null | sed 's/.*\[\(.*\)\].*/\1/')
shthp=$(cat /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null | sed 's/.*\[\(.*\)\].*/\1/')
head=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
echo "xe_sys head=$head cpu=\"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')\" cores=$(nproc) kernel=$(uname -r) governor=$(cat /sys/devices/system/cpu/cpu$A_CPU/cpufreq/scaling_governor 2>/dev/null || echo none) thp=${thp:-none} shmem_thp=${shthp:-none} nr_hugepages=$(cat /proc/sys/vm/nr_hugepages) hugepages_free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo) cpus=\"$CPUL\" ring_pairs=\"$RING_PAIRS\" qpairs=\"${QPAIRS:-$RING_PAIRS}\" langs=\"$LANGS\" N=$N layout=fn${TL_ALIGN_FN:-0}/loop${TL_ALIGN_LOOP:-0}/pad${TL_TEXT_PAD:-0}"

# The config list: one line per run (pin or nopin, then the bench's arguments).
C=$T/configs
: > "$C"
for b in ${BENCHES:-probe bal ring bar fault qring qarena qbar qwake qloop qaloop}; do
    case $b in
    probe)
        for sz in ${SIZES:-1048576 16777216}; do for pg in ${PAGES:-0 1 2 3}; do for cell in ${CELLS:-32 16}; do
            echo "pin probe $sz $pg $cell ${QUERIES:-4194304} 1" >> "$C"
        done; done; done ;;
    bal)
        for sz in ${SIZES:-1048576 16777216}; do for pg in ${PAGES:-0 1 2 3}; do for w in ${WS:-8 16 32}; do for hot in ${HOTS:-0 20000}; do
            echo "pin bal $sz $pg $w ${TRANSFERS:-4194304} $hot 1" >> "$C"
        done; done; done; done ;;
    ring)
        for pair in $RING_PAIRS; do for pp in ${PPS:-0 1}; do for bb in ${BS:-1 16 64 256}; do for wt in ${WAITS:-spin pause}; do
            recs=${RECORDS:-16777216}
            [ "$pp" = 1 ] && recs=$((recs / 16))
            pz=0
            [ "$wt" = pause ] && pz=1
            echo "nopin ring ${pair%%:*} ${pair##*:} $bb $recs $pp $pz ${CAP:-4096}" >> "$C"
        done; done; done; done ;;
    bar)
        for p in ${PS:-2 4 8}; do
            set -- $CPUL
            if [ "$#" -lt "$p" ]; then
                echo "xe_sys: bar p=$p skipped: CPUS has $# CPUs"
                continue
            fi
            cl=$(echo $CPUL | cut -d' ' -f1-"$p")
            for bw in ${BARWAITS:-spin futex}; do
                fx=0
                [ "$bw" = futex ] && fx=1
                echo "nopin bar $p ${ROUNDS:-1000000} ${FSPIN:-20000} $fx $cl" >> "$C"
            done
        done ;;
    fault)
        echo "pin fault ${FAULT_MB:-1024}" >> "$C" ;;
    qring)
        for pair in ${QPAIRS:-$RING_PAIRS}; do for pp in ${QPPS:-0 1}; do for es in ${ESZS:-4 64 256}; do for bb in ${QBS:-1 16 64 256}; do for po in ${QPOLLS:-1000000}; do for fe in ${FENCES:-1}; do for nt in ${QNTS:-0 1}; do for ru in ${QRUNS:-0 1}; do
            recs=${QRECORDS:-4194304}
            [ "$pp" = 1 ] && recs=$((recs / 64))
            echo "nopin qring ${pair%%:*} ${pair##*:} $es $bb $recs $pp $po $fe ${QCAP:-4096} $nt $ru ${QPROF:-0}" >> "$C"
        done; done; done; done; done; done; done; done ;;
    qarena)
        for pair in ${QPAIRS:-$RING_PAIRS}; do for ln in ${QLENS:-100:600 1000:3840}; do for nt in ${QNTS:-0 1}; do for ru in ${QRUNS:-0 1}; do
            echo "nopin qarena ${pair%%:*} ${pair##*:} ${QARECORDS:-1048576} ${ln%%:*} ${ln##*:} ${QAB:-64} ${QPOLLS:-1000000} ${QASIZE:-4194304} $nt $ru" >> "$C"
        done; done; done; done ;;
    qloop)
        for es in ${ESZS:-4 64 256}; do for bb in ${QBS:-1 16 64 256}; do for nt in ${QNTS:-0 1}; do for ru in ${QRUNS:-0 1}; do
            echo "nopin qloop $A_CPU $es $bb ${QRECORDS:-4194304} $ru $nt ${QCAP:-4096}" >> "$C"
        done; done; done; done ;;
    qaloop)
        for ln in ${QLENS:-100:600 1000:3840}; do for nt in ${QNTS:-0 1}; do for ru in ${QRUNS:-0 1}; do
            echo "nopin qaloop $A_CPU ${QARECORDS:-1048576} ${ln%%:*} ${ln##*:} ${QAB:-64} $ru $nt ${QASIZE:-4194304}" >> "$C"
        done; done; done ;;
    qbar)
        for p in ${QPS:-2 4 6 8}; do
            set -- $CPUL
            if [ "$#" -lt "$p" ]; then
                echo "xe_sys: qbar p=$p skipped: CPUS has $# CPUs"
                continue
            fi
            cl=$(echo $CPUL | cut -d' ' -f1-"$p")
            for kd in ${QKINDS:-0 1}; do for po in ${QBARPOLLS:-1000000000 2000}; do
                echo "nopin qbar $p ${QROUNDS:-200000} $kd $po $cl" >> "$C"
            done; done
        done ;;
    qwake)
        for pair in ${QPAIRS:-$RING_PAIRS}; do for md in ${QWAKES:-0 1}; do
            echo "nopin qwake ${pair%%:*} ${pair##*:} ${QWROUNDS:-2000} $md" >> "$C"
        done; done ;;
    esac
done

R=$T/runs
: > "$R"
run() { # run LANG pin|nopin ARGS...
    l=$1; p=$2; shift 2
    bin=$T/xe_tl
    [ "$l" = c ] && bin=$T/xe_c
    if [ "$p" = pin ]; then
        $pin "$bin" "$@"
    else
        "$bin" "$@"
    fi || echo "xe_sys run FAILED lang=$l args=\"$*\" exit=$?" >&2
}
i=1
while [ "$i" -le "$N" ]; do
    while read -r line; do
        for l in $LANGS; do
            run "$l" $line < /dev/null | while read -r out; do
                echo "round=$i $out"
                echo "$out" >> "$R"
            done
        done
    done < "$C"
    i=$((i + 1))
done

# One line per config: the median and range of ns, medians of the other values, err's max.
awk '
  $1 == "xe_sys" && $2 ~ /^bench=/ {
    key = ""; split("", v)
    for (i = 2; i <= NF; i++) {
      split($i, kv, "=")
      if (kv[1] == "ns" || kv[1] == "ns_rec" || kv[1] == "mrec_s" || kv[1] == "cpu_ns" || kv[1] == "sleeps_k" || kv[1] == "huge_mb" || kv[1] == "err" || kv[1] == "oneway_ns" || kv[1] == "gbs" || kv[1] == "min_ns" || kv[1] == "touts" || kv[1] == "p_wait" || kv[1] == "p_wr" || kv[1] == "c_wait" || kv[1] == "c_rd" || kv[1] == "peek") v[kv[1]] = kv[2]
      else key = key (key == "" ? "" : " ") $i
    }
    if (!(key in n)) { order[++nk] = key; n[key] = 0 }
    m = ++n[key]
    for (f in v) val[key, f, m] = v[f]
  }
  function med(key, f, cnt,   i, j, t, b, k) {
    k = 0
    for (i = 1; i <= cnt; i++) if ((key, f, i) in val) b[++k] = val[key, f, i] + 0
    if (k == 0) return ""
    for (i = 1; i <= k; i++) for (j = i + 1; j <= k; j++) if (b[j] < b[i]) { t = b[i]; b[i] = b[j]; b[j] = t }
    lo = b[1]; hi = b[k]
    return b[int((k + 1) / 2)]
  }
  END {
    for (o = 1; o <= nk; o++) {
      key = order[o]; c = n[key]
      line = "xe_sys " key " N=" c
      x = med(key, "ns", c); if (x != "") line = line " ns_med=" x " range=" lo "-" hi
      split("ns_rec mrec_s cpu_ns sleeps_k huge_mb oneway_ns gbs min_ns touts p_wait p_wr c_wait c_rd peek", fs, " ")
      for (q = 1; q <= 14; q++) { x = med(key, fs[q], c); if (x != "") line = line " " fs[q] "_med=" x }
      x = med(key, "err", c); if (x != "") line = line " err_max=" hi
      print line
    }
  }' "$R"
