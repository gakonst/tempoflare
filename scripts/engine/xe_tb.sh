#!/bin/sh
# TigerBeetle's ideas against the xe kernel (docs/engine/xe_tigerbeetle.md):
# the serial kernel (src-tl/xe/xe_kern.tl's xe_batch) on one core, its own
# prefetch (pf records ahead of each transaction, as it runs) against
# TigerBeetle's batch shape (a prefetch phase over a whole window of
# transactions before the first of them runs, then the window with no
# prefetch: xe_kernbench's ALGO 1, xe_kb_pf; ALGO 2 overlaps window k + 1's
# phase with window k), at account counts up to 10,000,000. Driver:
# src-tl/xe/drivers/xe_kernbench.tl. Results count only from the bench box
# (m4-metal-large, EPYC 9254), N >= 3.
#
#   sh scripts/engine/xe_tb.sh            N rounds (env N, default 3)
#
# Account counts past the kernel's XE_MAXA (2^21) run on a build of the
# same tree whose state layout holds 2^24 accounts (XE_MAXA and the offsets
# after the balance columns scaled; nothing else differs); its lines say
# layout=24, the others layout=21. Each build passes the kernel check
# (xe_kernbench 1) first. The configs run interleaved, one of each per
# round after one discarded warm-up run, so drift lands on every config
# alike. Prints every run's line, then per config:
#   xe_tb summary accounts=1000000 layout=21 algo=1 pf=0 win=256 N=3 ns_tx_med=... range=...-... vs_pf8=...
# (vs_pf8: the median over algo 0 pf 8's at the same account count). With
# ICOUNT=1 also user-mode instructions per transaction of each config at
# ICOUNT_ACCTS (20000) accounts (perf_event_open, deterministic: any x86-64
# Linux with perf events gives the same counts): the program at 2^21
# transactions less at 2^20, over 2^20 (the record generator is the same
# in every config, so differences between configs are the loops').
#
# Env: N (3), TXS (1000000), ACCTS ("20000 1000000 10000000"), ALGOS
# (algo:pf:win, "0:8:256 0:16:256 1:0:32 1:0:256 1:0:8192 1:0:20480
# 1:0:102400 2:0:256"; 8192 is TigerBeetle's batch, 20480 and 102400 whole
# blocks), CPU (2), HUGE (1: 2 MiB pages, reserving HUGEPAGES (180, or 700
# with the 2^24 layout) with sudo -n sysctl vm.nr_hugepages when fewer are
# free and restoring the old count on exit), ICOUNT (0), ICOUNT_ACCTS
# (20000). Set the cpufreq governor to performance first (the header
# prints it, and the core's clock from scripts/engine/memlat.c freq).
set -u
cd "$(dirname "$0")/../.."
N=${N:-3}
TXS=${TXS:-1000000}
ACCTS=${ACCTS:-20000 1000000 10000000}
ALGOS=${ALGOS:-0:8:256 0:16:256 1:0:32 1:0:256 1:0:8192 1:0:20480 1:0:102400 2:0:256}
HUGE=${HUGE:-1}
CPU=${CPU:-2}
ICOUNT=${ICOUNT:-0}
ICOUNT_ACCTS=${ICOUNT_ACCTS:-20000}
T=${TMPDIR:-/tmp}/xetb.$$
mkdir -p "$T"
restore=
cleanup() {
    [ -n "$restore" ] && sudo -n sysctl -q -w vm.nr_hugepages="$restore" > /dev/null 2>&1
    rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
K=src-tl/xe/xe_kern.tl
files() { # files KERN: the kernel bench's build list with KERN as the kernel
    echo "src-tl/rt.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_rec.tl $1 src-tl/xe/drivers/xe_kernbench.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl"
}
# shellcheck disable=SC2046
sh scripts/build0.sh -o "$T/xkb21" $(files $K) || { echo "xe_tb build FAILED"; exit 1; }
big=0
for a in $ACCTS; do [ "$a" -ge 2097150 ] && big=1; done
if [ "$big" = 1 ]; then
    # 2^24 accounts: the balance columns 256 MiB each, then flags, ring,
    # seen, expiries and misc moved up by as much (each 2 MiB aligned)
    sed -e 's/^const XE_MAXA = 2097152;/const XE_MAXA = 16777216;/' \
        -e 's/^const XE_COLB = 33554432;/const XE_COLB = 268435456;/' \
        -e 's/^const XE_FLG = 134217728;/const XE_FLG = 1073741824;/' \
        -e 's/^const XE_RING = 136314880;/const XE_RING = 1090519040;/' \
        -e 's/^const XE_SEEN = 232783872;/const XE_SEEN = 1186988032;/' \
        -e 's/^const XE_EXP = 299892736;/const XE_EXP = 1254096896;/' \
        -e 's/^const XE_MISC = 325058560;/const XE_MISC = 1279262720;/' \
        -e 's/^const XE_BYTES = 327155712;/const XE_BYTES = 1281359872;/' "$K" > "$T/xe_kern24.tl"
    [ "$(grep -cE '^const XE_(MAXA = 16777216|COLB = 268435456|FLG = 1073741824|RING = 1090519040|SEEN = 1186988032|EXP = 1254096896|MISC = 1279262720|BYTES = 1281359872);' "$T/xe_kern24.tl")" = 8 ] ||
        { echo "xe_tb: xe_kern.tl's layout constants changed: update the 2^24 layout"; exit 1; }
    # shellcheck disable=SC2046
    sh scripts/build0.sh -o "$T/xkb24" $(files "$T/xe_kern24.tl") || { echo "xe_tb build (2^24 layout) FAILED"; exit 1; }
fi
"$T/xkb21" 1 | grep -q 'fail=0 pass=1' || { echo "xe_tb: xe_kern check FAILED"; exit 1; }
# ---- par: the sharded kernel's cores per transaction (idea 2) ----
#   sh scripts/engine/xe_tb.sh par         N rounds of xe_par_block (src-tl/xe/xe_par.tl) on P
#                                          shards and xe_ser_block on one core, per account count
#                                          and block size, through src-tl/xe/drivers/xe_parbench.tl
#                                          (scripts/engine/xe_par.sh's program), 2^24 layout past
#                                          XE_MAXA as above (xe_par.tl's debit/credit columns scaled
#                                          too); per config the wall ns/tx, the core ns/tx (wall x P)
#                                          and the speedup over the serial run on the same blocks:
#   xe_tb par accounts=1000000 layout=21 txs=20000 P=6 pmode=1 N=3 ns_tx_med=... core_ns_tx=... speedup=... flagged_max=... wait_ns=...
# Env: PACCTS (ACCTS), PTXS ("8192 20000 32768": transactions a block, at
# most XY_NMAX), PS ("1 2 4 6 8 12"), PMODES ("1": contiguous account
# ranges; 0 idx % P), BLOCKS (20 timed blocks after WARM 3), CPUS (0-11:
# shard i on its i-th CPU; 0-5 share one L3 on the EPYC 9254), HUGEPAGES
# (700, or 2200 with the 2^24 layout).
par() {
    PACCTS=${PACCTS:-$ACCTS}
    PTXS=${PTXS:-8192 20000 32768}
    PS=${PS:-1 2 4 6 8 12}
    PMODES=${PMODES:-1}
    BLOCKS=${BLOCKS:-20}
    WARM=${WARM:-3}
    CPUS=${CPUS:-0-11}
    cpus=$(echo "$CPUS" | tr ',' '\n' | awk -F- '{ if (NF == 2) { for (i = $1; i <= $2; i++) printf "%d ", i } else printf "%d ", $1 }')
    PF="src-tl/rt.tl src-tl/sys.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_mem.tl src-tl/xe/xe_rec.tl"
    PT="src-tl/xe/xe_pool.tl"
    # shellcheck disable=SC2086
    sh scripts/build0.sh -o "$T/xpb21" $PF $K $PT src-tl/xe/xe_par.tl src-tl/xe/drivers/xe_parbench.tl || { echo "xe_tb par build FAILED"; exit 1; }
    pbig=0
    for a in $PACCTS; do [ "$a" -ge 2097150 ] && pbig=1; done
    if [ "$pbig" = 1 ]; then
        [ -f "$T/xe_kern24.tl" ] || { echo "xe_tb: no 2^24 kernel layout"; exit 1; }
        sed -e 's/^const XY_DCOL = 67108864; /const XY_DCOL = 536870912;/' \
            -e 's/^const XY_DCB = 268435456; /const XY_DCB = 2147483648;/' src-tl/xe/xe_par.tl > "$T/xe_par24.tl"
        [ "$(grep -cE '^const XY_(DCOL = 536870912|DCB = 2147483648);' "$T/xe_par24.tl")" = 2 ] ||
            { echo "xe_tb: xe_par.tl's debit/credit constants changed: update the 2^24 layout"; exit 1; }
        # shellcheck disable=SC2086
        sh scripts/build0.sh -o "$T/xpb24" $PF "$T/xe_kern24.tl" $PT "$T/xe_par24.tl" src-tl/xe/drivers/xe_parbench.tl || { echo "xe_tb par build (2^24 layout) FAILED"; exit 1; }
    fi
    if [ "$HUGE" = 1 ]; then
        need=${HUGEPAGES:-700}
        [ "$pbig" = 1 ] && need=${HUGEPAGES:-2200}
        free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo)
        free=${free:-0}
        if [ "$free" -lt "$need" ]; then
            old=$(cat /proc/sys/vm/nr_hugepages 2>/dev/null || echo 0)
            if sudo -n sysctl -q -w vm.nr_hugepages=$((old + need - free)) > /dev/null 2>&1; then
                [ -z "$restore" ] && restore=$old
            fi
        fi
    fi
    # shellcheck disable=SC2086
    "$T/xpb21" 1 $cpus > "$T/pcheck" 2>&1 || { cat "$T/pcheck"; echo "xe_tb par check FAILED"; exit 1; }
    if [ "$pbig" = 1 ]; then
        # shellcheck disable=SC2086
        "$T/xpb24" 1 $cpus > "$T/pcheck24" 2>&1 || { cat "$T/pcheck24"; echo "xe_tb par check (2^24 layout) FAILED"; exit 1; }
    fi
    first=$(echo $cpus | cut -d' ' -f1)
    echo "xe_tb par head=$(git rev-parse --short HEAD 2>/dev/null || echo unknown) host=$(hostname) cpus=\"$cpus\" governor=$(cat /sys/devices/system/cpu/cpu$first/cpufreq/scaling_governor 2>/dev/null || echo unknown) hugepages_free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo) blocks=$BLOCKS warm=$WARM check=$(grep -c ' ok' "$T/pcheck")/$(wc -l < "$T/pcheck")"
    for a in $PACCTS; do
        for n in $PTXS; do
            echo "$a $n 0 0"
            for p in $PS; do for pm in $PMODES; do echo "$a $n $p $pm"; done; done
        done
    done > "$T/pconfigs"
    prun() { # prun A N P PMODE
        l=21
        [ "$1" -ge 2097150 ] && l=24
        hg=0
        [ "$HUGE" = 1 ] && hg=1
        # shellcheck disable=SC2086
        "$T/xpb$l" 0 "$2" "$1" "$3" "$hg" "$BLOCKS" "$WARM" "$4" 0 $cpus | sed "s/\$/ layout=$l/"
    }
    read -r a0 n0 p0 m0 < "$T/pconfigs"
    prun "$a0" "$n0" 6 1 > /dev/null
    i=1
    while [ "$i" -le "$N" ]; do
        while read -r a n p pm; do
            prun "$a" "$n" "$p" "$pm" | while read -r line; do
                echo "round=$i $line"
                echo "$line" >> "$T/pruns"
            done
        done < "$T/pconfigs"
        i=$((i + 1))
    done
    awk '
      function med(key, name,   n, i, j, t, b) {
          n = cnt[key]
          for (i = 1; i <= n; i++) b[i] = v[key, name, i]
          for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (b[j] + 0 < b[i] + 0) { t = b[i]; b[i] = b[j]; b[j] = t }
          return b[int((n + 1) / 2)]
      }
      function mx(key, name,   n, i, x) { x = 0; for (i = 1; i <= cnt[key]; i++) if (v[key, name, i] + 0 > x) x = v[key, name, i] + 0; return x }
      {
          delete f
          for (i = 1; i <= NF; i++) { split($i, kv, "="); f[kv[1]] = kv[2] }
          key = "accounts=" f["accounts"] " layout=" f["layout"] " txs=" f["txs"] " P=" f["P"] " pmode=" f["pmode"]
          if (!(key in cnt)) { order[++nk] = key; grp[key] = f["accounts"] " " f["txs"]; pp[key] = f["P"]; ser[key] = (f["bench"] == "ser") }
          cnt[key]++
          split("ns_tx wait_ns flagged", names, " ")
          for (k in names) v[key, names[k], cnt[key]] = f[names[k]]
      }
      END {
          for (k = 1; k <= nk; k++) { key = order[k]; m[key] = med(key, "ns_tx"); if (ser[key]) s[grp[key]] = m[key] }
          for (k = 1; k <= nk; k++) {
              key = order[k]
              p = pp[key] + 0; if (p == 0) p = 1
              sp = (s[grp[key]] > 0 && m[key] > 0) ? sprintf("%.2f", s[grp[key]] / m[key]) : "-"
              printf "xe_tb par %s N=%d ns_tx_med=%s core_ns_tx=%.1f speedup=%s flagged_max=%d wait_ns=%s\n", key, cnt[key], m[key], m[key] * p, sp, mx(key, "flagged"), med(key, "wait_ns")
          }
      }' "$T/pruns"
}
if [ "${1:-kern}" = par ]; then
    par
    exit 0
fi
# ---- node: TigerBeetle's prefetch phase in TL_XE=3's kernel loop (idea 1, in the node) ----
#   sh scripts/engine/xe_tb.sh node        N rounds of the offline builder proposing through
#                                          xe's pipeline with TL_XE=3 (scripts/node-build/bench.sh
#                                          XE_PIPE=1 XE=3 TXG=1, on one core), from a copy of the tree
#                                          whose src-tl/xe/xe_x3.tl scripts/engine/xe_tb_x3.py patches:
#                                          TL_XE3_KB=W puts TigerBeetle's prefetch phase (every W-th
#                                          candidate, the next W whole) in place of the kernel loop's
#                                          own prefetch. Arms per config, interleaved: main (the tree
#                                          as it is), kb0 (the patched tree, TL_XE3_KB unset: the
#                                          patch's own cost), and kbW for each W of KBS. Round 1 also
#                                          imports each arm's chain into the full validator (CHECK=1:
#                                          all_ok) and compares the chains byte for byte. Per arm:
#   xe_tb node cfg=2000:50:20000 arm=kb256 N=3 x3_k_ns=... x3_fill_ns=... x3_emit_ns=... exec_tx_s=... tx_per_s=... chain=same|DIFF all_ok=1
# (medians; x3_k_ns is the kernel loop and the segment's keccak keys per
# hot transaction, x3_fill_ns the records, account and ring fills.) Env:
# NODE_CFGS ("1000:48:4000 2000:50:20000": accounts:per sender:feed, the
# feed being the transactions a block), KBS ("256 4096", and each config's
# feed: the whole block), NB_CPU (4).
node() {
    NODE_CFGS=${NODE_CFGS:-1000:48:4000 2000:50:20000}
    KBS=${KBS:-256 4096}
    NB_CPU=${NB_CPU:-4}
    mkdir -p "$T/tree" "$T/w"
    tar --exclude=.git -cf - . | (cd "$T/tree" && tar xf -)
    python3 scripts/engine/xe_tb_x3.py "$T/tree/src-tl/xe/xe_x3.tl" || { echo "xe_tb node: the patch FAILED"; exit 1; }
    echo "xe_tb node head=$(git rev-parse --short HEAD 2>/dev/null || echo unknown) host=$(hostname) cpu=$NB_CPU governor=$(cat /sys/devices/system/cpu/cpu$NB_CPU/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
    nrun() { # nrun CFG ARM CHECK: one builder run, its RESULT lines
        c=$1; arm=$2; ck=$3
        set -- $(echo "$c" | tr ':' ' ')
        d=$T/tree; kb=
        case $arm in main) d=. ;; kb0) ;; kb*) kb=${arm#kb} ;; esac
        (cd "$d" && env W="$T/w" ACCOUNTS="$1" PER="$2" FEED="$3" TXG=1 VALID=25 XE_PIPE=1 XE=3 TASKSET="$NB_CPU" CHECK="$ck" \
            ${kb:+TL_XE3_KB=$kb} sh scripts/node-build/bench.sh 2>&1) | grep '^RESULT'
        [ "$ck" = 1 ] && cp "$T/w/chain" "$T/chain.$c.$arm"
        return 0
    }
    for c in $NODE_CFGS; do
        f=$(echo "$c" | cut -d: -f3)
        arms="main kb0"
        for k in $KBS $f; do arms="$arms kb$k"; done
        echo "$c $(echo $arms | tr ' ' '\n' | awk '!s[$0]++' | tr '\n' ' ')"
    done > "$T/nconfigs"
    i=1
    while [ "$i" -le "$N" ]; do
        ck=0
        [ "$i" = 1 ] && ck=1
        while read -r c arms; do
            for arm in $arms; do
                nrun "$c" "$arm" "$ck" | while read -r line; do
                    echo "round=$i cfg=$c arm=$arm $line"
                    echo "cfg=$c arm=$arm $line" >> "$T/nruns"
                done
            done
        done < "$T/nconfigs"
        i=$((i + 1))
    done
    while read -r c arms; do
        for arm in $arms; do
            same=same
            cmp -s "$T/chain.$c.main" "$T/chain.$c.$arm" || same=DIFF
            echo "cfg=$c arm=$arm chain=$same" >> "$T/nchains"
        done
    done < "$T/nconfigs"
    awk '
      function med(key, name,   n, i, j, t, b) {
          n = cnt[key]
          for (i = 1; i <= n; i++) b[i] = v[key, name, i]
          for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (b[j] + 0 < b[i] + 0) { t = b[i]; b[i] = b[j]; b[j] = t }
          return b[int((n + 1) / 2)]
      }
      FILENAME ~ /nchains$/ { split($1, a, "="); split($2, b, "="); split($3, x, "="); ch[a[2] " " b[2]] = x[2]; next }
      {
          delete f
          for (i = 1; i <= NF; i++) { split($i, kv, "="); f[kv[1]] = kv[2] }
          key = f["cfg"] " " f["arm"]
          if ($3 == "RESULT" && $4 == "check") { ok[key] = f["all_ok"]; next }
          if ($3 != "RESULT" || $4 !~ /^blocks=/) next
          if (!(key in cnt)) order[++nk] = key
          cnt[key]++
          split("x3_k_ns x3_fill_ns x3_emit_ns x3_prep_ns exec_tx_s tx_per_s x3_hot", names, " ")
          for (k in names) v[key, names[k], cnt[key]] = f[names[k]]
      }
      END {
          for (k = 1; k <= nk; k++) {
              key = order[k]; split(key, kk, " ")
              printf "xe_tb node cfg=%s arm=%s N=%d x3_k_ns=%s x3_fill_ns=%s x3_emit_ns=%s x3_prep_ns=%s exec_tx_s=%s tx_per_s=%s x3_hot=%s chain=%s all_ok=%s\n", kk[1], kk[2], cnt[key], med(key, "x3_k_ns"), med(key, "x3_fill_ns"), med(key, "x3_emit_ns"), med(key, "x3_prep_ns"), med(key, "exec_tx_s"), med(key, "tx_per_s"), med(key, "x3_hot"), ch[key], ok[key]
          }
      }' "$T/nchains" "$T/nruns"
}
if [ "${1:-kern}" = node ]; then
    node
    exit 0
fi
# ---- tb: TigerBeetle's own benchmark on the same box (the 1M/s claim, measured) ----
#   sh scripts/engine/xe_tb.sh tb          N rounds of tigerbeetle benchmark (the latest release,
#                                          downloaded into TB_DIR) against a one-replica cluster
#                                          started on its own with the replica pinned to TB_CPU (one
#                                          core: TigerBeetle executes on one thread) and the load
#                                          generator on TB_LOAD_CPUS, a fresh data file each run
#                                          (TB_DATA, Direct IO). Each config runs twice a round: the
#                                          transfers, and the same with one transfer, so the replica's
#                                          CPU time for the transfers alone is the difference:
#   xe_tb tb accounts=1000000 txs=10000000 N=3 load_tx_s=... p50_ms=... p99_ms=... replica_us_tx=... replica_busy=...
# (medians; load_tx_s is the benchmark's "load accepted", replica_us_tx
# the replica's user + system CPU per transfer, replica_busy that CPU over
# the transfers' wall time.) Env: TB_ACCTS ("10000 1000000 10000000"),
# TB_TXS (10000000), TB_CPU (4), TB_LOAD_CPUS (8-15), TB_DIR
# ($HOME/.cache/xe-tb-tigerbeetle), TB_DATA (TB_DIR), TB_PORT (3301).
tbm() {
    TB_ACCTS=${TB_ACCTS:-10000 1000000 10000000}
    TB_TXS=${TB_TXS:-10000000}
    TB_CPU=${TB_CPU:-4}
    TB_LOAD_CPUS=${TB_LOAD_CPUS:-8-15}
    TB_DIR=${TB_DIR:-$HOME/.cache/xe-tb-tigerbeetle}
    TB_DATA=${TB_DATA:-$TB_DIR}
    TB_PORT=${TB_PORT:-3301}
    mkdir -p "$TB_DIR" "$TB_DATA"
    tbx=$TB_DIR/tigerbeetle
    if [ ! -x "$tbx" ]; then
        curl -fsSL -o "$TB_DIR/tb.zip" https://github.com/tigerbeetle/tigerbeetle/releases/latest/download/tigerbeetle-x86_64-linux.zip &&
            python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$TB_DIR/tb.zip" "$TB_DIR" && chmod +x "$tbx" ||
            { echo "xe_tb tb: no TigerBeetle binary"; exit 1; }
    fi
    hz=$(getconf CLK_TCK)
    echo "xe_tb tb version=\"$("$tbx" version | head -1)\" host=$(hostname) replica_cpu=$TB_CPU load_cpus=$TB_LOAD_CPUS governor=$(cat /sys/devices/system/cpu/cpu$TB_CPU/cpufreq/scaling_governor 2>/dev/null || echo unknown) txs=$TB_TXS"
    one() { # one ACCOUNTS TRANSFERS: a fresh cluster, one benchmark; prints "load p50 p99 cpu_ticks wall_s"
        f=$TB_DATA/xe_tb_0_0.tigerbeetle
        rm -f "$f"
        "$tbx" format --cluster=0 --replica=0 --replica-count=1 "$f" > "$T/tbf.log" 2>&1 || { echo "0 0 0 0 0"; return; }
        # the account cache: twice the accounts' 128 bytes, at least the default 128 MiB
        ca=$(( $1 * 256 / 1048576 + 1 ))
        [ "$ca" -lt 128 ] && ca=128
        taskset -c "$TB_CPU" "$tbx" start --addresses="$TB_PORT" --experimental --cache-accounts="${ca}MiB" "$f" > "$T/tbs.log" 2>&1 &
        pid=$!
        k=0
        while ! grep -q 'listening\|started' "$T/tbs.log" 2>/dev/null && [ $k -lt 50 ]; do sleep 0.2; k=$((k + 1)); done
        c0=$(awk '{ print $14 + $15 }' "/proc/$pid/stat")
        w0=$(date +%s.%N)
        taskset -c "$TB_LOAD_CPUS" "$tbx" benchmark --addresses="$TB_PORT" --account-count="$1" --transfer-count="$2" --query-count=0 > "$T/tbb.log" 2>&1
        c1=$(awk '{ print $14 + $15 }' "/proc/$pid/stat")
        w1=$(date +%s.%N)
        kill "$pid"; wait "$pid" 2> /dev/null
        rm -f "$f"
        l=$(sed -n 's/^load accepted = \([0-9]*\) tx\/s.*/\1/p' "$T/tbb.log" | head -1)
        p50=$(sed -n 's/^batch latency p50 *= \([0-9]*\) ms.*/\1/p' "$T/tbb.log" | head -1)
        p99=$(sed -n 's/^batch latency p99 *= \([0-9]*\) ms.*/\1/p' "$T/tbb.log" | head -1)
        echo "${l:-0} ${p50:-0} ${p99:-0} $((c1 - c0)) $(echo "$w1 $w0" | awk '{ printf "%.3f", $1 - $2 }')"
    }
    i=1
    while [ "$i" -le "$N" ]; do
        for a in $TB_ACCTS; do
            set -- $(one "$a" "$TB_TXS")
            full="$*"
            set -- $(one "$a" 1)
            base="$*"
            echo "round=$i accounts=$a full=\"$full\" one=\"$base\"" | tee -a "$T/truns"
        done
        i=$((i + 1))
    done
    awk -v hz="$hz" -v txs="$TB_TXS" '
      function med(key, name,   n, i, j, t, b) {
          n = cnt[key]
          for (i = 1; i <= n; i++) b[i] = v[key, name, i]
          for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (b[j] + 0 < b[i] + 0) { t = b[i]; b[i] = b[j]; b[j] = t }
          return b[int((n + 1) / 2)]
      }
      {
          split($2, a, "="); key = a[2]
          s = $0; sub(/.*full="/, "", s); sub(/".*/, "", s); split(s, F, " ")
          s = $0; sub(/.*one="/, "", s); sub(/".*/, "", s); split(s, O, " ")
          if (!(key in cnt)) order[++nk] = key
          cnt[key]++; c = cnt[key]
          v[key, "load", c] = F[1]; v[key, "p50", c] = F[2]; v[key, "p99", c] = F[3]
          cpu = (F[4] - O[4]) / hz
          v[key, "us", c] = cpu * 1e6 / txs
          xfer_s = (F[1] > 0) ? txs / F[1] : 0
          v[key, "busy", c] = (xfer_s > 0) ? cpu / xfer_s : 0
      }
      END {
          for (k = 1; k <= nk; k++) {
              key = order[k]
              printf "xe_tb tb accounts=%s txs=%d N=%d load_tx_s=%s p50_ms=%s p99_ms=%s replica_us_tx=%.3f replica_busy=%.2f\n", key, txs, cnt[key], med(key, "load"), med(key, "p50"), med(key, "p99"), med(key, "us"), med(key, "busy")
          }
      }' "$T/truns"
}
if [ "${1:-kern}" = tb ]; then
    tbm
    exit 0
fi
[ "$big" = 0 ] || "$T/xkb24" 1 | grep -q 'fail=0 pass=1' || { echo "xe_tb: xe_kern check (2^24 layout) FAILED"; exit 1; }
if [ "$HUGE" = 1 ]; then
    need=${HUGEPAGES:-180}
    [ "$big" = 1 ] && need=${HUGEPAGES:-700}
    free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo)
    free=${free:-0}
    if [ "$free" -lt "$need" ]; then
        old=$(cat /proc/sys/vm/nr_hugepages 2>/dev/null || echo 0)
        if sudo -n sysctl -q -w vm.nr_hugepages=$((old + need - free)) > /dev/null 2>&1; then
            restore=$old
        fi
    fi
fi
ghz=
if cc -O2 -march=native -pthread scripts/engine/memlat.c -o "$T/memlat" 2>/dev/null; then
    ghz=$(taskset -c "$CPU" "$T/memlat" freq 1 1 2>&1 | sed -n 's/.*ghz_mean=\([0-9.]*\).*/\1/p' | head -1)
fi
head=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
echo "xe_tb head=$head host=$(hostname) cpu=\"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')\" pin=$CPU governor=$(cat /sys/devices/system/cpu/cpu$CPU/cpufreq/scaling_governor 2>/dev/null || echo unknown) ghz=${ghz:-unknown} hugepages_free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo) txs=$TXS"
for a in $ACCTS; do
    for c in $ALGOS; do echo "$a $c"; done
done | tr ':' ' ' > "$T/configs"
run() { # run ACCOUNTS ALGO PF WIN
    l=21
    [ "$1" -ge 2097150 ] && l=24
    taskset -c "$CPU" "$T/xkb$l" 0 "$TXS" "$1" "$3" 7 "$HUGE" 1 1 1 0 "$2" "$4" | sed "s/\$/ layout=$l/"
}
read -r a0 g0 p0 w0 < "$T/configs"
run "$a0" "$g0" "$p0" "$w0" > /dev/null
i=1
while [ "$i" -le "$N" ]; do
    while read -r a g p w; do
        run "$a" "$g" "$p" "$w" | while read -r line; do
            echo "round=$i $line"
            echo "$line" >> "$T/runs"
        done
    done < "$T/configs"
    i=$((i + 1))
done
awk '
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
      key = "accounts=" f["accounts"] " layout=" f["layout"] " algo=" f["algo"] " pf=" f["pf"] " win=" f["win"]
      if (!(key in cnt)) { order[++nk] = key; acc[key] = f["accounts"]; base[key] = (f["algo"] == 0 && f["pf"] == 8) }
      cnt[key]++
      v[key, cnt[key]] = f["ns_tx"]
      # every config runs the same transactions: the same outcomes
      o = f["ok"] "/" f["revert"] "/" f["slow"] "/" f["inv"]
      if (!(f["accounts"] in out)) out[f["accounts"]] = o
      else if (out[f["accounts"]] != o) diff[f["accounts"]] = 1
  }
  END {
      for (k = 1; k <= nk; k++) { key = order[k]; m[key] = med(key); if (base[key]) b8[acc[key]] = m[key] }
      for (k = 1; k <= nk; k++) {
          key = order[k]
          r = (b8[acc[key]] > 0) ? sprintf("%.3f", m[key] / b8[acc[key]]) : "-"
          printf "xe_tb summary %s N=%d ns_tx_med=%s range=%s-%s vs_pf8=%s\n", key, cnt[key], m[key], lo[key], hi[key], r
      }
      for (a in out) printf "xe_tb outcomes accounts=%s ok/revert/slow/inv=%s %s\n", a, out[a], (a in diff) ? "DIFF" : "same in every config"
  }' "$T/runs"
if [ "$ICOUNT" = 1 ]; then
    cc -O2 -w -o "$T/icount" scripts/engine/xe_cg/icount.c || { echo "xe_tb: icount build FAILED"; exit 1; }
    ins() { "$T/icount" "$@" 2>&1 >/dev/null | sed -n 's/.*instructions_u=\([0-9]*\).*/\1/p'; }
    for c in $ALGOS; do
        set -- $(echo "$c" | tr ':' ' ')
        i1=$(ins "$T/xkb21" 0 1048576 "$ICOUNT_ACCTS" "$2" 7 0 1 1 1 0 "$1" "$3")
        i2=$(ins "$T/xkb21" 0 2097152 "$ICOUNT_ACCTS" "$2" 7 0 1 1 1 0 "$1" "$3")
        echo "xe_tb icount accounts=$ICOUNT_ACCTS algo=$1 pf=$2 win=$3 ins_tx=$(echo "$i2 $i1" | awk '{ printf "%.1f", ($1 - $2) / 1048576 }')"
    done
fi
