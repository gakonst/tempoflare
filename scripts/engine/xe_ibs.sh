#!/bin/sh
# Where the xe kernel's time goes: Zen IBS op sampling of xe_kern's bench
# (src-tl/xe/drivers/xe_kernbench.tl, the binary scripts/engine/xe_cg.sh
# builds), per function and per instruction, with each sampled load's
# latency and where it was served from (L1, L2, L3, DRAM), plus the
# mispredicted branches and the frontend/backend split from counters.
#
#   sh scripts/engine/xe_ibs.sh [OUT]      (from the repository root; on an
#                                           AMD Zen box with IBS and root)
#
# For each account count (ACCTS) and parts mask (PARTS) it runs the bench
# pinned to CPU once under perf record -e ibs_op//, once under perf stat,
# and once sampling ex_ret_brn_misp, and writes OUT/<accts>-<parts>.txt:
# the top functions by op samples (each sample is one retired op picked
# every PERIOD ops, so samples track ops, and their tag-to-retire cycles
# track time), the top TOP instructions by summed tag-to-retire cycles with
# their disassembly, load count, mean load latency and data source mix, and
# the top mispredicting branches. tl0c's ELF has no symbol table: functions
# come from tlc build0 syms, instructions from objdump of the raw text.
# For each account count with parts 7 and 0 in PARTS it also writes
# OUT/diff-<accts>.txt (scripts/engine/xe_ibs/diff.py): the kernel alone,
# parts=7 minus parts=0, per tx.
# perf stat as a user needs perf_event_paranoid at most 2 (some images set
# 4): echo -1 | sudo tee /proc/sys/kernel/perf_event_paranoid
# env: TL0C (default seed/tlc), ACCTS ("20000 1000000"), PARTS ("7 0"), NT
#      (transactions, 1000000), PF (prefetch distance, 8), PERIOD (IBS op
#      period, 100000), CPU (2), TOP (40), PERF (perf binary, default perf),
#      HUGE (1: 2 MiB pages as xe_kern.sh and layout-ab.sh run the bench,
#      reserving HUGEPAGES (180) with sudo -n when fewer are free; 0: 4 KiB
#      pages, whose TLB misses and L2 hits the timed runs don't have)
set -eu
cd "$(dirname "$0")/../.."
OUT=${1:-target/xe_ibs}
mkdir -p "$OUT"
TL0C=${TL0C:-seed/tlc}
ACCTS=${ACCTS:-"20000 1000000"}
PARTS=${PARTS:-"7 0"}
NT=${NT:-1000000}
PF=${PF:-8}
PERIOD=${PERIOD:-100000}
CPU=${CPU:-2}
TOP=${TOP:-40}
PERF=${PERF:-perf}
HUGE=${HUGE:-1}
if [ "$HUGE" = 1 ]; then
  need=${HUGEPAGES:-180}
  free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo)
  free=${free:-0}
  if [ "$free" -lt "$need" ]; then
    old=$(cat /proc/sys/vm/nr_hugepages 2>/dev/null || echo 0)
    sudo -n sysctl -q -w vm.nr_hugepages=$((old + need - free)) > /dev/null 2>&1 || true
  fi
fi
K="src-tl/rt.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_rec.tl src-tl/xe/xe_kern.tl src-tl/xe/drivers/xe_kernbench.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl"
TL0C=$TL0C sh scripts/build0.sh -o "$OUT/xkb" $K
for f in $K; do cat "$f"; printf '\n\034'; done | "$TL0C" build0 syms | sort > "$OUT/xkb.syms"
objdump -D -b binary -m i386:x86-64 --adjust-vma=0x400000 "$OUT/xkb" > "$OUT/xkb.dis"
EV=cycles:u,instructions:u,de_no_dispatch_per_slot.no_ops_from_frontend,de_no_dispatch_per_slot.backend_stalls,ex_ret_brn_misp,ls_dmnd_fills_from_sys.all
for A in $ACCTS; do
  for P in $PARTS; do
    tag=$A-$P
    run="$OUT/xkb 0 $NT $A $PF $P $HUGE 1 1"
    taskset -c "$CPU" $PERF stat -x, -e "$EV" $run 2> "$OUT/$tag.stat" > /dev/null
    sudo -n taskset -c "$CPU" $PERF record -q -e ibs_op/cnt_ctl=1/ -c "$PERIOD" -d -W -o "$OUT/$tag.ibs.data" -- $run > /dev/null 2>&1
    sudo -n $PERF script -i "$OUT/$tag.ibs.data" -F ip,weight,data_src 2> /dev/null > "$OUT/$tag.ibs.txt" || true
    taskset -c "$CPU" $PERF record -q -e ex_ret_brn_misp:u -c 2000 -o "$OUT/$tag.misp.data" -- $run > /dev/null 2>&1
    $PERF script -i "$OUT/$tag.misp.data" -F ip 2> /dev/null > "$OUT/$tag.misp.txt" || true
    python3 -I scripts/engine/xe_ibs/agg.py "$OUT/xkb.syms" "$OUT/xkb.dis" "$OUT/$tag.ibs.txt" "$OUT/$tag.misp.txt" "$OUT/$tag.stat" "$NT" "$TOP" > "$OUT/$tag.txt"
    echo "xe_ibs accts=$A parts=$P: $OUT/$tag.txt"
  done
  if [ -f "$OUT/$A-7.stat" ] && [ -f "$OUT/$A-0.stat" ]; then
    PERIOD=$PERIOD python3 -I scripts/engine/xe_ibs/diff.py "$OUT/xkb.syms" "$OUT/$A-7.stat" "$OUT/$A-7.ibs.txt" "$OUT/$A-0.stat" "$OUT/$A-0.ibs.txt" "$NT" > "$OUT/diff-$A.txt"
    echo "xe_ibs accts=$A kernel only (7 minus 0): $OUT/diff-$A.txt"
  fi
done
