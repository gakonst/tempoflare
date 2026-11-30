#!/bin/sh
# Microbenchmark of store/uring.tl (docs/REAL_STATE.md, "io_uring batched
# page reads"): random 4 KiB-aligned reads of FILE (read-only; use a file
# several times larger than CAP) by pread one at a time, and through the
# ring at QD 1, 16, 64 and 256 from one process, interleaved and rotated
# over N rounds. Each arm: page cache dropped (sudo drop_caches, and
# fadvise DONTNEED of FILE), then a fresh cgroup with memory.max = CAP
# under SB_CG_ROOT (a delegated cgroup v2 with memory and io), taskset
# CPUS. Prints one line per arm: the 1-minute load average, the device
# bytes the cgroup read (io.stat rbytes) and uring_test's line.
# usage: scripts/storage/uring_bench.sh FILE
# env: N (3), ITEMS (400000 per arm), CAP (2147483648), CPUS (0-7), ADV (1:
# POSIX_FADV_RANDOM on FILE first), SB_CG_ROOT, UT (a built uring_test).
# Run heavy work one at a time: flock ~/rsb/heavy.lock on dev-georgios.
set -u
cd "$(dirname "$0")/../.."
F=${1:?usage: scripts/storage/uring_bench.sh FILE}
N=${N:-3}
ITEMS=${ITEMS:-400000}
CAP=${CAP:-2147483648}
CPUS=${CPUS:-0-7}
ADV=${ADV:-0}
CGR=${SB_CG_ROOT:-/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/app.slice}
B=${UT:-}
if [ -z "$B" ]; then
    B=${TMPDIR:-/tmp}/uring_test.$$
    tests/store/tlc build0 src-tl/rt.tl src-tl/store/uring.tl src-tl/store/drivers/uring_test.tl -o "$B" > /dev/null || exit 1
fi
echo "file=$F size=$(stat -c %s "$F") items=$ITEMS cap=$CAP cpus=$CPUS n=$N fadv_random=$ADV kernel=$(uname -r)"
arms="p1 r1 r16 r64 r256"
round=1
while [ $round -le $N ]; do
    set -- $arms
    k=1; while [ $k -lt $round ]; do a=$1; shift; set -- "$@" $a; k=$((k + 1)); done
    for a in "$@"; do
        case $a in p1) mode=0; qd=1;; r*) mode=1; qd=${a#r};; esac
        sync; echo 3 | sudo -n tee /proc/sys/vm/drop_caches > /dev/null || echo "uring_bench: cannot drop the page cache" >&2
        "$B" 6 "$F" > /dev/null
        cg=$CGR/uring-bench.$$.$round.$a
        mkdir "$cg" || exit 1
        echo "$CAP" > "$cg/memory.max"; echo 0 > "$cg/memory.swap.max" 2> /dev/null || :
        load=$(cut -d' ' -f1-3 /proc/loadavg)
        out=$(sh -c 'echo $$ > "$0/cgroup.procs"; exec taskset -c "$1" "$2" 4 "$3" "$4" "$5" "$6" "$7" "$8"' "$cg" "$CPUS" "$B" "$F" "$ITEMS" "$qd" "$mode" $((round * 1000 + 7)) "$ADV")
        rb=$(tr ' ' '\n' < "$cg/io.stat" | awk -F= '$1 == "rbytes" { s += $2 } END { print s + 0 }')
        peak=$(cat "$cg/memory.peak" 2> /dev/null || echo -)
        echo "round=$round arm=$a load='$load' dev_rbytes=$rb mem_peak=$peak $out"
        rmdir "$cg" 2> /dev/null || :
    done
    round=$((round + 1))
done
[ -n "${UT:-}" ] || rm -f "$B"
