#!/usr/bin/env bash
# cache_suite.sh: buffered random 4 KiB reads of a file held in the page
# cache (8 GiB, read twice first; fio --invalidate=0 so fio does not drop it),
# psync and io_uring QD32, 1 and 8 jobs on CPUS 0-7, N rounds. Checks the
# cache holds the file (fincore) before and after.
#   scripts/engine/cache_suite.sh DIR OUT
set -u
D=${1:?DIR}; O=${2:?OUT}; N=${N:-3}; RT=${RT:-10}; CPUS=${CPUS:-0-7}
C=$D/cache.dat; mkdir -p "$O"
[ -f "$C" ] || fio --name=cfill --filename="$C" --size=8G --rw=write --bs=1M --ioengine=psync --output=/dev/null
cat "$C" > /dev/null; cat "$C" > /dev/null
fincore "$C" 2>/dev/null
c="--filename=$C --size=8G --rw=randread --bs=4k --invalidate=0 --randrepeat=0 --norandommap --time_based --runtime=$RT --ramp_time=2 --cpus_allowed=$CPUS --cpus_allowed_policy=split --group_reporting --output-format=json"
for r in $(seq 1 $N); do
  for j in 1 8; do
    fio --name=cache4k_psync_j${j} $c --ioengine=psync --numjobs=$j --output="$O/cache4k_psync_j${j}.r$r.json"
    fio --name=cache4k_uring_qd32_j${j} $c --ioengine=io_uring --iodepth=32 --numjobs=$j --output="$O/cache4k_uring_qd32_j${j}.r$r.json"
  done
done
fincore "$C" 2>/dev/null
