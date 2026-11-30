#!/usr/bin/env bash
# fio_suite.sh: NVMe and page-cache microbenchmarks for the engine cost model
# (~/engine/microbench.md). Every job is fio with JSON output, one file per
# job and round, so scripts/engine/fio_summary.py can report median and
# min-max over rounds.
#   scripts/engine/fio_suite.sh DIR OUT [GROUPS]
# DIR: a directory on the data NVMe (the test file DIR/fio.dat, SIZE big);
# OUT: where the JSON goes. GROUPS (default all): rand4k rand16k seqw wal mixed
# cache. env: N (rounds, 3), SIZE (64G), RT (seconds per job, 10), RAMP (2),
# CPUS (fio's CPU list, 0-7: the node's CPUs on the scoreboard).
# Each random-read job: ioengine=io_uring, direct=1, randrepeat=0,
# norandommap, iodepth QD per job, numjobs J (in flight = QD x J), all jobs
# over the same file, group_reporting. Page cache dropped before each round.
set -euo pipefail
D=${1:?DIR}; O=${2:?OUT}; G=${3:-rand4k rand16k seqw wal mixed cache}
N=${N:-3}; SIZE=${SIZE:-64G}; RT=${RT:-10}; RAMP=${RAMP:-2}; CPUS=${CPUS:-0-7}
F=$D/fio.dat
mkdir -p "$O"
if [ ! -f "$F" ] || [ "$(stat -c %s "$F")" -lt "$(numfmt --from=iec "$SIZE")" ]; then
  echo "fio_suite: writing $F ($SIZE)"
  fio --name=fill --filename="$F" --size="$SIZE" --rw=write --bs=1M --iodepth=32 --ioengine=io_uring --direct=1 --output-format=json --output="$O/fill.json" > /dev/null
fi
common="--filename=$F --size=$SIZE --time_based --runtime=$RT --ramp_time=$RAMP --cpus_allowed=$CPUS --cpus_allowed_policy=split --group_reporting --output-format=json"
drop() { sync; echo 3 | sudo tee /proc/sys/vm/drop_caches > /dev/null; }
run() { # name args...
  local n=$1; shift
  fio --name="$n" $common "$@" --output="$O/$n.r$r.json" > /dev/null
}
for r in $(seq 1 "$N"); do
  drop
  for g in $G; do case $g in
  rand4k)
    for j in 1 4 8; do for q in 1 8 32 64 128 256; do
      run "rand4k_qd${q}_j${j}" --rw=randread --bs=4k --ioengine=io_uring --direct=1 --iodepth=$q --numjobs=$j --randrepeat=0 --norandommap
    done; done ;;
  rand16k)
    for j in 1 8; do run "rand16k_qd64_j${j}" --rw=randread --bs=16k --ioengine=io_uring --direct=1 --iodepth=64 --numjobs=$j --randrepeat=0 --norandommap; done ;;
  seqw)
    for q in 1 32; do run "seqw1m_qd${q}_j1" --rw=write --bs=1M --ioengine=io_uring --direct=1 --iodepth=$q --numjobs=1; done
    run "seqw1m_qd32_j4" --rw=write --bs=1M --ioengine=io_uring --direct=1 --iodepth=32 --numjobs=4 --offset_increment=16G --size=16G ;;
  wal)
    # buffered sequential append + fdatasync after every write (the WAL
    # shape): psync, fresh file each time (extending appends), and an
    # overwrite of a file already written (no size change).
    for bs in 4k 64k; do
      rm -f "$D/wal.dat"
      fio --name="wal_append_${bs}" --filename="$D/wal.dat" --size=4G --rw=write --bs=$bs --ioengine=psync --fdatasync=1 --time_based --runtime=$RT --cpus_allowed=$CPUS --output-format=json --output="$O/wal_append_${bs}.r$r.json" > /dev/null
      fio --name="wal_over_${bs}" --filename="$D/wal.dat" --size=1G --rw=write --bs=$bs --ioengine=psync --fdatasync=1 --time_based --runtime=$RT --cpus_allowed=$CPUS --output-format=json --output="$O/wal_over_${bs}.r$r.json" > /dev/null
      # O_DIRECT + O_DSYNC write (no page cache), for comparison
      fio --name="wal_dsync_direct_${bs}" --filename="$D/wal.dat" --size=1G --rw=write --bs=$bs --ioengine=psync --direct=1 --sync=dsync --time_based --runtime=$RT --cpus_allowed=$CPUS --output-format=json --output="$O/wal_dsync_direct_${bs}.r$r.json" > /dev/null
    done
    rm -f "$D/wal.dat" ;;
  mixed)
    run "mixed7030_qd64_j1" --rw=randrw --rwmixread=70 --bs=4k --ioengine=io_uring --direct=1 --iodepth=64 --numjobs=1 --randrepeat=0 --norandommap
    run "mixed7030_qd64_j8" --rw=randrw --rwmixread=70 --bs=4k --ioengine=io_uring --direct=1 --iodepth=64 --numjobs=8 --randrepeat=0 --norandommap ;;
  cache)
    # buffered random 4K reads from a file fully in the page cache (8 GiB,
    # read once first): the cost of a syscall + copy, no device. invalidate=0:
    # fio's default drops the file's cache at job start (the first box run
    # measured device reads here; scripts/engine/cache_suite.sh is the rerun).
    C=$D/cache.dat
    [ -f "$C" ] || fio --name=cfill --filename="$C" --size=8G --rw=write --bs=1M --ioengine=psync --output-format=json --output=/dev/null > /dev/null
    cat "$C" > /dev/null
    for j in 1 8; do
      fio --name="cache4k_psync_j${j}" --filename="$C" --size=8G --rw=randread --bs=4k --invalidate=0 --ioengine=psync --numjobs=$j --randrepeat=0 --norandommap --time_based --runtime=$RT --ramp_time=$RAMP --cpus_allowed=$CPUS --cpus_allowed_policy=split --group_reporting --output-format=json --output="$O/cache4k_psync_j${j}.r$r.json" > /dev/null
      fio --name="cache4k_uring_qd32_j${j}" --filename="$C" --size=8G --rw=randread --bs=4k --invalidate=0 --ioengine=io_uring --iodepth=32 --numjobs=$j --randrepeat=0 --norandommap --time_based --runtime=$RT --ramp_time=$RAMP --cpus_allowed=$CPUS --cpus_allowed_policy=split --group_reporting --output-format=json --output="$O/cache4k_uring_qd32_j${j}.r$r.json" > /dev/null
    done ;;
  esac; done
  echo "fio_suite: round $r done $(date -u +%T)"
done
