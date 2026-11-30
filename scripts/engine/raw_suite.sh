#!/usr/bin/env bash
# raw_suite.sh: where the per-IO CPU goes. 4 KiB random reads, read-only, on
# the layers under the /data file, restricted to LBAs the 64 GiB fio file
# occupies (a fresh array's unwritten LBAs read back in ~12 us without NAND
# access, which made an earlier run's latencies meaningless):
#   md127 (RAID0, no ext4)             offset MD_OFF, size MD_SIZE
#   /dev/nvme1n1 (one member, no md)   offset NV_OFF, size NV_SIZE (plain, and
#                                      with registered files + buffers)
#   /dev/ng1n1 (NVMe passthrough, io_uring_cmd, no block layer)
#   /data/fio.dat with registered files + buffers
# Defaults from filefrag -v /data/fio.dat on the box (md 136 MiB .. ~69 GiB;
# mdadm data offset 129 MiB per member). N rounds, 10 s each, CPUS 0-7.
#   sudo scripts/engine/raw_suite.sh OUT
set -u
O=${1:?OUT}; N=${N:-3}; RT=${RT:-10}; CPUS=${CPUS:-0-7}
MD_OFF=${MD_OFF:-136M}; MD_SIZE=${MD_SIZE:-68G}; NV_OFF=${NV_OFF:-256M}; NV_SIZE=${NV_SIZE:-34G}
mkdir -p "$O"
c="--rw=randread --bs=4k --direct=1 --time_based --runtime=$RT --ramp_time=2 --randrepeat=0 --norandommap --cpus_allowed=$CPUS --cpus_allowed_policy=split --group_reporting --output-format=json --readonly"
md="--filename=/dev/md127 --offset=$MD_OFF --size=$MD_SIZE"
nv="--filename=/dev/nvme1n1 --offset=$NV_OFF --size=$NV_SIZE"
ng="--filename=/dev/ng1n1 --ioengine=io_uring_cmd --cmd_type=nvme --offset=$NV_OFF --size=$NV_SIZE"
for r in $(seq 1 $N); do
  for q in 1 64; do fio --name=md_qd${q}_j1 $md --ioengine=io_uring --iodepth=$q --numjobs=1 $c --output="$O/md_qd${q}_j1.r$r.json"; done
  for q in 1 64; do fio --name=nvme_qd${q}_j1 $nv --ioengine=io_uring --iodepth=$q --numjobs=1 $c --output="$O/nvme_qd${q}_j1.r$r.json"; done
  fio --name=nvme_fixed_qd64_j1 $nv --ioengine=io_uring --fixedbufs --registerfiles --iodepth=64 --numjobs=1 $c --output="$O/nvme_fixed_qd64_j1.r$r.json"
  fio --name=nvme_qd64_j8 $nv --ioengine=io_uring --iodepth=64 --numjobs=8 $c --output="$O/nvme_qd64_j8.r$r.json"
  for q in 1 64; do fio --name=ngcmd_qd${q}_j1 $ng --iodepth=$q --numjobs=1 $c --output="$O/ngcmd_qd${q}_j1.r$r.json"; done
  fio --name=ngcmd_qd64_j8 $ng --iodepth=64 --numjobs=8 $c --output="$O/ngcmd_qd64_j8.r$r.json"
  fio --name=file_fixed_qd64_j1 --filename=/data/fio.dat --size=64G --ioengine=io_uring --fixedbufs --registerfiles --iodepth=64 --numjobs=1 $c --output="$O/file_fixed_qd64_j1.r$r.json"
  echo "raw_suite: round $r done $(date -u +%T)"
done
