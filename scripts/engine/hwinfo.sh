#!/usr/bin/env bash
# hwinfo.sh: the box's hardware facts for ~/engine/microbench.md.
set -u
echo "== uname"; uname -a
echo "== lscpu"; lscpu
echo "== lscpu caches"; lscpu -C 2>/dev/null
echo "== numa"; numactl -H 2>/dev/null || ls /sys/devices/system/node
echo "== cpufreq"; cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_driver /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq /sys/devices/system/cpu/cpufreq/boost 2>/dev/null
grep MHz /proc/cpuinfo | sort | uniq -c | sort -rn | head -5
echo "== mem"; free -g; grep -i huge /proc/meminfo; cat /sys/kernel/mm/transparent_hugepage/enabled
sudo dmidecode -t memory 2>/dev/null | grep -E '^\s+(Size|Speed|Configured Memory Speed|Type|Part Number):' | sort | uniq -c | head -20
echo "== disks"; lsblk -o NAME,SIZE,TYPE,MODEL,ROTA,MOUNTPOINT,FSTYPE,PHY-SEC,LOG-SEC
sudo nvme list 2>/dev/null
for d in /sys/block/nvme*; do echo "$d sched=$(cat $d/queue/scheduler) nr_requests=$(cat $d/queue/nr_requests) max_hw_kb=$(cat $d/queue/max_hw_sectors_kb) wbc=$(cat $d/queue/write_cache 2>/dev/null)"; done
for c in /dev/nvme[0-9]; do sudo nvme id-ctrl $c 2>/dev/null | grep -E '^(mn|fr|vwc|sqes|cqes|nn|oncs) '; done
echo "== mounts"; df -hT | grep -v tmpfs
echo "== raid"; cat /proc/mdstat 2>/dev/null
