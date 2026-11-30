#!/bin/bash
# pm_setup.sh DS SIZE_MIB: prepare a fresh m4-metal-large box (as root): governor, lo NOTRACK, stage100 prep + data, imports for reth/mem/disk3, gate
set -x
DS=$1; SZ=$2
cd /home/ubuntu/tl
export SD=/data/storage
for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > "$g"; done
iptables -t raw -C PREROUTING -i lo -j NOTRACK 2> /dev/null || iptables -t raw -I PREROUTING -i lo -j NOTRACK
iptables -t raw -C OUTPUT -o lo -j NOTRACK 2> /dev/null || iptables -t raw -I OUTPUT -o lo -j NOTRACK
ph=/root/xe_box_placeholder; printf '#!/bin/sh\nexit 0\n' > $ph; chmod +x $ph
env DS=$DS SIZE_MIB=$SZ BLOAT_BALANCE=16777215 TL_FRONT_DISK3=$ph BIN_FROM=/home/ubuntu/bin sh scripts/storage/stage100.sh prep && echo PREP_DONE
mkdir -p $SD/bundle $SD/results; cp /home/ubuntu/bundles/* $SD/bundle/
env DS=$DS SIZE_MIB=$SZ BLOAT_BALANCE=16777215 sh scripts/storage/stage100.sh data && echo DATA_DONE
export CPUS=0-7 MEM_CAP=24G COLD=1 TL_FRONT_MEM=$SD/bundle/full-main TL_FRONT_DISK3=$SD/bundle/disk3-main
(GROUP=imp-reth AXES=import DS=$DS sh scripts/storage/stage100.sh import reth > $SD/results/imp-reth.log 2>&1) &
(GROUP=imp-mem AXES=import DS=$DS sh scripts/storage/stage100.sh import tempolang@mem > $SD/results/imp-mem.log 2>&1) &
(GROUP=imp-d3 AXES=import DS=$DS sh scripts/storage/stage100.sh import tempolang@disk3 > $SD/results/imp-d3.log 2>&1) &
wait; echo IMPORTS_DONE
bash scripts/engine/xe_box.sh gate > $SD/results/gate-before.txt 2>&1; cat $SD/results/gate-before.txt
sha256sum $SD/$DS/genesis.json $SD/$DS/node-devnet/genesis.json > $SD/results/genesis.sha
echo SETUP_DONE
