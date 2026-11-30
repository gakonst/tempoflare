#!/bin/bash
# pm10_plan.sh: task 2 after task 1: bloat10gf, public-mix, Rust vs disk3, 24G CPUS=0-7, N=3 rotating; then Rust replays of bloat10gf chains
while ! grep -q PMPLAN_DONE /home/ubuntu/plan.log; do sleep 10; done
echo "start $(date -u +%T)"
cd /home/ubuntu/tl; export SD=/data/storage
env DS=bloat10gf SIZE_MIB=10240 BLOAT_BALANCE=16777215 sh scripts/storage/stage100.sh data && echo DATA10_DONE
( export CPUS=0-7 MEM_CAP=24G COLD=1 TL_FRONT_DISK3=$SD/bundle/disk3-main
  (GROUP=imp10-reth AXES=import DS=bloat10gf sh scripts/storage/stage100.sh import reth > $SD/results/imp10-reth.log 2>&1) &
  (GROUP=imp10-d3 AXES=import DS=bloat10gf sh scripts/storage/stage100.sh import tempolang@disk3 > $SD/results/imp10-d3.log 2>&1) &
  wait ); echo "IMPORTS10_DONE $(date -u +%T)"
bash scripts/engine/xe_box.sh gate > $SD/results/gate-before-pm10.txt 2>&1
DS=bloat10gf TPS=40000 DURATION=60 bash /home/ubuntu/pm_runs.sh pm10 3 reth:24G disk3:24G
touch /home/ubuntu/ALL_LOADS_DONE
mkdir -p /home/ubuntu/chains10
for t in $(sed -n 's/^[^ ]* \(pm10-[^ ]*disk3[^ ]*\) done in .*/\1/p' $SD/results/vf_runs.log); do mkdir -p /home/ubuntu/chains10/$t; ln -sf $SD/results/$t.store /home/ubuntu/chains10/$t/$t.store; cp $SD/bloat10gf/node-devnet/genesis.json /home/ubuntu/chains10/$t/; done
sha256sum $SD/bloat10gf/node-devnet/genesis.json /home/ubuntu/chains10/*/genesis.json > $SD/results/genesis10.sha
RR_CPUS=0-47 bash /home/ubuntu/rr_chains.sh bloat10gf 6 $(ls -d /home/ubuntu/chains10/*)
echo PM10_DONE
