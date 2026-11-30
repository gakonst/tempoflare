#!/bin/bash
# pm_plan.sh: task 1 on this box. public-mix, bloat1gf, TPS=40000 nominal (one txgen pipeline offers ~29.6k), DURATION=60, cold, --max-pending 0
export PRESET=public-mix PHASES=cold TXGEN_PIPES=1 TPS=40000 DURATION=60 TXGEN_CPUS=8-15,32-39 DS=bloat1gf
sha256sum /data/storage/bloat1gf/node-devnet/genesis.json > /data/storage/results/node-genesis.sha.before
RUN_TIMEOUT=480 bash /home/ubuntu/vf_run.sh pmx-r1-xe2 xe2:24G
bash /home/ubuntu/pm_runs.sh pm1 3 reth:24G full:24G disk3:24G
bash /home/ubuntu/pm_runs.sh pmr 3 reth:60G:ref full:60G:ref disk3:60G:ref
sha256sum /data/storage/bloat1gf/node-devnet/genesis.json > /data/storage/results/node-genesis.sha.after
touch /home/ubuntu/LOADS_DONE
echo PMPLAN_DONE
