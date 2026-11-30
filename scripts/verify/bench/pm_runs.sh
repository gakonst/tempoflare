#!/bin/bash
# pm_runs.sh PREFIX N ARM...: public-mix rounds (matched offered TPS, one txgen pipeline, --max-pending 0, cold phase), arm order rotated each round
export PRESET=public-mix PHASES=cold TXGEN_PIPES=1 TPS=${TPS:-10000} DURATION=${DURATION:-60} TXGEN_CPUS=8-15,32-39 DS=${DS:-bloat1gf}
bash /home/ubuntu/rounds.sh "$@"
bash /home/ubuntu/tl/scripts/engine/xe_box.sh gate > /data/storage/results/gate-after-$1.txt 2>&1
echo PMRUNS_DONE $1
