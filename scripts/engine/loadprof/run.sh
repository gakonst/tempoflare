#!/bin/sh
# run.sh TAG DS TPS [PERF] [SEND_ARGS]: one profiled disk3 load on a box set up
# by scripts/storage/stage100.sh prep, data and import (docs/engine/disk3_profile.md):
# psamp.py samples the node's processes for the whole load and, with PERF=1,
# perf records the validator thread 30 s after its RPC answers, 60 s at 499 Hz
# without callchains, on the wall clock (-k realtime) so stages.py lines it up
# with the node log. Run as root from the checkout's root; env as stage100.sh
# (SD, TL_FRONT_DISK3, CPUS, MEM_CAP, TXGEN_PIPES, TXGEN_CPUS, DURATION).
set -u
tag=$1 ds=$2 tps=$3 pf=${4:-0} sa=${5:-}
R=$SD/results; H=$(dirname "$0")
python3 "$H/psamp.py" "$R/$tag" 900 0.01 & sp=$!
if [ "$pf" = 1 ]; then
  ( until m=$(pgrep -o -f sx_validator_full); do sleep 0.5; done
    until curl -s -m 2 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
      http://127.0.0.1:18545 2> /dev/null | grep -q result; do sleep 1; done
    sleep 30; m=$(pgrep -o -f sx_validator_full)
    perf record -q -k realtime -e cpu-clock -F 499 -t "$m" -o "$R/$tag.perf.data" -- sleep 60 > "$R/$tag.perf.log" 2>&1 ) &
fi
DS=$ds TPS=$tps TXGEN_SEND_ARGS="$sa" GROUP=$tag sh scripts/storage/stage100.sh load tempolang@disk3 || echo "run.sh: load $tag failed" >&2
kill $sp 2> /dev/null; wait
