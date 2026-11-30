#!/bin/sh
# One line naming a run, for docs/ARCHITECTURE.md's Results table (Run):
#   run <id> commit <sha> host <host> cores <n> cpu <model> start <utc>
# The id is RUN_ID when set (give the boxctl job ID there when you know it),
# else BOX_JOB_ID or JOB_ID from the job agent, else GITHUB_RUN_ID on
# Actions, else <host>-<start>. The commit is the checkout's, with -dirty
# when it has local changes, or COMMIT when there is no git checkout.
#   scripts/run-id.sh [file]   prints the line and appends it to file
# The box scripts (scripts/node-replay/box-run.sh, scripts/mixnet/ramp.sh,
# soak.sh, tests/evm/eest.sh) print it first, so their logs carry it.
start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
host=$(hostname 2> /dev/null || cat /etc/hostname 2> /dev/null || echo unknown)
dir=$(cd "$(dirname "$0")/.." && pwd)
sha=$(git -C "$dir" rev-parse --short=10 HEAD 2> /dev/null || echo "${COMMIT:-unknown}")
if git -C "$dir" rev-parse HEAD > /dev/null 2>&1 && [ -n "$(git -C "$dir" status --porcelain --untracked-files=no 2> /dev/null)" ]; then sha=$sha-dirty; fi
id=${RUN_ID:-${BOX_JOB_ID:-${JOB_ID:-${GITHUB_RUN_ID:-$host-$start}}}}
cpu=$(sed -n 's/^model name[[:space:]]*: *//p' /proc/cpuinfo 2> /dev/null | head -n 1 | tr ' ' '_')
line="run $id commit $sha host $host cores $(nproc 2> /dev/null || echo 0) cpu ${cpu:-unknown} start $start"
echo "$line"
if [ -n "${1:-}" ]; then echo "$line" >> "$1"; fi
