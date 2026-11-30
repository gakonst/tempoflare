#!/bin/bash
# drive.sh <name> <baseline-ref>: dispatch one bench-e2e-multi-region run on the
# test branch with the knobs below, wait for it, download its artifact.
set -u
R=tempoxyz/tempo-multi-region-benchmark; WF=bench-e2e-multi-region.yml; BR=${BR:-tempolang-bench-test}
name=$1; ref=$2
# an override file may rename the item and change its knobs (reorders a running matrix)
if [ -f "$HOME/work/aws/override/$name" ]; then . "$HOME/work/aws/override/$name"; fi
PRESET=${PRESET:-tip20}
OUT=${OUT:-$HOME/work/aws/results/runs}; mkdir -p "$OUT"
TPS=${TPS:-80000}; MCR=${MCR:-4000}; BLOAT=${BLOAT:-10}; ACCOUNTS=${ACCOUNTS:-1000}; DURATION=${DURATION:-90}
VALIDATORS=${VALIDATORS:-4}; REGIONS=${REGIONS:-us-east-1}; HARDFORK=${HARDFORK:-T13}; PAIRS=${PAIRS:-1}
SEND_ARGS=${SEND_ARGS:---max-pending 0 --signing-workers 16}
o=$(gh workflow run "$WF" -R "$R" --ref "$BR" -f cloud=aws -f baseline="$ref" -f feature="$ref" \
  -f baseline-hardfork="$HARDFORK" -f feature-hardfork="$HARDFORK" -f preset="$PRESET" -f duration="$DURATION" \
  -f bloat="$BLOAT" -f validator-count="$VALIDATORS" -f regions="$REGIONS" -f tps="$TPS" -f accounts="$ACCOUNTS" \
  -f max-concurrent-requests="$MCR" -f run-pairs="$PAIRS" -f bench-args="$SEND_ARGS" ${NODE_ARGS:+-f baseline-args="$NODE_ARGS" -f feature-args="$NODE_ARGS"} 2>&1)
id=$(printf '%s' "$o" | grep -o 'actions/runs/[0-9]*' | head -1 | cut -d/ -f3)
[ -n "$id" ] || { echo "drive: $name: no run id in: $o" >&2; exit 1; }
echo "$(date -u +%FT%TZ) $name $id ref=$ref tps=$TPS mcr=$MCR preset=$PRESET br=$BR node_args='${NODE_ARGS:-}' send='$SEND_ARGS' bloat=$BLOAT accounts=$ACCOUNTS" | tee -a "$OUT/runs.txt"
st=; while [ "$st" != completed ]; do sleep 30; st=$(gh run view "$id" -R "$R" --json status -q .status 2>/dev/null || echo unknown); done
c=$(gh run view "$id" -R "$R" --json conclusion -q .conclusion 2>/dev/null || echo unknown)
d="$OUT/$name-$id"; mkdir -p "$d"; echo "$c" > "$d/conclusion"
gh run download "$id" -R "$R" -n tempo-bench-e2e-multi-region-results -D "$d/results" > "$d/download.log" 2>&1 || echo "download failed" >> "$d/download.log"
gh run view "$id" -R "$R" --log > "$d/run.log" 2>&1 || :
echo "$(date -u +%FT%TZ) $name $id $c" | tee -a "$OUT/runs.txt"
