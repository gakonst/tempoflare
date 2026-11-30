#!/bin/sh
# Networked tempolang (disk3: IMPL; disk2 is retired, pack.sh refuses it) against Rust tempo on AWS: a 4-validator devnet of each on
# bloat10g state, through tempoxyz/tempo-multi-region-benchmark's
# bench-e2e-multi-region workflow on its test branch tempolang-bench-test
# (never merged there), which builds tempolang:$IMPL@REF with
# STATE_FILES=$IMPL scripts/harness/pack.sh (disk3 since its 82de964), uploads it to the benchmark S3
# bucket and runs it as a prebuilt zempo-interface client. That workflow runs
# one implementation per run (baseline and feature both tempolang, or
# neither), so tempolang and Rust are separate runs, alternated ROUNDS times so a
# drift of the cloud falls on both.
#
# Spends AWS money (the workflow's own role, benchmark-runner in account
# 934822761402): it only prints the gh commands unless GO=1.
#
#   sh scripts/netbench/aws.sh                  # print the plan
#   GO=1 sh scripts/netbench/aws.sh             # dispatch, watch, download
#   SMOKE=1 GO=1 sh scripts/netbench/aws.sh     # one tempolang run only (~$8)
#
# env: IMPL (default disk3: STATE_FILES of the pack; disk2 is retired; xe-d3: xe over
#      disk3, packed STATE_FILES=xe XE_COLD=disk3 and run with its bundle's front
#      defaults, the workflow branch's tempolang:xe-d3@REF), SMOKE (1: one
#      tempolang run, no Rust), TL_REF (default main: the tempolang commit), RUST_REF
#      (default tempo/v1.19.0, docs/REAL_STATE.md's reference), ROUNDS
#      (default 3), VALIDATORS (4), REGIONS (us-east-1), BLOAT (10, GiB),
#      TPS (50000), DURATION (90), ACCOUNTS (1000), MCR (2000: txgen's
#      max-concurrent-requests, spread over the validators; the repository's
#      AGENTS.md asks for at most ~500 per validator), PRESET (tip20),
#      HARDFORK (T13: tempolang runs up to T13, so Rust runs T13 too),
#      PAIRS (1: run-pairs per run), OUT (default results/netbench-<utc>),
#      SEND_ARGS (bench send options through the workflow's bench-args, both arms
#      alike; the test branch routes --max-pending since c27e7b5. Unset, txgen
#      keeps --max-pending 50000, which caps tx/s at 50,000 / inclusion latency:
#      SEND_ARGS="--max-pending 0" measures the nodes, as the bench box does)
#      BR (tempolang-bench-test: the workflow's branch; a branch that also carries the
#      Rust bench tuning of that repository's main runs both arms from one branch),
#      RUST_ARGS (node args for the Rust arm only, e.g. "--consensus.verification-mode
#      deferred --engine.share-execution-cache-with-payload-builder"; unset: none)
# Needs gh logged in with workflow dispatch on that repository; nothing else
# local: the workflow assumes its AWS role through OIDC and fetches a
# tempoxyz/tempolang token through STS.
set -eu
R=tempoxyz/tempo-multi-region-benchmark
WF=bench-e2e-multi-region.yml
BR=${BR:-tempolang-bench-test}
IMPL=${IMPL:-disk3}; SMOKE=${SMOKE:-0}; [ "$SMOKE" != 1 ] || ROUNDS=0; TL_REF=${TL_REF:-main}; RUST_REF=${RUST_REF:-tempo/v1.19.0}; ROUNDS=${ROUNDS:-3}
VALIDATORS=${VALIDATORS:-4}; REGIONS=${REGIONS:-us-east-1}; BLOAT=${BLOAT:-10}; TPS=${TPS:-50000}
DURATION=${DURATION:-90}; ACCOUNTS=${ACCOUNTS:-1000}; MCR=${MCR:-2000}; PRESET=${PRESET:-tip20}
HARDFORK=${HARDFORK:-T13}; PAIRS=${PAIRS:-1}
OUT=${OUT:-results/netbench-$(date -u +%Y%m%dT%H%M%SZ)}
case "$TL_REF" in [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ;; *) TL_REF=$(git rev-parse --verify "origin/$TL_REF^{commit}" 2> /dev/null || echo "$TL_REF") ;; esac
dispatch() { # name ref [node args]
  name=$1; nargs=${3:-}
  set -- gh workflow run "$WF" -R "$R" --ref "$BR" -f cloud=aws -f baseline="$2" -f feature="$2" \
    -f baseline-hardfork="$HARDFORK" -f feature-hardfork="$HARDFORK" -f preset="$PRESET" -f duration="$DURATION" \
    -f bloat="$BLOAT" -f validator-count="$VALIDATORS" -f regions="$REGIONS" -f tps="$TPS" -f accounts="$ACCOUNTS" \
    -f max-concurrent-requests="$MCR" -f run-pairs="$PAIRS" ${SEND_ARGS:+-f bench-args="$SEND_ARGS"} \
    ${nargs:+-f baseline-args="$nargs" -f feature-args="$nargs"}
  if [ "${GO:-0}" != 1 ]; then echo "$*"; return 0; fi
  # the run's own URL from gh's answer: a time window also matches runs others dispatch meanwhile
  t0=$(date -u +%Y-%m-%dT%H:%M:%SZ); o=$("$@" 2>&1) || { echo "$o" >&2; return 1; }
  id=$(printf '%s' "$o" | sed -n 's|.*/actions/runs/\([0-9][0-9]*\).*|\1|p' | head -n 1); i=0
  while [ -z "$id" ] && [ $i -lt 60 ]; do
    sleep 5; i=$((i + 1))
    id=$(gh run list -R "$R" --workflow "$WF" --branch "$BR" --event workflow_dispatch --json databaseId,createdAt \
      -q "[.[] | select(.createdAt >= \"$t0\")] | sort_by(.createdAt) | .[0].databaseId // empty")
  done
  [ -n "$id" ] || { echo "netbench: $name: no run found after dispatch" >&2; return 1; }
  echo "netbench: $name https://github.com/$R/actions/runs/$id" | tee -a "$OUT/runs"
  # poll rather than gh run watch: a watch dies when its token expires mid-run
  st=; while [ "$st" != completed ]; do sleep 30; st=$(gh run view "$id" -R "$R" --json status -q .status 2> /dev/null || echo unknown); done
  c=$(gh run view "$id" -R "$R" --json conclusion -q .conclusion 2> /dev/null || echo unknown)
  echo "$c" > "$OUT/$name.watch"; [ "$c" = success ] || echo "netbench: $name run $id: $c" >&2
  gh run download "$id" -R "$R" -D "$OUT/$name" > /dev/null 2>&1 || :
  gh run view "$id" -R "$R" --log > "$OUT/$name.log" 2>&1 || :
}
mkdir -p "$OUT"
echo "netbench: $IMPL tempolang:$IMPL@$TL_REF vs Rust $RUST_REF, $VALIDATORS validators in $REGIONS, bloat ${BLOAT} GiB, $TPS tx/s for ${DURATION} s, $ROUNDS rounds" | tee "$OUT/plan"
if [ "$SMOKE" = 1 ]; then ROUNDS=0; dispatch "smoke-$IMPL" "tempolang:$IMPL@$TL_REF"; fi
r=1
while [ $r -le "$ROUNDS" ]; do
  # alternate which goes first
  if [ $((r % 2)) = 1 ]; then
    dispatch "r$r-$IMPL" "tempolang:$IMPL@$TL_REF"; dispatch "r$r-rust" "$RUST_REF" "${RUST_ARGS:-}"
  else
    dispatch "r$r-rust" "$RUST_REF" "${RUST_ARGS:-}"; dispatch "r$r-$IMPL" "tempolang:$IMPL@$TL_REF"
  fi
  r=$((r + 1))
done
[ "${GO:-0}" = 1 ] || echo "netbench: printed only (GO=1 dispatches: each run provisions $((VALIDATORS + 1)) c6id.8xlarge hosts)"
