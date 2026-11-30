#!/usr/bin/env bash
# Seeded random fault schedule over the mixed devnet, with the checker
# running alongside.
#
# usage: soak.sh [--seed N] [--hours H | --minutes M] [--interval S]
#                [--max-down F] [--faults kill,pause,partition,delay,loss]
#                [--converge S] [--nodes a,b,..] [--cool S]
#   --seed       RNG seed (default 1): same seed + same registry = same schedule
#   --hours      soak length (default 1; --minutes for short runs)
#   --interval   seconds between fault decisions (default 60); check.sh runs
#                every interval/2
#   --max-down   validators that may be faulted at once (default
#                f = floor((n - 1) / 3) over the registry's validators)
#   --faults     the kinds to draw from (default all five)
#   --converge   seconds to wait after the final heal for every node to come
#                back within its starting lag (+ LAG_OK blocks, default 5;
#                nodes without a head at the start are not waited for)
#   --nodes      fault targets (default: every managed node, i.e. with cmd)
#   --cool       seconds a validator stays counted as down after its fault
#                ends, and further until a check round after the end shows it
#                back within its starting lag + LAG_OK (default 30; 0: freed
#                at once). A validator that just came back votes only once it
#                caught up, so freeing its budget at the heal put two players
#                out at once (an exact quorum stalled). COOL_MAX (default 600)
#                caps the wait for a node that never catches up.
#
# Each decision draws a fault kind and targets among nodes with no active
# fault, so that faulted validators never exceed max-down (every fault kind
# on a validator counts as down); partition and loss are network faults, one
# at a time. Durations are drawn in [interval/4, interval]:
#   kill       SIGKILL, then fault.sh start at the end
#   pause      SIGSTOP, SIGCONT at the end
#   partition  1..budget validators (+ each idle follower with p = 1/3)
#              cut from every other node, healed at the end (heal-net)
#   delay      50..400 ms stall per second (+- jitter), undelay at the end
#   loss       5..30 % of the node's TCP packets dropped
# Every fault goes to MIXNET/faults.log (fault.sh), every decision too
# ("soak ..."). At the end, or on SIGINT/SIGTERM: heal --start (rules gone,
# paused and delayed nodes resumed, killed nodes started), wait for
# convergence, one last check round, check.sh --summary and the soak hours.
# Exit 1 when the checker saw any mismatch during the soak.
# Tests (tests/node/mixnet/run.sh): SOAK_FAULT and SOAK_CHECK replace
# fault.sh and check.sh, and SOAK_FAKE_CLOCK=1 runs on a virtual clock (one
# second per loop, check rounds inline with SOAK_NOW exported, no waits).
set -u
export LC_ALL=C
D=$(cd "$(dirname "$0")" && pwd)
. "$D/reg.sh"
SEED=1; SECS=3600; INT=60; MAXD=; KINDS=kill,pause,partition,delay,loss; CONV=600; NODES=; COOL=30
while [ $# -gt 0 ]; do
  case $1 in
  --seed) SEED=$2; shift ;;
  --hours) SECS=$(awk -v h="$2" 'BEGIN { printf "%d", h * 3600 }'); shift ;;
  --minutes) SECS=$(awk -v m="$2" 'BEGIN { printf "%d", m * 60 }'); shift ;;
  --interval) INT=$2; shift ;;
  --max-down) MAXD=$2; shift ;;
  --faults) KINDS=$2; shift ;;
  --converge) CONV=$2; shift ;;
  --nodes) NODES=$2; shift ;;
  --cool) COOL=$2; shift ;;
  *) sed -n '2,48p' "$0" >&2; exit 2 ;;
  esac
  shift
done
LAG_OK=${LAG_OK:-5}; COOL_MAX=${COOL_MAX:-600}
FAULT=${SOAK_FAULT:-$D/fault.sh}; CHECK=${SOAK_CHECK:-$D/check.sh}
FAKE=${SOAK_FAKE_CLOCK:-0}; VT=1000000
clk() { if [ "$FAKE" = 1 ]; then echo "$VT"; else date +%s; fi; }
tick() { if [ "$FAKE" = 1 ]; then VT=$((VT + 1)); export SOAK_NOW=$VT; else sleep 1 & wait $!; fi; }
export SOAK_NOW=$VT
FLOG=$MIXNET/faults.log
sh "$D/../run-id.sh" "$MIXNET/runs.txt"
slog() { echo "$(now) soak $*" >> "$FLOG"; echo "$(now) soak $*"; }
lag_of() { tail -1 "$MIXNET/check.log" | grep -o " $1=[^ ]*" | sed -n 's/^.*(-\([0-9][0-9]*\)[,)].*$/\1/p'; }

# deterministic RNG (LCG), R in [0, 32768)
RS=$((SEED % 2147483648))
rnd() { RS=$(((RS * 1103515245 + 12345) % 2147483648)); R=$(((RS / 65536) % 32768)); }
rint() { rnd; R=$(($1 + R % ($2 - $1 + 1))); }   # rint LO HI -> R

mapfile -t ALLV < <(reg_validators)
nv=${#ALLV[@]}
[ -n "$MAXD" ] || MAXD=$(((nv > 0 ? nv - 1 : 0) / 3))
if [ -n "$NODES" ]; then IFS=, read -r -a TGT <<< "$NODES"
else mapfile -t TGT < <(for n in $(reg_names); do reg_managed "$n" && echo "$n"; done); fi
for n in "${TGT[@]}"; do reg_managed "$n" || { echo "soak: $n is not managed (no cmd)" >&2; exit 2; }; done
[ ${#TGT[@]} -gt 0 ] || { echo "soak: no managed nodes to fault" >&2; exit 2; }
IFS=, read -r -a KL <<< "$KINDS"
is_val() { [ "$(reg_get "$1" role)" = validator ]; }

# active faults: ACT[node]="kind end"; NET=1 while a network fault is on;
# a validator cooling down after its fault: ACT[node]="cool <until> <check
# log lines at its end>", counted as down until freed (cooled)
declare -A ACT=()
NET=0; NETEND=0; NF=0
down_vals() { local n c=0; for n in "${!ACT[@]}"; do is_val "$n" && c=$((c + 1)); done; echo $c; }
idle() { local n; for n in "${TGT[@]}"; do [ -z "${ACT[$n]:-}" ] && echo "$n"; done; return 0; }

end_fault() {
  local n=$1 k=${ACT[$1]%% *}
  case $k in
  kill) "$FAULT" start "$n" > /dev/null ;;
  pause) "$FAULT" resume "$n" > /dev/null ;;
  delay) "$FAULT" undelay "$n" > /dev/null ;;
  esac
  unset "ACT[$n]"
  cool_start "$n"
}
cool_start() {
  is_val "$1" && [ "$COOL" -gt 0 ] || return 0
  ACT[$1]="cool $(($(clk) + COOL)) $(wc -l < "$MIXNET/check.log" 2> /dev/null || echo 0)"
}
# a cooling validator is freed once COOL passed and a check round after its
# fault ended shows it within its starting lag + LAG_OK (or COOL_MAX passed)
cooled() {
  local n=$1 until lines lag t
  read -r _ until lines <<< "${ACT[$n]}"
  t=$(clk)
  [ "$t" -ge "$until" ] || return 1
  [ "$t" -ge $((until - COOL + COOL_MAX)) ] && { slog "cool $n: not caught up after ${COOL_MAX}s, freed"; return 0; }
  [ "$(wc -l < "$MIXNET/check.log" 2> /dev/null || echo 0)" -gt "$lines" ] || return 1
  lag=$(lag_of "$n")
  [ -n "$lag" ] && [ "$lag" -le $((${LAG0[$n]:-0} + LAG_OK)) ]
}
end_net() {
  local n
  "$FAULT" heal-net > /dev/null
  for n in "${!ACT[@]}"; do case ${ACT[$n]} in partition* | loss*) unset "ACT[$n]"; cool_start "$n" ;; esac; done
  NET=0
}

decide() {
  local t k n budget dur ms i m others
  local -a free=() fv=() ff=() cand=() A=() pool=()
  t=$(clk)
  mapfile -t free < <(idle)
  [ ${#free[@]} -gt 0 ] || { slog "skip: every target busy"; return; }
  budget=$((MAXD - $(down_vals)))
  fv=(); ff=()
  for n in "${free[@]}"; do if is_val "$n"; then [ $budget -gt 0 ] && fv+=("$n"); else ff+=("$n"); fi; done
  cand=("${fv[@]}" "${ff[@]}")
  [ ${#cand[@]} -gt 0 ] || { slog "skip: validator budget used ($MAXD down)"; return; }
  rint 0 $((${#KL[@]} - 1)); k=${KL[$R]}
  rint $((INT / 4 > 1 ? INT / 4 : 1)) "$INT"; dur=$R
  case $k in partition | loss) [ $NET = 0 ] || k=pause ;; esac
  NF=$((NF + 1))
  case $k in
  kill | pause | delay | loss)
    rint 0 $((${#cand[@]} - 1)); n=${cand[$R]}
    case $k in
    kill) "$FAULT" kill "$n" > /dev/null ;;
    pause) "$FAULT" pause "$n" > /dev/null ;;
    delay) rint 50 400; ms=$R; rint 0 $((ms / 4)); "$FAULT" delay "$n" "$ms" "$R" > /dev/null ;;
    loss) rint 5 30; "$FAULT" loss "$n" "$R" > /dev/null; NET=1 ;;
    esac
    t=$(clk)   # the clock starts once the fault is in place
    [ "$k" = loss ] && NETEND=$((t + dur))
    ACT[$n]="$k $((t + dur))"
    slog "$k $n for ${dur}s (down validators $(down_vals)/$MAXD)" ;;
  partition)
    A=()
    if [ ${#fv[@]} -gt 0 ]; then
      rint 1 $((budget < ${#fv[@]} ? budget : ${#fv[@]})); m=$R
      pool=("${fv[@]}")
      for ((i = 0; i < m; i++)); do rint 0 $((${#pool[@]} - 1)); A+=("${pool[$R]}"); pool=("${pool[@]:0:R}" "${pool[@]:R+1}"); done
    fi
    for n in "${ff[@]}"; do rint 0 2; [ $R = 0 ] && A+=("$n"); done
    [ ${#A[@]} -gt 0 ] || { rint 0 $((${#ff[@]} - 1)); A+=("${ff[$R]}"); }
    others=$(reg_names | grep -vxF -f <(printf '%s\n' "${A[@]}") | paste -sd, -)
    [ -n "$others" ] || { slog "skip: partition needs another side"; return; }
    "$FAULT" partition "$(IFS=,; echo "${A[*]}")" "$others" > /dev/null
    t=$(clk)
    for n in "${A[@]}"; do ACT[$n]="partition $((t + dur))"; done
    NET=1; NETEND=$((t + dur))
    slog "partition ${A[*]} | $others for ${dur}s (down validators $(down_vals)/$MAXD)" ;;
  esac
}

CPID=
finish() {
  local rc=0 t0 n ok lag el mm
  trap - INT TERM
  [ -n "$CPID" ] && { kill "$CPID" 2> /dev/null; wait "$CPID" 2> /dev/null; CPID=; }
  slog "heal --start"
  "$FAULT" heal --start > /dev/null
  ACT=()
  # convergence: every node back within its starting lag + LAG_OK
  t0=$(clk)
  while :; do
    QUIET=1 "$CHECK" > /dev/null 2>&1
    ok=1
    for n in $(reg_names); do
      [ -n "${LAG0[$n]:-}" ] || continue   # no head at the start (unknown kind, down)
      lag=$(lag_of "$n")
      if [ -z "$lag" ] || [ "$lag" -gt $((${LAG0[$n]:-0} + LAG_OK)) ]; then ok=0; fi
    done
    [ $ok = 1 ] && { slog "converged after $(($(clk) - t0))s"; break; }
    [ $(($(clk) - t0)) -ge "$CONV" ] && { slog "NOT converged after ${CONV}s: $(tail -1 "$MIXNET/check.log")"; rc=1; break; }
    if [ "$FAKE" = 1 ]; then VT=$((VT + 10)); export SOAK_NOW=$VT; else sleep 10; fi
  done
  "$CHECK" || rc=1
  "$CHECK" --summary
  el=$(($(clk) - T0))
  mm=$(awk '$1 == "g.hash_mm" || $1 == "g.state_mm" { s += $2 } END { print s + 0 }' "$MIXNET/metrics")
  [ "$mm" -gt "$MM0" ] && rc=1
  echo "soak seed=$SEED ran $(awk -v s="$el" 'BEGIN { printf "%.2f", s / 3600 }') h (${el}s) faults=$NF new_mismatches=$((mm - MM0)) exit=$rc"
  slog "end ${el}s faults=$NF new_mismatches=$((mm - MM0)) exit=$rc"
  exit $rc
}
trap 'slog "interrupted"; finish' INT TERM

T0=$(clk)
MM0=$(awk '$1 == "g.hash_mm" || $1 == "g.state_mm" { s += $2 } END { print s + 0 }' "$MIXNET/metrics" 2> /dev/null)
MM0=${MM0:-0}
slog "start seed=$SEED secs=$SECS interval=$INT max_down=$MAXD validators=$nv targets=${TGT[*]} faults=$KINDS"
"$FAULT" heal > /dev/null
declare -A LAG0=()
QUIET=1 "$CHECK" > /dev/null 2>&1
for n in $(reg_names); do LAG0[$n]=$(lag_of "$n"); done
CI=$((INT / 2 > 5 ? INT / 2 : 5))
if [ "$FAKE" = 1 ]; then NEXTC=$(($(clk) + CI))
else QUIET=1 "$CHECK" --watch "$CI" > /dev/null 2>&1 &
  CPID=$!; fi
next=$(($(clk) + 5))
while [ $(($(clk) - T0)) -lt "$SECS" ]; do
  now_s=$(clk)
  for n in "${!ACT[@]}"; do
    case ${ACT[$n]} in
    partition* | loss*) continue ;;
    cool*) cooled "$n" && { slog "cooled $n (lag $(lag_of "$n"))"; unset "ACT[$n]"; }; continue ;;
    esac
    [ "$now_s" -ge "${ACT[$n]#* }" ] || continue
    slog "end ${ACT[$n]%% *} $n"; end_fault "$n"
  done
  if [ "$FAKE" = 1 ] && [ "$now_s" -ge "$NEXTC" ]; then QUIET=1 "$CHECK" > /dev/null 2>&1; NEXTC=$((now_s + CI)); fi
  if [ $NET = 1 ] && [ "$now_s" -ge "$NETEND" ]; then slog "end network fault"; end_net; fi
  if [ "$now_s" -ge "$next" ]; then decide; next=$((now_s + INT)); fi
  tick
done
slog "duration reached"
finish
