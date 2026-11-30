#!/usr/bin/env bash
# The sustained transaction rate of a devnet: brings up VALS on a localnet
# (scripts/mixnet/up.sh, no followers; fund the load accounts first with
# scripts/mixnet/fund.sh), then for each rate of RATES runs
# scripts/mixnet/load.sh for SECS seconds (ACCOUNTS senders from FIRST,
# into the first tempo validator's RPC; with a tl validator and MP=1 half
# of the senders go only into the tl validators' mempool files, so only
# tl-built blocks carry them) and SETTLE seconds more, and reads the chain
# back. One line per step:
#   ramp rate=<offered> sent=<n> refused=<RPC errors> landed=<tx/s in the
#        blocks built during the load> after=<transactions that landed in
#        the settle> total=<transactions in the step's blocks>
#        blocks=<blocks/s> txs_mean=.. txs_max=.. (transactions per block
#        during the load) gas_p50=.. nullified=<views with no block: view -
#        parentView - 1 over the step's blocks> tl_blocks=<blocks a tl
#        validator built, by proposer key> build_p50=.. build_p99=.. (ms,
#        the tl validators' P lines b= during the load) sel_p50=<ms of
#        the build's first selection, P s=> exec_us_tx=<the builds'
#        execution ms (P x=) per transaction built, in us> tl_fail=<P fail
#        lines> refusals=<tempo WARN/ERROR lines about invalid blocks or
#        failed verification during the step> fail_codes=<code:count
#        of those P fail lines, when any> heights=.. tl_txs=.. tempo_txs=..
#        (mean transactions of a block by its proposer's kind)
#        tl_gap_ms=.. tempo_gap_ms=.. (mean ms from the parent's timestamp
#        to the block's, by its proposer's kind: each kind's cadence)
#        prebuilt_pct=<the tl proposals a forked child or an idle step built
#        before the view, P pre=> lanes_p50=<nonce lanes a selection read>
#        and <stage>_ms=<p50>/<p99> per stage of the tl proposals (the P
#        lines' <stage>_us=): cls, lres, merge (the selection's
#        classification, lane nonce reads, merge), root (receipts and
#        state roots), seal, wait (node_propose on the validator's thread:
#        the critical path of a prebuilt proposal), send (its broadcast)
# and per validator
#   cpu rate=<offered> <name> <kind> cores=<CPU over the load's seconds>
#       us_per_tx=<CPU us per transaction landed during the load>
# (the busiest process of the node's session and the others of its
# program, such as a tl validator's recovery workers: not its feed or its
# scripts). With KEEP_BLOCKS=1 each step's blocks stay in
# MIXNET/ramp/blk-<rate> ("<number> <timestamp ms> <txs> <gas> <view>
# <parentView> <proposer> <hash>").
# With LOADERS=n, n load.sh run side by side, each with RATE/n and its own
# ACCOUNTS/n senders (one generator tops out near 1,400 tx/s); the step's
# window is from the last to start to the first to end, and offered= is
# what they sent in it (tx/s).
# landed tracks rate while the devnet keeps up. The devnet is stopped and
# its data removed after (KEEP_NET=1 keeps it).
# usage: scripts/mixnet/ramp.sh <localnet dir> [rates, default "50 100 200 400"] [seconds per step, default 120]
# env: VALS (default "tempo tempo tempo tempo tl tl tl"), ACCOUNTS (default
#      200), FIRST (default 10), MP (default 1), SETTLE (default 20), MIX,
#      LOADERS (default 1), RESYNC (load.sh's, default 60 here: a sender
#      whose transactions wait in a backlog longer than load.sh's 20 s is
#      not one whose transaction was dropped, and restarting its nonces
#      re-signs them as conflicting duplicates), MAXFEE (load.sh's,
#      default 20 gwei here: load.sh's twice eth_gasPrice falls below the
#      base fee within a minute at 1,000 tx/s and more, and every validator
#      then holds the transactions),
#      MIXNET (default a fresh directory under /tmp), TEMPO_BIN, TL_VAL_BIN,
#      TL_TRACE (n > 0: the tl validators and loaders sample 1 in 2^n
#      transactions; each step adds scripts/mixnet/trace.sh's stage lines
#      as "trace rate=<offered> kind=.. stage=.. n=.. p50=.. p99=..")
# With no tempo validator (all tl, TL_HTTP=1) the first tl validator's
# JSON-RPC takes the load and the reads.
set -u
D=$(cd "$(dirname "$0")" && pwd)
L=${1:?usage: ramp.sh <localnet dir> [rates] [seconds]}; RATES=${2:-50 100 200 400}; SECS=${3:-120}
export MIXNET=${MIXNET:-$(mktemp -d /tmp/ramp.XXXXXX)}
export VALS=${VALS:-tempo tempo tempo tempo tl tl tl} FOLS=${FOLS-}
ACCOUNTS=${ACCOUNTS:-200}; FIRST=${FIRST:-10}; MP=${MP:-1}; SETTLE=${SETTLE:-20}; LOADERS=${LOADERS:-1}
export RESYNC=${RESYNC:-60} MAXFEE=${MAXFEE:-20000000000}
W=$MIXNET/ramp; mkdir -p "$W"
sh "$D/../run-id.sh" "$W/runs.txt"
cleanup() { [ "${KEEP_NET:-0}" = 1 ] || RESET=1 sh "$D/down.sh" > /dev/null 2>&1; }
trap cleanup EXIT
sh "$D/up.sh" "$L" > "$W/up.log" 2>&1 || { echo "ramp: up.sh failed"; cat "$W/up.log"; exit 1; }
RPC=; TLS=; TEMPOS=
for d in "$MIXNET"/run/*; do
  case $(cat "$d/kind") in
  tempo) [ -n "$RPC" ] || RPC=$(cat "$d/rpc"); TEMPOS="$TEMPOS $(cat "$d/log")";;
  tl-validator) TLS="$TLS $(cat "$d/log")"; [ -n "${TLRPC:-}" ] || [ ! -f "$d/http" ] || TLRPC=$(cat "$d/http");;
  esac
done
[ -n "$RPC" ] || RPC=${TLRPC:-}
[ -n "$RPC" ] || { echo "ramp: VALS needs a tempo validator or TL_HTTP=1"; exit 1; }
q() { curl -sf -m 10 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[${2:-}]}" "$RPC" | jq -r '.result // empty' 2> /dev/null; }
fin() { local h; h=$(q eth_getBlockByNumber '"finalized",false' | jq -r '.number // "0x0"' 2> /dev/null); printf '%d' "${h:-0x0}" 2> /dev/null || echo 0; }
# every tl validator proposing (it fetches the chain's history first)
t=0
while :; do
  ok=1; [ "$(fin)" -gt 5 ] || ok=0
  for l in $TLS; do grep -q '^P [0-9]* [0-9]* ' "$l" 2> /dev/null || ok=0; done
  [ $ok = 1 ] && break
  sleep 2; t=$((t + 2)); [ $t -lt 600 ] || { echo "ramp: devnet not up after ${t}s"; exit 1; }
done
sleep 10
HX='function hx(s,  i, v) { s = tolower(s); sub(/^0x/, "", s); v = 0; for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1; return v }'
# blocks a..b as "<number> <timestamp ms> <txs> <gas> <view> <parentView> <proposer> <hash>"
blocks() {
  local a=$1 b=$2 s
  : > "$W/blk"
  s=$a
  while [ "$s" -le "$b" ]; do
    awk -v a="$s" -v b="$((s + 99 < b ? s + 99 : b))" 'BEGIN { printf "["; for (i = a; i <= b; i++) printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (i > a ? "," : ""), i, i; printf "]" }' > "$W/bq.json"
    curl -sf -m 60 -X POST -H 'content-type: application/json' --data @"$W/bq.json" "$RPC" |
      jq -r 'sort_by(.id) | .[] | .result | "\(.number) \(.timestampMillis) \(.transactions | length) \(.gasUsed) \(.consensusContext.view) \(.consensusContext.parentView) \(.consensusContext.proposer) \(.hash)"' >> "$W/blk"
    s=$((s + 100))
  done
  awk "$HX"' { print hx($1), hx($2), $3, hx($4), $5, $6, $7, $8 }' "$W/blk" > "$W/blk.d"
}
# per node: "<name> <kind> <pid> <utime+stime ticks>" of its session's
# busiest process, with the processes of the same program in the session
# added (a tl validator's sender recovery workers, forked from it) and
# the CPU of children they reaped (its speculative builds)
cpus() {
  local d sid
  for d in "$MIXNET"/run/*; do
    [ -f "$d/pid" ] || continue
    sid=$(cat "$d/pid")
    for p in $(ps -o pid= -s "$sid" 2> /dev/null); do
      awk -v p="$p" '{ c = $2; sub(/^.*\) /, ""); print p, c, $12 + $13 + $14 + $15 }' "/proc/$p/stat" 2> /dev/null
    done | awk -v n="$(basename "$d")" -v k="$(cat "$d/kind")" '{ t[$2] += $3; if ($3 > m) { m = $3; bp = $1; bc = $2 } }
      END { if (bp != "") print n, k, bp, t[bc] }'
  done
}
TCK=$(getconf CLK_TCK 2> /dev/null || echo 100)
pct() { sort -n | awk -v f="$1" '{ v[NR] = $1 } END { if (NR == 0) { print "-"; exit } i = int(NR * f); if (i < NR * f) i++; if (i < 1) i = 1; print v[i] }'; }
echo "ramp: vals=[$VALS] accounts=$ACCOUNTS secs=$SECS rpc=$RPC tl=$(echo $TLS | wc -w) up after ${t}s, finalized $(fin)"
for R in $RATES; do
  h0=$(fin)
  for l in $TEMPOS; do wc -l < "$l"; done > "$W/tlines"
  mpo=; [ "$MP" = 1 ] && [ -n "$TLS" ] && mpo=auto
  cpus > "$W/cpu0"; c0=$(date +%s%N)
  na=$((ACCOUNTS / LOADERS)); j=0
  while [ "$j" -lt "$LOADERS" ]; do
    LOAD_DIR=$W/load-$R.$j RATE=$(awk -v r="$R" -v n="$LOADERS" 'BEGIN { printf "%g", r / n }') ACCOUNTS=$na FIRST=$((FIRST + j * na)) MEMPOOL_OUT=$mpo bash "$D/load.sh" "$RPC" "$SECS" > "$W/load-$R.$j.log" 2>&1 &
    j=$((j + 1))
  done
  wait
  cpus > "$W/cpu1"; c1=$(date +%s%N)
  cat "$W"/load-$R.*.log > "$W/load-$R.log"
  # the load's own ticks (load.sh reads every sender's nonces first): from
  # the last generator to start to the first to end
  t0=$(for l in "$W"/load-$R.*.log; do awk '$1 == "load" && $2 ~ /^[0-9]+$/ { print $2 * 1000; exit }' "$l"; done | sort -n | tail -1); t0=${t0:-0}
  t1=$(for l in "$W"/load-$R.*.log; do awk '$1 == "load" && $2 ~ /^[0-9]+$/ { t = $2 } END { print t * 1000 + 1000 }' "$l"; done | sort -n | head -1)
  sleep "$SETTLE"
  h1=$(fin)
  blocks $((h0 + 1)) "$h1"
  sent=$(sed -n 's/^load summary: .* sent=\([0-9]*\) .*/\1/p' "$W/load-$R.log" | awk '{ s += $1 } END { print s + 0 }')
  ref=$(sed -n 's/^load summary: .* rpc_errors=\([0-9]*\) .*/\1/p' "$W/load-$R.log" | awk '{ s += $1 } END { print s + 0 }')
  # what reached the chain of what was offered in the window (the load
  # lines' n=, inside [t0, t1))
  off=$(awk -v t0="$t0" -v t1="$t1" '$1 == "load" && $2 ~ /^[0-9]+$/ && $3 ~ /^n=/ && $2 * 1000 >= t0 && $2 * 1000 < t1 { s += substr($3, 3) } END { printf "%.1f", (t1 > t0 ? s * 1000 / (t1 - t0) : 0) }' "$W/load-$R.log")
  # the tl validators' proposer keys: those of the blocks whose digest a tl
  # validator printed in a P line
  for l in $TLS; do awk '$1 == "P" && $3 ~ /^[0-9]+$/ { d = tolower($4); sub(/^0x/, "", d); print "0x" d }' "$l"; done | sort -u > "$W/pd"
  awk 'NR == FNR { p[$1] = 1; next } ($8 in p) { print $7 }' "$W/pd" "$W/blk.d" | sort -u > "$W/tlkeys"
  : > "$W/txs"; : > "$W/gas"
  read -r landed after bps nul tlb tot mean <<EOF
$(awk -v t0="$t0" -v t1="$t1" -v kf="$W/tlkeys" -v tf="$W/txs" -v gf="$W/gas" 'BEGIN { while ((getline k < kf) > 0) tk[k] = 1 }
  { if ($2 >= t0 && $2 <= t1) { n += $3; nb++; print $3 > tf; print $4 > gf } else if ($2 > t1) a += $3
    if ($5 > $6 + 1 && $6 > 0) nul += $5 - $6 - 1
    if ($7 in tk) tl++; all += $3 }
  END { d = (t1 - t0) / 1000; printf "%.1f %d %.2f %d %d %d %.1f\n", n / d, a, nb / d, nul, tl, all, (nb ? n / nb : 0) }' "$W/blk.d")
EOF
  txsmax=$(pct 1 < "$W/txs"); gas50=$(pct 0.5 < "$W/gas")
  for l in $TLS; do awk -v t0="$t0" -v t1="$t1" '$1 == "P" && $3 ~ /^[0-9]+$/ { w = 0; b = ""; for (i = 5; i <= NF; i++) { if ($i ~ /^w=/) w = substr($i, 3); if ($i ~ /^b=/) b = substr($i, 3) } if (w >= t0 && w <= t1 && b != "") print b }' "$l"; done > "$W/b"
  b50=$(pct 0.5 < "$W/b"); b99=$(pct 0.99 < "$W/b")
  # the builds' split (P lines' s= selection and x= execution ms, t= txs):
  # selection ms p50 and execution us per transaction built
  for l in $TLS; do awk -v t0="$t0" -v t1="$t1" '$1 == "P" && $3 ~ /^[0-9]+$/ { w = 0; s = ""; x = 0; n = 0; for (i = 5; i <= NF; i++) { if ($i ~ /^w=/) w = substr($i, 3); if ($i ~ /^s=/) s = substr($i, 3); if ($i ~ /^x=/) x = substr($i, 3); if ($i ~ /^t=/) n = substr($i, 3) } if (w >= t0 && w <= t1 && s != "") print s, x, n }' "$l"; done > "$W/sx"
  s50=$(awk '{ print $1 }' "$W/sx" | pct 0.5)
  xus=$(awk '$3 > 0 { x += $2; n += $3 } END { printf "%.0f", (n ? x * 1000 / n : 0) }' "$W/sx")
  # the tl proposals' stages (P <stage>_us=, pre=, lanes=)
  for l in $TLS; do awk -v t0="$t0" -v t1="$t1" '$1 == "P" && $3 ~ /^[0-9]+$/ { w = 0; for (i = 5; i <= NF; i++) if ($i ~ /^w=/) w = substr($i, 3); if (w < t0 || w > t1) next
    for (i = 5; i <= NF; i++) if ($i ~ /^([a-z]+_us|pre|lanes)=/) { split($i, kv, "="); print kv[1], kv[2] } }' "$l"; done > "$W/stg"
  pre=$(awk '$1 == "pre" { n++; if ($2 > 0) p++ } END { printf "%d", (n ? 100 * p / n : 0) }' "$W/stg")
  lan=$(awk '$1 == "lanes" { print $2 }' "$W/stg" | pct 0.5)
  stg=$(for k in cls lres merge root seal wait send; do awk -v k="${k}_us" '$1 == k { printf "%.1f\n", $2 / 1000 }' "$W/stg" > "$W/stg1"; printf ' %s_ms=%s/%s' "$k" "$(pct 0.5 < "$W/stg1")" "$(pct 0.99 < "$W/stg1")"; done)
  tf=0; for l in $TLS; do tf=$((tf + $(awk -v t0="$t0" -v t1="$t1" '$1 == "P" && $3 == "fail" { for (i = 4; i <= NF; i++) if ($i ~ /^w=/ && substr($i, 3) >= t0 && substr($i, 3) <= t1) n++ } END { print n + 0 }' "$l"))); done
  rf=0; i=0
  for l in $TEMPOS; do i=$((i + 1)); s=$(sed -n "${i}p" "$W/tlines")
    rf=$((rf + $(tail -n +"$((s + 1))" "$l" | grep -E 'WARN|ERROR' | grep -ciE 'invalid|refus|reject|verif[a-z]* fail|fail[a-z]* (to )?verif') )); done
  # the proposers' cadence: each block's transactions and its timestamp's
  # distance from its parent's, by who proposed it (tl or tempo), and the
  # tl validators' P fail codes
  kinds=$(awk -v t0="$t0" -v t1="$t1" -v kf="$W/tlkeys" 'BEGIN { while ((getline k < kf) > 0) tk[k] = 1 }
    { if (pt != "" && $2 >= t0 && $2 <= t1) { g = $2 - pt; if ($7 in tk) { ln++; lx += $3; lg += g } else { mn++; mx += $3; mg += g } } pt = $2 }
    END { printf "tl_txs=%.0f tl_gap_ms=%.0f tempo_txs=%.0f tempo_gap_ms=%.0f", (ln ? lx / ln : 0), (ln ? lg / ln : 0), (mn ? mx / mn : 0), (mn ? mg / mn : 0) }' "$W/blk.d")
  fc=$(for l in $TLS; do awk -v t0="$t0" -v t1="$t1" '$1 == "P" && $3 == "fail" { for (i = 4; i <= NF; i++) if ($i ~ /^w=/ && substr($i, 3) >= t0 && substr($i, 3) <= t1) print $4 }' "$l"; done | sort | uniq -c | awk '{ printf "%s%s:%s", (NR > 1 ? "," : ""), $2, $1 }')
  [ "${KEEP_BLOCKS:-0}" = 1 ] && cp "$W/blk.d" "$W/blk-$R"
  echo "ramp rate=$R offered=$off sent=$sent refused=$ref landed=$landed after=$after total=$tot blocks=$bps txs_mean=$mean txs_max=$txsmax gas_p50=$gas50 nullified=$nul tl_blocks=$tlb build_p50=$b50 build_p99=$b99 sel_p50=$s50 exec_us_tx=$xus tl_fail=$tf${fc:+ fail_codes=$fc} refusals=$rf heights=$((h0 + 1))..$h1 $kinds prebuilt_pct=$pre lanes_p50=$lan$stg"
  awk -v tck="$TCK" -v ns="$((c1 - c0))" -v r="$R" -v l="$landed" -v t0="$t0" -v t1="$t1" 'NR == FNR { a[$1 " " $3] = $4; next }
    ($1 " " $3) in a { s = ns / 1e9; c = ($4 - a[$1 " " $3]) / tck; n = l * (t1 - t0) / 1000
      printf "cpu rate=%s %s %s cores=%.3f us_per_tx=%.0f\n", r, $1, $2, c / s, (n > 0 ? c * 1e6 / n : 0) }' "$W/cpu0" "$W/cpu1"
  [ "${TL_TRACE:-0}" = 0 ] || sh "$D/trace.sh" "$W/blk.d" "$t0" "$t1" $TLS "$W"/load-$R.*/trace 2> /dev/null | sed "s/^trace /trace rate=$R /"
done
