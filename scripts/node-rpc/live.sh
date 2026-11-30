#!/bin/sh
# Live RPC parity: the follower (a prestate build, scripts/node-follow/build.sh
# without STATE_FILES) follows RPC from its head (fetch-live.sh, PRE=1,
# FIN=${FIN:-0}), serving JSON-RPC on 127.0.0.1:PORT, and is checked against
# the Rust node behind RPC in rounds. Each round covers the blocks it
# imported since the last one (at most WINDOW, the newest):
#   blocks: queries.sh's requests for them (STATE=none), asked of both nodes;
#   head:   with the fetcher paused (SIGSTOP) until the follower's head H
#           holds still (a prestate build knows the state of the accounts
#           its head block touched, nothing else), one batch to the
#           follower (answered at one head: it serves HTTP only between
#           blocks) of eth_blockNumber, the numberless
#           calls (eth_gasPrice, eth_maxPriorityFeePerGas, eth_blobBaseFee,
#           eth_chainId, net_version, eth_syncing), the block, receipt, log
#           and fee methods under latest, safe, finalized and pending, and
#           the state of H's touched accounts and slots (its prestate trace)
#           under those tags; the Rust node gets the same
#           batch with each tag but pending replaced by H (pending stays for
#           the block methods: tempo builds no pending block, both say null).
#   traces: for the newest TRACE blocks (default 5) debug_traceBlockByNumber
#           (callTracer, prestateTracer), trace_block and
#           trace_replayBlockTransactions (trace, stateDiff), and for up to
#           TRACE_TXS of their txs (default 20, newest first)
#           debug_traceTransaction (callTracer, prestateTracer), asked of
#           both nodes (labelled method(tracer)); the follower re-executes
#           each block over the state its import read (node/rpc_trace.tl)
# compare.sh matches the answers per method (head requests labelled
# method(tag)); the totals over all rounds go to <out>/parity.txt. Meanwhile
# a sampler reads both nodes' eth_blockNumber every SAMPLE seconds: the
# report gives the block lag (Rust head - follower head; median, p95, max;
# also without the samples from a pause until the follower caught up),
# the ms lag (when the follower first answered a height minus when Rust
# did), and from the follower's blk lines the import time per block (us=)
# and the time from a block's timestamp to its import (lag_ms=), and from
# its last summary line (one every SUMMARY blocks, default 600) the RPC's
# window: the oldest block it keeps and the oldest it can trace, and the
# trace capture ring's blocks and bytes (bytes per block).
# usage: scripts/node-rpc/live.sh <follower binary> <rpc url> [count] [port]
#   count: blocks to follow (0: until DURATION seconds or ROUNDS rounds)
# env: OUT (work directory, default a temporary one, removed), EVERY (blocks
#      between rounds; 0, the default: one round once count blocks are in),
#      WINDOW (max blocks per round, default 30), ROUNDS, DURATION (0: no
#      limit), SAMPLE (seconds, default 0.25), FIN (default 0), TRACE,
#      TRACE_TXS, SUMMARY
# For hours-long runs: a fetcher that exits (fetch-live.sh gives up after
# 20 failed calls) is restarted from the follower's head + 1, a round that
# fails (an RPC outage longer than record.sh's retries) is counted and
# skipped with the fetcher resumed, and SIGINT/SIGTERM end the run with the
# report (<out>/report.txt).
set -eu
BIN=$1; RPC=$2; COUNT=${3:-30}; PORT=${4:-39601}
EVERY=${EVERY:-0}; WINDOW=${WINDOW:-30}; ROUNDS=${ROUNDS:-0}; DURATION=${DURATION:-0}; SAMPLE=${SAMPLE:-0.25}
TRACE=${TRACE:-5}; TRACE_TXS=${TRACE_TXS:-20}; SUMMARY=${SUMMARY:-600}
R=$(cd "$(dirname "$0")/../.." && pwd)
O=${OUT:-}; KEEP=1
if [ -z "$O" ]; then O=$(mktemp -d); KEEP=0; fi
mkdir -p "$O"; O=$(cd "$O" && pwd)
TL=http://127.0.0.1:$PORT
rpcq() { curl -sf -m 10 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":[]}" "$1" | jq -r .result; }
num() { printf '%d' "$(rpcq "$1" eth_blockNumber)"; }
now() { date +%s%3N; }
FIRST=$(num "$RPC")
rm -f "$O/in"; mkfifo "$O/in"
"$BIN" < "$O/in" > "$O/follow.log" 2>&1 & FP=$!
exec 3> "$O/in"
SP=; LP=
cleanup() {
  [ -z "$LP" ] || kill "$LP" 2> /dev/null || true
  [ -z "$SP" ] || kill "$SP" 2> /dev/null || true
  exec 3>&-; kill "$FP" 2> /dev/null || true
  [ "$KEEP" = 1 ] || rm -rf "$O"
}
trap cleanup EXIT
STOP=; trap 'STOP=1' INT TERM
# Q then L: no stop at a bad block, and a timed blk line per block
{ echo "C $(printf '%d' "$(rpcq "$RPC" eth_chainId)")"; echo "H $PORT"; echo "Q $SUMMARY 0"; echo "L"; } >&3
FC=$COUNT; [ "$EVERY" = 0 ] || FC=0; [ "$COUNT" = 0 ] || FC=$COUNT
fetcher() { FIN=${FIN:-0} PRE=1 sh "$R/scripts/node-follow/fetch-live.sh" "$RPC" "$1" "$2" >&3 2>> "$O/fetch.log" & SP=$!; }
: > "$O/fetch.log"; fetcher "$FIRST" "$FC"
# a process that is gone or a zombie
gone() { [ ! -d "/proc/$1" ] || grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2> /dev/null; }
# the sampler: "<ms> <rust head> <follower head> <1 while a round runs>"
: > "$O/lag.txt"; rm -f "$O/inround"
( while :; do
    t=$(now); r=$(num "$RPC" 2> /dev/null || echo -1); l=$(num "$TL" 2> /dev/null || echo -1)
    f=0; [ ! -f "$O/inround" ] || f=1
    echo "$t $r $l $f" >> "$O/lag.txt"; sleep "$SAMPLE"
  done ) & LP=$!
tlhead() { num "$TL" 2> /dev/null || echo 0; }
: > "$O/parity.all"; : > "$O/mismatch.txt"; : > "$O/oracle_skipped"
# requests whose block tags the Rust copy reads at H
cat > "$O/subst.jq" << 'EOF'
def blockm: test("^(eth_getBlockByNumber|eth_getBlockTransactionCountByNumber|eth_getUncleCountByBlockNumber|eth_getBlockReceipts|eth_getHeaderByNumber|eth_getTransactionByBlockNumberAndIndex|eth_getUncleByBlockNumberAndIndex|debug_getRaw)");
.method as $m
| def sub: if . == "latest" or . == "safe" or . == "finalized" or (. == "pending" and ($m | blockm | not)) then $h else . end;
.params |= map(if type == "string" then sub elif type == "object" then (with_entries(.value |= (if type == "string" then sub else . end))) else . end)
EOF
round() { # first last
  F=$1; L=$2; W=$O/r; rm -rf "$W"; mkdir -p "$W"
  STATE=none sh "$R/scripts/node-rpc/queries.sh" "$RPC" "$F" "$L" > "$W/qb"
  sh "$R/scripts/node-rpc/record.sh" "$RPC" "$W/qb" > "$W/rust_b"
  sh "$R/scripts/node-rpc/record.sh" "$TL" "$W/qb" > "$W/tl_b"
  # traces of the newest blocks and their txs
  : > "$W/qr"; : > "$W/qr_lab"
  if [ "$TRACE" -gt 0 ]; then
    TF=$((L - TRACE + 1)); [ "$TF" -ge "$F" ] || TF=$F
    b=$TF; : > "$W/tbq"
    while [ "$b" -le "$L" ]; do
      printf '{"jsonrpc":"2.0","id":%d,"method":"eth_getBlockByNumber","params":["0x%x",false]}\n' "$b" "$b" >> "$W/tbq"; b=$((b + 1))
    done
    BATCH=100 sh "$R/scripts/node-rpc/record.sh" "$RPC" "$W/tbq" | jq -c '.result | select(. != null) | {n: .number, txs: .transactions}' > "$W/tb"
    jq -sc --argjson max "$TRACE_TXS" '
      def q($m; $p; $l): {jsonrpc: "2.0", method: $m, params: $p, l: $l};
      [ (.[] | .n as $n
          | q("debug_traceBlockByNumber"; [$n, {tracer: "callTracer"}]; "(callTracer)"),
            q("debug_traceBlockByNumber"; [$n, {tracer: "prestateTracer"}]; "(prestateTracer)"),
            q("trace_block"; [$n]; ""),
            q("trace_replayBlockTransactions"; [$n, ["trace", "stateDiff"]]; "")),
        ([.[] | .txs[]] | reverse | .[:$max][]
          | q("debug_traceTransaction"; [., {tracer: "callTracer"}]; "(callTracer)"),
            q("debug_traceTransaction"; [., {tracer: "prestateTracer"}]; "(prestateTracer)")) ]
      | to_entries[] | .value + {id: (.key + 1)}' "$W/tb" > "$W/qr0"
    jq -c 'del(.l)' "$W/qr0" > "$W/qr"
    jq -c '.method += .l | del(.l)' "$W/qr0" > "$W/qr_lab"
  fi
  sh "$R/scripts/node-rpc/record.sh" "$RPC" "$W/qr" > "$W/rust_r"
  sh "$R/scripts/node-rpc/record.sh" "$TL" "$W/qr" > "$W/tl_r"
  # pause the fetcher until the follower's head holds still
  touch "$O/inround"; kill -STOP "$SP"
  P0=$(tlhead); k=0
  while sleep 0.7; P1=$(tlhead); [ "$P1" != "$P0" ] && [ "$k" -lt 30 ]; do P0=$P1; k=$((k + 1)); done
  # the head block's touched accounts and slots
  curl -sf -m 60 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"debug_traceBlockByNumber\",\"params\":[\"$(printf '0x%x' "$P1")\",{\"tracer\":\"prestateTracer\"}]}" "$RPC" \
    | jq -c '[.result // [] | .[] | .result // {}]' > "$W/pre" || echo '[]' > "$W/pre"
  jq -c --slurpfile P "$W/pre" -n '
    def q($m; $p): {jsonrpc: "2.0", method: $m, params: $p};
    ($P[0] | map(keys[]) | map(ascii_downcase) | unique | .[:20]) as $acc
    | ($P[0] | map(to_entries[] | .key as $a | (.value.storage // {}) | keys[] | [($a | ascii_downcase), .]) | unique | .[:40]) as $slots
    | [ q("eth_blockNumber"; []), q("eth_gasPrice"; []), q("eth_maxPriorityFeePerGas"; []), q("eth_blobBaseFee"; []),
        q("eth_chainId"; []), q("net_version"; []), q("eth_syncing"; []),
        (("latest", "safe", "finalized", "pending") as $t
          | q("eth_getBlockByNumber"; [$t, false]), q("eth_getBlockByNumber"; [$t, true]),
            q("eth_getBlockTransactionCountByNumber"; [$t]), q("eth_getUncleCountByBlockNumber"; [$t]),
            q("eth_getBlockReceipts"; [$t]), q("eth_getHeaderByNumber"; [$t]),
            q("eth_getTransactionByBlockNumberAndIndex"; [$t, "0x0"]),
            q("debug_getRawHeader"; [$t]), q("debug_getRawBlock"; [$t]), q("debug_getRawReceipts"; [$t]),
            q("eth_feeHistory"; ["0x4", $t, [25, 75]]), q("eth_getLogs"; [{fromBlock: $t, toBlock: $t}]),
            ($acc[] | q("eth_getBalance"; [., $t]), q("eth_getTransactionCount"; [., $t]), q("eth_getCode"; [., $t])),
            ($slots[] | q("eth_getStorageAt"; [.[0], .[1], $t])))
      ] | to_entries[] | .value + {id: (.key + 1)}' > "$W/qt"
  BATCH=1000000 sh "$R/scripts/node-rpc/record.sh" "$TL" "$W/qt" > "$W/tl_t"
  kill -CONT "$SP"; num "$RPC" > "$O/catch" 2> /dev/null || echo 0 > "$O/catch"
  H=$(head -1 "$W/tl_t" | jq -r .result)
  jq -c --arg h "$H" -f "$O/subst.jq" "$W/qt" > "$W/qt_rust"
  # the head batch's labels: method(tag), eth_blockNumber left out
  jq -c '(.params | tostring | [match("latest|safe|finalized|pending"; "g").string] | unique | join(",")) as $t
    | .method += (if $t == "" then "" else "(" + $t + ")" end)' "$W/qt" | tail -n +2 > "$W/qt_lab"
  sh "$R/scripts/node-rpc/record.sh" "$RPC" "$W/qt_rust" > "$W/rust_t0"
  tail -n +2 "$W/rust_t0" > "$W/rust_t"; tail -n +2 "$W/tl_t" > "$W/tl_t2"
  # the gas price oracle's calls name no block: the Rust node answers them at
  # its own head, read in the same batch (record.sh's first 10 requests); when
  # that is past H, the ones that differ are left out (counted in
  # <out>/oracle_skipped)
  RH=$(head -1 "$W/rust_t0" | jq -r '.result // "0x0"')
  if [ "$(printf '%d' "$RH")" != "$(printf '%d' "$H")" ]; then
    awk -v D="$W" 'BEGIN { while ((getline q < (D "/qt_lab")) > 0) { getline r < (D "/rust_t"); getline t < (D "/tl_t2")
        if (q ~ /"method":"eth_(gasPrice|maxPriorityFeePerGas|blobBaseFee)"/) {
          a = r; b = t; sub(/.*"result":/, "", a); sub(/.*"result":/, "", b); sub(/[,}].*/, "", a); sub(/[,}].*/, "", b)
          if (a != b) { n++; continue } }
        print q > (D "/qt_lab.k"); print r > (D "/rust_t.k"); print t > (D "/tl_t2.k") }
      print n + 0 >> (D "/../oracle_skipped") }'
    mv "$W/qt_lab.k" "$W/qt_lab"; mv "$W/rust_t.k" "$W/rust_t"; mv "$W/tl_t2.k" "$W/tl_t2"
  fi
  cat "$W/qb" "$W/qr_lab" "$W/qt_lab" > "$W/q"; cat "$W/rust_b" "$W/rust_r" "$W/rust_t" > "$W/rust"; cat "$W/tl_b" "$W/tl_r" "$W/tl_t2" > "$W/tl"
  MAX=20 sh "$R/scripts/node-rpc/compare.sh" "$W/q" "$W/rust" "$W/tl" > "$W/cmp" 2> "$W/mis" || true
  grep -v '^rpc parity' "$W/cmp" >> "$O/parity.all"
  if [ -s "$W/mis" ]; then echo "round $F..$L head $H" >> "$O/mismatch.txt"; cat "$W/mis" >> "$O/mismatch.txt"; fi
  echo "live: round $F..$L head $(printf '%d' "$H"): $(grep '^rpc parity' "$W/cmp")" >&2
}
dist() { # column of numbers on stdin -> "n median p95 max"
  sort -n | awk '{ v[NR] = $1 } END { if (NR == 0) { print "n=0"; exit }
    m = int((NR + 1) / 2); p = int(NR * 0.95 + 0.999); if (p < 1) p = 1
    printf "n=%d median=%s p95=%s max=%s\n", NR, v[m], v[p], v[NR] }'
}
report() {
  echo "live: blocks $FIRST..$(tlhead) of $RPC"
  awk '{ split($2, a, "/"); m[$1] += a[1]; t[$1] += a[2]; M += a[1]; T += a[2] }
    END { for (k in t) printf "%s %d/%d\n", k, m[k], t[k] | "sort"; close("sort"); printf "rpc parity %d/%d\n", M, T }' "$O/parity.all" | tee "$O/parity.txt"
  echo "lag blocks (all samples): $(awk '$2 >= 0 && $3 > 0 { print $2 - $3 }' "$O/lag.txt" | dist)"
  echo "lag blocks (outside pauses): $(awk '$2 >= 0 && $3 > 0 && $4 == 0 { print $2 - $3 }' "$O/lag.txt" | dist)"
  # ms: first sample at which each node's head reached a height
  awk -v f="$FIRST" '$2 >= 0 && $3 > 0 {
      for (h = (lr ? lr + 1 : f); h <= $2; h++) r[h] = $1; if ($2 > lr) lr = $2
      for (h = (ll ? ll + 1 : f); h <= $3; h++) { l[h] = $1; p[h] = $4 }; if ($3 > ll) ll = $3 }
    END { for (h in l) if (h in r && h > f + 2) print l[h] - r[h], p[h] }' "$O/lag.txt" > "$O/lagms.txt"
  echo "lag ms behind the Rust RPC (all heights): $(awk '{ print $1 }' "$O/lagms.txt" | dist)"
  echo "lag ms behind the Rust RPC (outside pauses): $(awk '$2 == 0 { print $1 }' "$O/lagms.txt" | dist)"
  echo "import us per block: $(awk '$1 == "blk" { for (i = 4; i <= NF; i++) if ($i ~ /^us=/) print substr($i, 4) }' "$O/follow.log" | dist)"
  echo "block timestamp to import ms: $(awk '$1 == "blk" { for (i = 4; i <= NF; i++) if ($i ~ /^lag_ms=/) print substr($i, 8) }' "$O/follow.log" | tail -n +3 | dist)"
  echo "follower blk lines: $(grep -c '^blk ' "$O/follow.log" || true), not all_ok: $(grep '^blk ' "$O/follow.log" | grep -c -v 'exec=ok gas=ok rcpt=ok bloom=ok' || true), reorgs noted: $(grep -c reorg "$O/fetch.log" || true)"
  # the RPC's window and the trace capture ring, from the last summary line
  S=$(grep '^summary' "$O/follow.log" | tail -1)
  echo "rpc window: $(echo "$S" | grep -o 'rpc_oldest=.*' || echo none)$(echo "$S" | awk '{ for (i = 1; i <= NF; i++) { split($i, a, "="); v[a[1]] = a[2] } }
    v["trace_blocks"] > 0 { printf ", trace bytes per block %d", v["trace_bytes"] / v["trace_blocks"] }
    v["rpc_blocks"] > 0 { printf ", block ring bytes per block %d", v["rpc_bytes"] / v["rpc_blocks"] }')"
  echo "rounds: $rounds, failed: $failed, fetcher restarts: $restarts, oracle answers left out (differing, Rust head past H): $(awk '{ s += $1 } END { print s + 0 }' "$O/oracle_skipped")"
}
# a round runs in a child (set -e holds there) so that a failed one ends
# only itself: the fetcher is resumed and the blocks are left unchecked
try_round() { # first last
  rm -f "$O/catch"
  ( round "$1" "$2" ) 2>> "$O/rounds.log" & RP=$!
  # a trapped signal ends the wait while the round runs on: wait again
  while :; do
    rc=0; wait "$RP" || rc=$?
    [ "$rc" -gt 128 ] && [ -d "/proc/$RP" ] || break
  done
  kill -CONT "$SP" 2> /dev/null || true
  if [ -s "$O/catch" ]; then CATCH=$(cat "$O/catch"); else CATCH=$(num "$RPC" 2> /dev/null || echo 0); fi
  if [ "$rc" = 0 ]; then tail -1 "$O/rounds.log" >&2
  else failed=$((failed + 1)); echo "live: round $1..$2 failed ($rc): $(grep . "$O/rounds.log" | tail -1)" | tee -a "$O/mismatch.txt" >&2; fi
}
T0=$(now); PREV=$((FIRST - 1)); n=0; rounds=0; failed=0; restarts=0; CATCH=0
while :; do
  [ -z "$STOP" ] || { echo "live: stopped" >&2; break; }
  h=$(tlhead)
  if [ "$FC" = 0 ] && gone "$SP"; then
    restarts=$((restarts + 1)); echo "live: fetcher exited ($(tail -1 "$O/fetch.log")), restart $restarts from $((h + 1))" >&2
    fetcher $((h + 1)) 0
  fi
  # the pause's samples end once the follower is back at Rust's head then
  [ ! -f "$O/inround" ] || [ "$h" -lt "$CATCH" ] || rm -f "$O/inround"
  if [ "$EVERY" = 0 ]; then
    if [ "$h" -ge $((FIRST + COUNT - 1)) ]; then try_round "$FIRST" $((FIRST + COUNT - 1)); break; fi
  elif [ "$h" -ge $((PREV + EVERY)) ]; then
    F=$((PREV + 1)); [ $((h - F + 1)) -le "$WINDOW" ] || F=$((h - WINDOW + 1))
    try_round "$F" "$h"; PREV=$h; rounds=$((rounds + 1))
    [ "$ROUNDS" = 0 ] || [ "$rounds" -lt "$ROUNDS" ] || break
    [ "$COUNT" = 0 ] || [ "$h" -lt $((FIRST + COUNT - 1)) ] || break
  fi
  [ "$DURATION" = 0 ] || [ $(( ($(now) - T0) / 1000 )) -lt "$DURATION" ] || break
  if [ "$h" = "${LASTH:-x}" ]; then n=$((n + 1)); else n=0; fi; LASTH=$h
  [ "$n" -lt 2400 ] || { echo "live: follower stuck at $h" >&2; tail -5 "$O/follow.log" >&2; break; }
  sleep 0.25
done
report | tee "$O/report.txt"
[ ! -s "$O/mismatch.txt" ] || { echo "first mismatches:"; head -40 "$O/mismatch.txt" | cut -c1-600; }
