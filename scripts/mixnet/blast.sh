#!/usr/bin/env bash
# Pre-signed transaction blast: the offered rate a devnet's RPCs take when
# signing is not in the way. Every transaction is signed before the timed
# window, offline (drivers/node_load.tl, one process per group of senders,
# SIGNERS at once), and the signed groups are kept: a later run with the
# same chain nonces and settings (a fresh devnet from the same genesis, or
# the sink) reuses them instead of signing again. Then SENDERS
# drivers/loadgen.tl processes run side by side, each over CONNS raw
# HTTP/1.1 keep-alive connections holding up to DEPTH pipelined requests
# of BATCH eth_sendRawTransaction calls each, with RATE/SENDERS tx/s
# (RATE 0: as fast as the RPCs answer). Sender i sends the groups g with
# g mod SENDERS = i, to RPC i mod (number of RPCs), so each account's
# transactions go in nonce order to one RPC.
# The defaults keep the generator from being the ceiling against tl
# validators: a tl validator's RPC (node/rpc_fw.tl) answers a request only
# once its own thread has admitted every call of it, between its block
# steps (its event-loop front workers keep every request in flight meanwhile),
# so a sender's rate is its requests in flight times BATCH over that wait
# (100 ms and more while the validator executes). The old defaults (4
# senders, 8 connections, depth 2, batch 100: 200 calls in admission per
# validator) offered ~20-25k tx/s whatever RATE asked; now 12 senders an
# RPC (each one blocked writer at most: loadgen's writes block), 2
# connections, depth 2, batch 500, and one signed group a sender (its file
# a link, not a copy). BLAST_CPUS (a taskset list) pins the senders, so
# they can run on cores the validators don't (pin those away yourself).
# Open loop (RATE > 0): the senders write at RATE whatever the answers,
# up to their calls in flight, SENDERS * CONNS * DEPTH * BATCH; DEPTH
# (default) is then set so those cover RATE for WAIT_MS (default 2000) of
# answer wait, at most 64. Closed loop ("max", RATE 0): as fast as the RPCs
# answer, so the offered rate is the calls in flight over the answer wait.
# Either way the summary says which side was the limit: wait_ms= (the
# senders' mean write-to-answer wait: the node's admission), short= (tx the
# rate asked but never written: every request in flight was waiting on the
# node) and cap= (calls in flight * 1000 / wait_ms: the most this many in
# flight can offer at that wait). Against drivers/loadsink.tl one loadgen
# writes ~2.7-4.2M tx/s from one core (docs/ARCHITECTURE.md, "Load
# generator ceiling"), so short > 0 or offered = cap against a node is the
# node's intake, not the generator.
# Each second's answers are kept (BLAST_DIR/acc: "<unix> <sent> <ok>
# <err>", every sender summed), so a caller can take the accepted rate
# over its own window; acc= below is it over the steady seconds (the
# first 5 and the last left out).
# Senders are the generate-localnet mnemonic accounts FIRST..FIRST+ACCOUNTS-1
# (fund them first: scripts/mixnet/fund.sh); account k is in group
# k mod NGROUPS and signs PER transactions (default RATE * SECS / ACCOUNTS,
# at least 1; with RATE 0, 50), from the chain's pending nonces (protocol;
# 2D keys 1..4 and the access key read as scripts/mixnet/load.sh does),
# with load.sh's MIX weights (default "1": only EIP-1559 TIP-20 transfers,
# the cheapest to check).
# OFFLINE=1 reads nothing from the chain (chain id CHAIN_ID, every nonce
# 0, no landed count): for drivers/loadsink.tl (scripts/mixnet/sink.sh),
# which answers every call and keeps nothing, to measure the loader alone.
# Prints the signing time, each loadgen's T line ("blast sender <i> T ..."),
# the first error answers, then
#   blast offered=<tx/s written: the senders' own rates, summed>
#         sent=<n> ok=<accepted> err=<refused> sign_s=<s> signed=<fresh|reused>
#         send_ms=<ms, the longest sender's first write to last answer>
#         wall=<sent / send_ms, tx/s> cpu_s=<the senders' user + system s>
#         per_cpu=<sent / cpu_s> landed=<transactions in the blocks from the
#         first send to SETTLE s after the last> blocks=<n> nulls=<blocks
#         the RPC answered null for, evicted from its block ring: landed= is
#         then too low, and a WARNING line says so> [landed_log=<txs>/<blocks>/
#         <unmatched>: the same heights counted from the tl validators' logs
#         under MIXNET/run (scripts/mixnet/landed.sh); unmatched blocks were
#         built by tempo validators, their txs not in it] acc=<tx/s the RPCs
#         answered ok, over the steady seconds> wait_ms=<the senders' mean
#         write-to-answer wait> wait_max=<ms> short=<tx the rate asked but
#         not written> inflight=<calls> cap=<inflight * 1000 / wait_ms>
#   blast acc steady_s=<n> sent_ps= acc_ps= err_ps= acc_p10= acc_p50= acc_max=
# usage: scripts/mixnet/blast.sh [rpc url[,rpc url..]] [seconds, default 30]
# env: MIXNET (default ~/mixnet/net; the rpcs default to all its tempo
#      validators'), RATE (total tx/s, default 0), ACCOUNTS (default 400),
#      FIRST (default 10), PER, SENDERS (default 12 an RPC), CONNS (per
#      sender, default 2), DEPTH (requests in flight per connection, 1..64,
#      default 2; with RATE > 0, enough for WAIT_MS of answer wait), BATCH (default 500, at most 4096: a front worker's
#      RFR_MAXB), NGROUPS (default SENDERS; at least SENDERS, at most
#      ACCOUNTS / 2), SIGNERS (default nproc), BLAST_CPUS, MIX, TOKEN (default
#      pathUSD), FEE_TOKEN (default 0x20c0..01), GAS (default 300000),
#      MAXFEE (default 20 gwei), VALID (default 3600), SETTLE (default 10), WAIT_MS,
#      BLAST_DIR (default MIXNET/blast), SIGN_DIR (the signed groups, default
#      BLAST_DIR/sig), OFFLINE, CHAIN_ID (default 1337), MNEMONIC
set -u
D=$(cd "$(dirname "$0")" && pwd); R=$(cd "$D/../.." && pwd)
MIXNET=${MIXNET:-$HOME/mixnet/net}
RPCS=${1:-}; SECS=${2:-30}; OFFLINE=${OFFLINE:-0}
if [ -z "$RPCS" ]; then
  for d in "$MIXNET"/run/*; do [ -f "$d/rpc" ] && [ "$(cat "$d/kind")" = tempo ] && RPCS="$RPCS${RPCS:+,}$(cat "$d/rpc")"; done
fi
[ -n "$RPCS" ] || { echo "blast.sh: no rpc" >&2; exit 2; }
RPC=${RPCS%%,*}
# the RPCs as a.b.c.d:port, in order
ADDRS=()
for u in ${RPCS//,/ }; do
  HP=${u#http://}; HP=${HP%%/*}; H=${HP%:*}; P=${HP##*:}
  [ "$H" = localhost ] && H=127.0.0.1
  case $H in *[!0-9.]*) H=$(getent ahostsv4 "$H" | awk 'NR == 1 { print $1 }') ;; esac
  ADDRS+=("$H:$P")
done
RATE=${RATE:-0}; ACCOUNTS=${ACCOUNTS:-400}; FIRST=${FIRST:-10}
# default senders: 12 an RPC, as many as ACCOUNTS allows (2 accounts a group)
DS=$((12 * ${#ADDRS[@]})); [ "$DS" -le $(( ${ACCOUNTS:-400} / 2 )) ] || DS=$(( ${ACCOUNTS:-400} / 2 / ${#ADDRS[@]} * ${#ADDRS[@]} )); [ "$DS" -ge 1 ] || DS=1
SENDERS=${SENDERS:-$DS}; CONNS=${CONNS:-2}; BATCH=${BATCH:-500}; MIX=${MIX:-1}; WAIT_MS=${WAIT_MS:-2000}
# open loop: enough requests in flight for RATE over WAIT_MS of answer wait
DD=2; if [ "$RATE" -gt 0 ]; then DD=$(( (RATE * WAIT_MS / 1000 + SENDERS * CONNS * BATCH - 1) / (SENDERS * CONNS * BATCH) )); [ "$DD" -ge 2 ] || DD=2; [ "$DD" -le 64 ] || DD=64; fi
DEPTH=${DEPTH:-$DD}
[ "$DEPTH" -ge 1 ] && [ "$DEPTH" -le 64 ] || { echo "blast.sh: DEPTH $DEPTH not in 1..64" >&2; exit 2; }
SIGNERS=${SIGNERS:-$(nproc)}; NGROUPS=${NGROUPS:-$SENDERS}; BLAST_CPUS=${BLAST_CPUS:-}
[ "$NGROUPS" -ge "$SENDERS" ] || NGROUPS=$SENDERS
[ "$NGROUPS" -le $((ACCOUNTS / 2)) ] || NGROUPS=$((ACCOUNTS / 2))
[ "$NGROUPS" -ge "$SENDERS" ] && [ "$NGROUPS" -ge 1 ] || { echo "blast.sh: ACCOUNTS $ACCOUNTS too few for $SENDERS senders (2 a group)" >&2; exit 2; }
[ $(( (ACCOUNTS + NGROUPS - 1) / NGROUPS )) -le 1024 ] || { echo "blast.sh: more than 1024 accounts a group: raise NGROUPS" >&2; exit 2; }
if [ "$RATE" -gt 0 ]; then PER=${PER:-$(( (RATE * SECS + ACCOUNTS - 1) / ACCOUNTS ))}; else PER=${PER:-50}; fi
[ $(( (ACCOUNTS + NGROUPS - 1) / NGROUPS * PER )) -le 1000000 ] || { echo "blast.sh: more than 1M transactions a group: raise NGROUPS" >&2; exit 2; }
set -- $MIX 0 0 0 0 0 0 0 0; MIX6="$1 $2 $3 $4 $5 $6"; MIXX="$7 $8"; TIMED=$(( $4 + $5 )); KEYED=$(( $3 + $7 ))
TOKEN=${TOKEN:-0x20c0000000000000000000000000000000000000}
FEE_TOKEN=${FEE_TOKEN:-0x20c0000000000000000000000000000000000001}
GAS=${GAS:-300000}; VALID=${VALID:-3600}; SETTLE=${SETTLE:-10}; MAXFEE=${MAXFEE:-20000000000}
MNEMONIC=${MNEMONIC:-test test test test test test test test test test test junk}
W=${BLAST_DIR:-$MIXNET/blast}; mkdir -p "$W"; SD=${SIGN_DIR:-$W/sig}
rm -f "$W"/tx[0-9]* "$W"/out[0-9]* "$W"/err[0-9]* "$W"/acc   # an earlier run's, with other SENDERS
build() { # build <out> <files under src-tl>
  local o=$1; shift
  [ -x "$o" ] && return 0
  for x in "$@"; do cat "$R/src-tl/$x"; printf '\n\034'; done |
    nice -n 10 "$R/seed/tlc" build0 > "$o.tmp" && chmod +x "$o.tmp" && mv "$o.tmp" "$o" || { echo "blast.sh: build of $o failed" >&2; exit 1; }
}
build "$W/node_load" rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl \
  crypto/secp256k1_sign.tl drivers/node_load.tl
build "$W/loadgen" rt.tl lib/mem.tl lib/layout.tl node/hex.tl sys.tl drivers/loadgen.tl
rpc() { curl -sf -m "${2:-20}" -X POST -H 'content-type: application/json' --data @"$1" "$RPC"; }
q1() { curl -sf -m 10 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[${2:-}]}" "$RPC" | jq -r .result; }
if [ "$OFFLINE" = 1 ]; then CID=${CHAIN_ID:-1337}
else CID=$(printf '%d' "$(q1 eth_chainId)") || { echo "blast.sh: rpc $RPC down" >&2; exit 1; }; fi
# keys, kept across runs: "<key> <address> <access key> <its address>"
KF=$W/keys-$FIRST-$ACCOUNTS
if [ ! -s "$KF" ]; then
  seq 0 $((ACCOUNTS - 1)) | xargs -P "$SIGNERS" -I{} sh -c '
    k=$(cast wallet private-key "$1" $(($2 + {}))); a=$(cast wallet address --private-key "$k")
    ak=$(cast keccak "$k"); aa=$(cast wallet address --private-key "$ak"); echo "{} $k $a $ak $aa"' _ "$MNEMONIC" "$FIRST" |
    sort -n | cut -d' ' -f2- > "$KF.tmp" && mv "$KF.tmp" "$KF"
fi
[ "$(wc -l < "$KF")" = "$ACCOUNTS" ] || { echo "blast.sh: keys incomplete" >&2; exit 1; }
# the chain's nonces, as load.sh's chain_nonces: "<sender> <protocol> <key1>
# .. <key4> <access key 2 when the chain has it, else 0>", 500 senders a
# request (the protocol nonce alone when MIX has no 2D-key or access-key
# transactions)
NM=0x4e4f4e4345000000000000000000000000000000
KC=0xaaaaaaaa00000000000000000000000000000000
if [ "$OFFLINE" = 1 ]; then
  seq 0 $((ACCOUNTS - 1)) | awk '{ print $1, 0, 0, 0, 0, 0, 0 }' > "$W/chain"
else
  rm -f "$W"/nq.*.json
  awk -v nm="$NM" -v kc="$KC" -v w="$W" -v n="$ACCOUNTS" -v keyed="$KEYED" '{
    a = tolower(substr($2, 3)); id = (NR - 1) * 6; f = sprintf("%s/nq.%05d.json", w, int((NR - 1) / 500))
    printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getTransactionCount\",\"params\":[\"%s\",\"pending\"]}", ((NR - 1) % 500 ? "," : "["), id, $2 > f
    if (keyed) for (j = 1; j <= 4; j++) printf ",{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_call\",\"params\":[{\"to\":\"%s\",\"data\":\"0x89535803000000000000000000000000%s%064x\"},\"latest\"]}", id + j, nm, a, j > f
    if (keyed) printf ",{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_call\",\"params\":[{\"to\":\"%s\",\"data\":\"0xbc298553000000000000000000000000%s000000000000000000000000%s\"},\"latest\"]}", id + 5, kc, a, tolower(substr($4, 3)) > f
    if (NR % 500 == 0 || NR == n) { printf "]" > f; close(f) }
  }' "$KF"
  for f in "$W"/nq.*.json; do rpc "$f" 60 | jq -c '.[]' || echo '{"id":-1}'; done | jq -r 'select(.id >= 0) | "\(.id) \(.result // "x")"' | sort -n |
    awk -v keyed="$KEYED" 'function hx(s,  i, v) { s = tolower(s); sub(/^0x/, "", s); v = 0
        for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
        return v }
      { k = int($1 / 6)
        if ($1 % 6 == 5) x = ($2 == "x" ? 0 : (substr($2, 3 + 128, 64) ~ /[1-9a-f]/ ? 2 : 0)); else x = ($2 == "x" ? 0 : hx($2))
        v[k] = v[k] " " x } END { for (k in v) print k v[k] (keyed ? "" : " 0 0 0 0 0") }' | sort -n > "$W/chain"
fi
[ "$(wc -l < "$W/chain")" = "$ACCOUNTS" ] || { echo "blast.sh: nonce read incomplete" >&2; exit 1; }
NOW=$(date +%s); FRESH=$(( NOW * 1000 ))
paste -d ' ' "$KF" "$W/chain" | awk -v f="$FRESH" '{ print "K", $1, $2, $6, $7, $8, $9, $10, f, $3, $4, $11 }' > "$W/k"
# the signed groups' key: everything they depend on (the clock only when
# MIX has fresh-key or expiring transactions)
SIGKEY=$( { echo "$CID $MAXFEE $GAS $VALID $MIX6 $MIXX $TOKEN $FEE_TOKEN $PER $NGROUPS"; sha256sum < "$W/node_load"
  if [ "$TIMED" -gt 0 ]; then echo "$NOW"; cat "$W/k"; else awk '{ $9 = ""; print }' "$W/k"; fi; } | sha256sum | cut -c1-16)
G=$SD/$SIGKEY
t0=$(date +%s.%N)
if [ -f "$G/done" ]; then SIGNED=reused
else
  SIGNED=fresh; rm -rf "$G"; mkdir -p "$G"
  awk -v n="$NGROUPS" -v g="$G" '{ print > (g "/k" ((NR - 1) % n)) }' "$W/k"
  sign() { # sign <now> <group...>: the groups, SIGNERS at once, on that clock
    s_now=$1; shift
    printf '%s\n' "$@" | xargs -P "$SIGNERS" -I{} sh -c '
      c=$(( $(wc -l < "$1/k{}") * $2 ))
      { echo "C $3 $4 $5 $6 $c $(({} * 100000000)) $7"; cat "$1/k{}"; } | nice -n 5 "$8" | grep "^X " > "$1/tx{}"' _ \
      "$G" "$PER" "$CID" "$MAXFEE" "$GAS" "$s_now" "$VALID $MIX6 $TOKEN $FEE_TOKEN $MIXX" "$W/node_load"
  }
  # an expiring nonce's valid_before is the signing clock plus VALID (at
  # most 300 s ahead of its block from T11), and signing every group fresh
  # took 250 s on a 12-CPU box (RATE 60000, SECS 60): signed on the clock
  # signing started at, half the blast had expired before it was sent. So
  # timed groups are signed on the clock signing ends at, estimated from
  # group 0 signed alone (signed again with the others)
  SNOW=$NOW
  if [ "$TIMED" -gt 0 ] && [ "$NGROUPS" -gt 1 ]; then
    a=$(date +%s.%N); sign "$NOW" 0; b=$(date +%s.%N)
    SNOW=$(awk -v a="$a" -v b="$b" -v g="$NGROUPS" -v p="$SIGNERS" 'BEGIN { printf "%d", b + (b - a) * int((g + p - 1) / p) * 1.1 + 1 }')
  fi
  sign "$SNOW" $(seq 0 $((NGROUPS - 1)))
  n=$(cat "$G"/tx* | wc -l)
  [ "$n" = $((ACCOUNTS * PER)) ] || { echo "blast.sh: signed $n of $((ACCOUNTS * PER))" >&2; exit 1; }
  touch "$G/done"
fi
SIGN=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }')
# each sender's file: its groups, one after another (one group: linked)
s=0
while [ "$s" -lt "$SENDERS" ]; do
  if [ $((s + SENDERS)) -ge "$NGROUPS" ]; then ln -f "$G/tx$s" "$W/tx$s" 2> /dev/null || cp "$G/tx$s" "$W/tx$s"
  else
    g=$s; : > "$W/tx$s"
    while [ "$g" -lt "$NGROUPS" ]; do cat "$G/tx$g" >> "$W/tx$s"; g=$((g + SENDERS)); done
  fi
  s=$((s + 1))
done
echo "blast: rpcs=${ADDRS[*]} chain=$CID senders=$SENDERS conns=$CONNS depth=$DEPTH batch=$BATCH cpus=${BLAST_CPUS:-any} rate=$RATE accounts=$ACCOUNTS groups=$NGROUPS per=$PER mix=[$MIX6 $MIXX] signed=$(cat "$W"/tx[0-9]* | wc -l) $SIGNED in ${SIGN}s clock=${SNOW:-$NOW}"
B0=0; [ "$OFFLINE" = 1 ] || B0=$(printf '%d' "$(q1 eth_blockNumber)")
times > "$W/times1"
# client-completeness: begin
# Wait for EVERY owned sender even if an earlier one fails. Never aggregate
# surviving senders as though they were the complete offered workload.
blast_wait_clients() {
  local s=0 failed=0 status pid
  for pid in "${pids[@]}"; do
    if wait "$pid"; then status=0; else status=$?; fi
    if [ "$status" -ne 0 ]; then
      echo "blast.sh: sender $s exited $status" >&2
      failed=1
    fi
    if ! awk '
      BEGIN { n=split("sent ok err batches ms offered acked wait_ms wait_max short wr_bytes wr_calls wr_reqs wr_txs wr_retry0 wr_retryp wr_pbytes wr_rreqs wr_rtxs wr_preqs wr_ptxs wr_sat", keys, " ") }
      $1 == "T" {
        count++; if (NF != n + 1) bad=1
        for (i=1; i<=n; i++) {
          parts=split($(i+1), kv, "=")
          if (parts != 2 || kv[1] != keys[i] || kv[2] !~ /^[0-9]+$/) bad=1
          v[keys[i]]=kv[2]
        }
        if (v["ms"] < 1 || v["wr_sat"] != 0 || v["sent"] != v["ok"] + v["err"] ||
            v["wr_reqs"] != v["batches"] || v["wr_txs"] != v["sent"]) bad=1
      }
      END { exit (count != 1 || bad) }
    ' "$W/out$s"; then
      echo "blast.sh: sender $s missing or invalid final totals" >&2
      failed=1
    fi
    s=$((s + 1))
  done
  [ "$s" -eq "$SENDERS" ] && [ "$failed" -eq 0 ]
}
# client-completeness: end
pids=()
s=0
while [ "$s" -lt "$SENDERS" ]; do
  ${BLAST_CPUS:+taskset -c "$BLAST_CPUS"} "$W/loadgen" "${ADDRS[$((s % ${#ADDRS[@]}))]}" "$W/tx$s" "$CONNS" "$BATCH" $(( RATE / SENDERS )) "$SECS" "$DEPTH" > "$W/out$s" 2> "$W/err$s" &
  pids+=("$!")
  s=$((s + 1))
done
blast_wait_clients || exit 1
times > "$W/times2"
# the children's user + system seconds: times' second line, "XmY.YYYs XmY.YYYs"
cpu() { awk 'NR == 2 { s = 0; for (i = 1; i <= 2; i++) { split($i, p, "m"); s += p[1] * 60 + p[2] }; printf "%.2f", s }' "$1"; }
CPU=$(awk -v a="$(cpu "$W/times1")" -v b="$(cpu "$W/times2")" 'BEGIN { printf "%.2f", b - a }')
B1=$B0; LANDED=0; NULLS=0; LLOG=
if [ "$OFFLINE" != 1 ]; then
  sleep "$SETTLE"
  B1=$(printf '%d' "$(q1 eth_blockNumber)")
fi
s=0
while [ "$s" -lt "$SENDERS" ]; do echo "blast sender $s $(grep '^T ' "$W/out$s")"; s=$((s + 1)); done
cat "$W"/err[0-9]* | head -c 600; echo
# each second's answers, every sender summed, then the steady seconds'
cat "$W"/out[0-9]* | awk '$1 == "B" { for (i = 3; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
    s[$2] += v["sent"]; o[$2] += v["ok"]; e[$2] += v["err"] } END { for (t in s) print t, s[t], o[t], e[t] }' | sort -n > "$W/acc"
ACCL=$(awk '{ t[NR] = $1; s[NR] = $2; o[NR] = $3; e[NR] = $4 } END { a = 6; b = NR - 1; if (b < a) { a = 1; b = NR }
    for (i = a; i <= b; i++) { n++; ss += s[i]; so += o[i]; se += e[i]; v[n] = o[i] }
    for (i = 2; i <= n; i++) { x = v[i]; for (j = i - 1; j >= 1 && v[j] > x; j--) v[j + 1] = v[j]; v[j + 1] = x }
    if (n) printf "steady_s=%d sent_ps=%.0f acc_ps=%.0f err_ps=%.0f acc_p10=%d acc_p50=%d acc_max=%d", n, ss / n, so / n, se / n, v[int(n * 0.1) + 1], v[int(n * 0.5) + 1], v[n]
    else printf "steady_s=0 sent_ps=0 acc_ps=0 err_ps=0 acc_p10=0 acc_p50=0 acc_max=0" }' "$W/acc")
echo "blast acc $ACCL"
ACC=$(echo "$ACCL" | tr ' ' '\n' | sed -n 's/^acc_ps=//p')
if [ "$B1" -gt "$B0" ]; then
  seq $((B0 + 1)) "$B1" | awk 'BEGIN { printf "[" } { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockTransactionCountByNumber\",\"params\":[\"0x%x\"]}", (NR > 1 ? "," : ""), $1, $1 } END { printf "]" }' > "$W/bq.json"
  # a null count (the block gone from the RPC's ring) is counted, not taken
  # as 0: landed= is then a lower bound, and nulls= says by how many blocks
  rpc "$W/bq.json" 60 > "$W/bq.out" || echo '[]' > "$W/bq.out"
  LANDED=$(jq '[.[] | .result // "0x0" | ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end))] | add // 0' "$W/bq.out")
  NULLS=$(( B1 - B0 - $(jq '[.[] | select(.result != null)] | length' "$W/bq.out" 2> /dev/null || echo 0) ))
  [ "$NULLS" = 0 ] || echo "blast: WARNING $NULLS of $((B1 - B0)) blocks answered null (evicted from the RPC's block ring?): landed=$LANDED is too low"
  # the tl validators' own count of the same heights (scripts/mixnet/landed.sh)
  if ls "$MIXNET"/run/v*/out > /dev/null 2>&1; then
    LLOG=$(sh "$D/landed.sh" "$MIXNET" $((B0 + 1)) "$B1" | awk '{ for (i = 2; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] } printf "%d/%d/%d", v["txs"], v["blocks"], v["unmatched"] }')
  fi
fi
cat "$W"/out[0-9]* | awk -v fl=$((SENDERS * CONNS * DEPTH * BATCH)) -v acc="${ACC:-0}" -v sign="$SIGN" -v signed="$SIGNED" -v cpu="$CPU" -v landed="$LANDED" -v blocks=$((B1 - B0)) -v nulls="$NULLS" -v llog="$LLOG" '$1 == "T" {
    for (i = 2; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
    sent += v["sent"]; ok += v["ok"]; err += v["err"]; off += v["offered"]; if (v["ms"] > ms) ms = v["ms"]
    n++; w += v["wait_ms"]; if (v["wait_max"] > wm) wm = v["wait_max"]; short += v["short"] }
  END { if (ms < 1) ms = 1; wa = (n ? w / n : 0); cap = (wa > 0 ? fl * 1000 / wa : 0)
    printf "blast offered=%d sent=%d ok=%d err=%d sign_s=%s signed=%s send_ms=%d wall=%d cpu_s=%s per_cpu=%d landed=%d blocks=%d nulls=%d%s acc=%d wait_ms=%d wait_max=%d short=%d inflight=%d cap=%d\n",
      off, sent, ok, err, sign, signed, ms, sent * 1000 / ms, cpu, (cpu > 0 ? sent / cpu : 0), landed, blocks, nulls, (llog != "" ? " landed_log=" llog : ""), acc, wa, wm, short, fl, cap }'
