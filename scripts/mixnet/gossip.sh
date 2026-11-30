#!/usr/bin/env bash
# Transaction gossip between tempolang validators in a mixed devnet, and
# none toward the tempo (Rust) validators. Brings up a devnet from a
# generate-localnet directory (scripts/mixnet/up.sh, VALS: by default 4
# tempo and 2 full-state tl validators of the 7-slot localnet) with
# TL_HTTP=1 (each tl validator serves its JSON-RPC on its slot's HTTP port)
# and TL_GOSSIP=1 (each gets "G <ed25519 key>" lines naming every other tl
# validator), waits until every tl validator answers RPC and proposes, then
# runs scripts/mixnet/load.sh against the first tl validator's RPC alone
# (TL_DEVP2P=0: no devp2p, scripts/mixnet/devp2p.sh checks that)
# (RATE tx/s for SECS seconds, KEEP=1). tempo nodes never see these
# transactions (the tl node speaks no devp2p), so each can only land in a
# block a tl validator proposed: the first one's own, or, by gossip,
# another's. After the load (and up to WAIT seconds more) every
# transaction sent must have a receipt with status 1 on a tempo validator's
# RPC, at or below its finalized height, in a block whose digest one of
# the tl validators printed as its own proposal ("P <view> <number>
# <digest> t=..."), and at least one must be in another tl validator's
# block. The tempo validators must keep every connection: no "invalid"
# message counted on their consensus metrics (commonware's
# messages_received{message="invalid"}, which a message on an unregistered
# channel such as 6 counts before the connection is dropped) and no
# "invalid channel" in their logs, and their finalized head must advance
# during the load. Prints
#   mixgossip sent=<n> accepted=<n> landed=<n> ok=<status 1> finalized=<n>
#             own=<in the target's blocks> other=<in another tl's blocks>
#             blocks=<distinct> tempo_invalid=<n> tempo_log_drops=<n> secs=<run>
# and the tl validators' gossip counters (out/in/admitted), then exits 0
# when all of that holds, 1 otherwise; the devnet is stopped and its data
# removed after (KEEP_NET=1 keeps it running). Wrap a run on a shared host
# in flock ~/lanes/tlnet.lock (the localnet's ports are fixed).
# usage: scripts/mixnet/gossip.sh <localnet dir> [seconds, default 60]
# env: VALS (default "tempo tempo tempo tempo tl tl"; the other slots stay
#      offline), RATE (default 10), ACCOUNTS (default 8), WAIT (default
#      120), MIXNET (default a fresh directory under /tmp), TEMPO_BIN,
#      TL_VAL_BIN (as up.sh), MIX (load.sh's), TL_GOSSIP (up.sh's; 0 runs
#      the same load without gossip, and the "other" check is skipped)
set -u
D=$(cd "$(dirname "$0")" && pwd)
L=${1:?usage: gossip.sh <localnet dir> [seconds]}; SECS=${2:-60}
T0=$(date +%s)
export MIXNET=${MIXNET:-$(mktemp -d /tmp/mixgossip.XXXXXX)}
export VALS=${VALS:-tempo tempo tempo tempo tl tl} FOLS=${FOLS-} TL_HTTP=1 TL_GOSSIP=${TL_GOSSIP:-1} TL_DEVP2P=0
RATE=${RATE:-10}; ACCOUNTS=${ACCOUNTS:-8}; WAIT=${WAIT:-120}
W=$MIXNET/gossip; mkdir -p "$W"
# the nodes' logs are kept in MIXNET/gossip/logs when the devnet goes
cleanup() {
  [ "${KEEP_NET:-0}" = 1 ] && return
  sh "$D/down.sh" > /dev/null 2>&1; mkdir -p "$W/logs"
  for d in "$MIXNET"/run/*; do [ -f "$d/log" ] && cp "$(cat "$d/log")" "$W/logs/${d##*/}.log" 2> /dev/null; done
  RESET=1 sh "$D/down.sh" > /dev/null 2>&1
}
trap cleanup EXIT
sh "$D/up.sh" "$L" > "$W/up.log" 2>&1 || { echo "gossip: up.sh failed"; cat "$W/up.log"; exit 1; }
TLS=(); TEMPOS=()
for d in "$MIXNET"/run/*; do
  [ "$(cat "$d/role")" = validator ] || continue
  k=$(cat "$d/kind")
  if [ "$k" = tl-validator ] && [ -f "$d/http" ]; then TLS+=("$(basename "$d")"); fi
  if [ "$k" = tempo ]; then TEMPOS+=("$(basename "$d")"); fi
done
[ ${#TLS[@]} -ge 2 ] && [ ${#TEMPOS[@]} -ge 1 ] || { echo "gossip: VALS needs a tempo validator and two tl validators"; exit 1; }
TL=${TLS[0]}; TLRPC=$(cat "$MIXNET/run/$TL/http"); TEMPO=$(cat "$MIXNET/run/${TEMPOS[0]}/rpc")
logp() { cat "$MIXNET/run/$1/log"; }
logf() { cat "$(logp "$1")" 2> /dev/null; }
q() { curl -sf -m 10 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":[${3:-}]}" "$1" | jq -r '.result // empty' 2> /dev/null; }
fin() { local h; h=$(q "$1" eth_getBlockByNumber '"finalized",false' | jq -r '.number // "0x0"' 2> /dev/null); printf '%d' "${h:-0x0}" 2> /dev/null || echo 0; }
# a tempo validator's count of messages on unregistered channels (its
# consensus metrics on its consensus port + 2)
invalid() {
  local p; p=$(awk '{ print $1 }' "$MIXNET/run/$1/ports")
  curl -sf -m 10 "http://127.0.0.1:$((p + 2))/metrics" | awk '/messages_received/ && /message="invalid"/ && $1 !~ /^#/ { s += $NF } END { print s + 0 }'
}
# every tl validator caught up, serving RPC and proposing (up to 10
# minutes: each fetches the chain's history first)
t=0
for n in "${TLS[@]}"; do
  u=$(cat "$MIXNET/run/$n/http")
  until [ -n "$(q "$u" eth_blockNumber)" ] && grep -q '^P [0-9]* [0-9]* ' "$(logp "$n")" 2> /dev/null; do
    sleep 2; t=$((t + 2))
    [ $t -lt 600 ] || { echo "gossip: $n not proposing or no RPC at $u after ${t}s"; tail -5 "$(logp "$n")"; exit 1; }
  done
done
echo "gossip: ${TLS[*]} serve RPC and propose after ${t}s; load to $TL ($TLRPC); tempo finalized $(fin "$TEMPO")"
for n in "${TLS[@]}"; do grep -m1 'gossip to' "$(logp "$n")" | sed "s/^/  $n: /"; done
F0=$(fin "$TEMPO")
LOAD_DIR=$W/load KEEP=1 RATE=$RATE ACCOUNTS=$ACCOUNTS bash "$D/load.sh" "$TLRPC" "$SECS" > "$W/load.log" 2>&1
grep '^load summary\|^load:' "$W/load.log"
[ -s "$W/load/sent" ] || { echo "gossip: nothing sent"; tail -5 "$W/load.log"; exit 1; }
awk '{ print $5 }' "$W/load/sent" | while read -r x; do cast keccak "$x"; done > "$W/hashes"
nerr=$(grep -c . "$W/load/errors" 2> /dev/null); nerr=${nerr:-0}
receipts() {
  rm -f "$W"/hb.*; split -l 200 "$W/hashes" "$W/hb."
  : > "$W/rc"
  for b in "$W"/hb.*; do
    awk 'BEGIN { printf "[" } { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"%s\"]}", (NR > 1 ? "," : ""), NR, $1 } END { printf "]" }' "$b" > "$W/rq.json"
    curl -sf -m 30 -X POST -H 'content-type: application/json' --data @"$W/rq.json" "$TEMPO" |
      jq -r 'sort_by(.id) | .[] | .result | if . == null then "- - - -" else "\(.transactionHash) \(.status) \(.blockNumber) \(.blockHash)" end' >> "$W/rc"
    rm -f "$b"
  done
}
HX='function hx(s,  i, v) { s = tolower(s); sub(/^0x/, "", s); v = 0; for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1; return v }'
t=0
while :; do
  receipts
  F=$(fin "$TEMPO")
  pend=$(awk -v f="$F" "$HX"' $1 == "-" || hx($3) > f { n++ } END { print n + 0 }' "$W/rc")
  [ "$pend" -le "$nerr" ] || [ $t -ge "$WAIT" ] || { sleep 5; t=$((t + 5)); continue; }
  break
done
# "<digest> <0: the target's own proposal, 1: another tl validator's>"
: > "$W/pd"
for n in "${TLS[@]}"; do
  [ "$n" = "$TL" ] && o=0 || o=1
  logf "$n" | awk -v o=$o '$1 == "P" && $3 ~ /^[0-9]+$/ && $5 ~ /^t=/ { d = tolower($4); sub(/^0x/, "", d); print d, o }' >> "$W/pd"
done
read -r sent landed ok own other finl blocks <<EOF
$(awk -v f="$F" -v pd="$W/pd" "$HX"' BEGIN { while ((getline x < pd) > 0) { split(x, a, " "); p[a[1]] = a[2] } }
  { n++; if ($1 == "-") next; l++; if ($2 == "0x1") s++
    h = tolower($4); sub(/^0x/, "", h); if (h in p) { if (p[h] == 0) ow++; else ot++ }
    if (hx($3) <= f) fz++; b[h] = 1 }
  END { nb = 0; for (k in b) nb++; print n + 0, l + 0, s + 0, ow + 0, ot + 0, fz + 0, nb }' "$W/rc")
EOF
inv=0; drops=0
for n in "${TEMPOS[@]}"; do
  i=$(invalid "$n"); inv=$((inv + ${i:-0}))
  c=$(grep -ci 'invalid channel' "$(cat "$MIXNET/run/$n/log")" 2> /dev/null); drops=$((drops + ${c:-0}))
done
acc=$((sent - nerr))
echo "mixgossip sent=$sent accepted=$acc landed=$landed ok=$ok finalized=$finl own=$own other=$other blocks=$blocks tempo_invalid=$inv tempo_log_drops=$drops finalized_during=$((F - F0)) secs=$(($(date +%s) - T0))"
for n in "${TLS[@]}"; do echo "  $n: $(logf "$n" | grep -o 'gossip out/in/new [0-9]*/[0-9]*/[0-9]*' | tail -1)"; done
okall=1
[ "$nerr" = 0 ] && [ "$sent" -gt 0 ] && [ "$landed" = "$sent" ] && [ "$ok" = "$sent" ] && [ "$finl" = "$sent" ] && [ $((own + other)) = "$sent" ] || okall=0
[ "$TL_GOSSIP" != 1 ] || [ "$other" -ge 1 ] || okall=0
[ "$inv" = 0 ] && [ "$drops" = 0 ] && [ "$F" -gt "$F0" ] || okall=0
if [ $okall = 1 ]; then
  echo "gossip: ok"
else
  echo "gossip: FAIL"; head -5 "$W/load/errors" 2> /dev/null; exit 1
fi
