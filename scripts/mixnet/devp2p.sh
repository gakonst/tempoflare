#!/usr/bin/env bash
# devp2p mempool sharing between tempo and tempolang validators in a mixed
# devnet (net/dpeers.tl: each full-state tl validator speaks eth/68 on its
# slot's execution p2p port with the slot's enode.key, dials every other
# slot's enode and is dialed by the tempo validators, whose --trusted-peers
# name it). Brings up the localnet with scripts/mixnet/up.sh (VALS: by
# default 4 tempo and 2 tl validators of the 7-slot localnet), TL_HTTP=1,
# TL_DEVP2P=DEVP2P (default 1) and the tl validators' RPC mempool feed off
# (TL_MEMPOOL=MEMPOOL, default 0: tl blocks then carry only what reached
# a tl pool by devp2p, its own RPC or channel 6), waits until every tl
# validator serves RPC and proposes, then:
#   to_tl    scripts/mixnet/load.sh against a tempo validator's RPC alone
#            (RATE tx/s for SECS seconds): every transaction must land
#            (status 1, finalized), and with DEVP2P=1 at least one in a
#            block a tl validator proposed ("P ... t=" digests)
#   to_tempo the same load against the first tl validator's RPC alone:
#            with DEVP2P=1 at least one in a block a tempo validator
#            proposed (a digest no tl validator printed)
#   latency  NLAT 0x2 transfers one at a time, alternating between the
#            tempo and the tl RPC, each timed from eth_sendRawTransaction
#            until its receipt on the RPC it was sent to (50 ms polls)
#   live     tests/net/rlpx_live.sh (MODE=ann, 20 s) against the first
#            tempo validator: the localnet's genesis, network id and fork
#            schedule from admin_nodeInfo (a timestamp fork the genesis
#            schedules after now shows as the fork id's next)
# Prints
#   mixdevp2p devp2p=<0|1> to_tl sent=<n> landed=<n> tl_blocks=<n>
#     to_tempo sent=<n> landed=<n> tempo_blocks=<n>
#     lat_tempo median/mean/max=<ms> lat_tl median/mean/max=<ms> secs=<run>
# and each tl validator's last devp2p counters, then exits 0 when all of
# that holds, 1 otherwise; the devnet is stopped and its data removed after
# (KEEP_NET=1 keeps it running). Wrap a run on a shared host in flock
# ~/lanes/tlnet.lock (the localnet's ports are fixed).
# usage: scripts/mixnet/devp2p.sh <localnet dir> [seconds, default 45]
# env: VALS (default "tempo tempo tempo tempo tl tl"), RATE (default 10),
#      NLAT (default 30), DEVP2P (default 1), MEMPOOL (default 0), WAIT
#      (default 120), MIXNET (default a fresh directory under /tmp),
#      TEMPO_BIN, TL_VAL_BIN (as up.sh), MNEMONIC (the localnet's)
set -u
D=$(cd "$(dirname "$0")" && pwd)
L=${1:?usage: devp2p.sh <localnet dir> [seconds]}; SECS=${2:-45}
T0=$(date +%s)
export MIXNET=${MIXNET:-$(mktemp -d /tmp/mixdevp2p.XXXXXX)}
DEVP2P=${DEVP2P:-1}; MEMPOOL=${MEMPOOL:-0}
export VALS=${VALS:-tempo tempo tempo tempo tl tl} FOLS=${FOLS-} TL_HTTP=1 TL_GOSSIP=1 TL_DEVP2P=$DEVP2P TL_MEMPOOL=$MEMPOOL
RATE=${RATE:-10}; NLAT=${NLAT:-30}; WAIT=${WAIT:-120}
MN=${MNEMONIC:-test test test test test test test test test test test junk}
W=$MIXNET/devp2p; mkdir -p "$W"
cleanup() {
  [ "${KEEP_NET:-0}" = 1 ] && return
  sh "$D/down.sh" > /dev/null 2>&1; mkdir -p "$W/logs"
  for d in "$MIXNET"/run/*; do [ -f "$d/log" ] && cp "$(cat "$d/log")" "$W/logs/${d##*/}.log" 2> /dev/null; done
  RESET=1 sh "$D/down.sh" > /dev/null 2>&1
}
trap cleanup EXIT
sh "$D/up.sh" "$L" > "$W/up.log" 2>&1 || { echo "devp2p: up.sh failed"; cat "$W/up.log"; exit 1; }
TLS=(); TEMPOS=()
for d in "$MIXNET"/run/*; do
  [ "$(cat "$d/role")" = validator ] || continue
  k=$(cat "$d/kind")
  if [ "$k" = tl-validator ] && [ -f "$d/http" ]; then TLS+=("$(basename "$d")"); fi
  if [ "$k" = tempo ]; then TEMPOS+=("$(basename "$d")"); fi
done
[ ${#TLS[@]} -ge 1 ] && [ ${#TEMPOS[@]} -ge 1 ] || { echo "devp2p: VALS needs a tempo and a tl validator"; exit 1; }
TL=${TLS[0]}; TLRPC=$(cat "$MIXNET/run/$TL/http"); TEMPO=$(cat "$MIXNET/run/${TEMPOS[0]}/rpc")
logp() { cat "$MIXNET/run/$1/log"; }
logf() { cat "$(logp "$1")" 2> /dev/null; }
q() { curl -sf -m 10 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":[${3:-}]}" "$1" | jq -r '.result // empty' 2> /dev/null; }
fin() { local h; h=$(q "$1" eth_getBlockByNumber '"finalized",false' | jq -r '.number // "0x0"' 2> /dev/null); printf '%d' "${h:-0x0}" 2> /dev/null || echo 0; }
t=0
for n in "${TLS[@]}"; do
  u=$(cat "$MIXNET/run/$n/http")
  until [ -n "$(q "$u" eth_blockNumber)" ] && grep -q '^P [0-9]* [0-9]* ' "$(logp "$n")" 2> /dev/null; do
    sleep 2; t=$((t + 2))
    [ $t -lt 600 ] || { echo "devp2p: $n not proposing or no RPC at $u after ${t}s"; tail -5 "$(logp "$n")"; exit 1; }
  done
done
# the tempo peers connect within a redial period or two
sleep 15
echo "devp2p: ${TLS[*]} serve RPC and propose after ${t}s; tempo finalized $(fin "$TEMPO")"
for n in "${TLS[@]}"; do echo "  $n: $(logf "$n" | grep -m1 '^devp2p: enode' | cut -c1-40)... $(logf "$n" | grep -o 'devp2p peers live/ever/dropped/dup/bad/dialfail/ratelimited [0-9/]*' | tail -1)"; done
HX='function hx(s,  i, v) { s = tolower(s); sub(/^0x/, "", s); v = 0; for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1; return v }'
# receipts of the hashes in $1 from the tempo RPC into $2: "<hash> <status> <number> <blockhash>"
receipts() {
  rm -f "$W"/hb.*; split -l 200 "$1" "$W/hb."
  : > "$2"
  for b in "$W"/hb.*; do
    awk 'BEGIN { printf "[" } { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"%s\"]}", (NR > 1 ? "," : ""), NR, $1 } END { printf "]" }' "$b" > "$W/rq.json"
    curl -sf -m 30 -X POST -H 'content-type: application/json' --data @"$W/rq.json" "$TEMPO" |
      jq -r 'sort_by(.id) | .[] | .result | if . == null then "- - - -" else "\(.transactionHash) \(.status) \(.blockNumber) \(.blockHash)" end' >> "$2"
    rm -f "$b"
  done
}
# load to $1 (name $2, accounts from $3): sent, landed with status 1 and
# finalized, and how many in tl-proposed blocks
phase() {
  local dir=$W/$2
  LOAD_DIR=$dir KEEP=1 RATE=$RATE ACCOUNTS=4 FIRST=$3 bash "$D/load.sh" "$1" "$SECS" > "$W/$2.log" 2>&1
  [ -s "$dir/sent" ] || { echo "0 0 0"; return; }
  awk '{ print $5 }' "$dir/sent" | while read -r x; do cast keccak "$x"; done > "$W/$2.hashes"
  local n t=0 pend F
  n=$(wc -l < "$W/$2.hashes")
  while :; do
    receipts "$W/$2.hashes" "$W/$2.rc"
    F=$(fin "$TEMPO")
    pend=$(awk -v f="$F" "$HX"' $1 == "-" || $2 != "0x1" || hx($3) > f { n++ } END { print n + 0 }' "$W/$2.rc")
    [ "$pend" = 0 ] || [ $t -ge "$WAIT" ] || { sleep 5; t=$((t + 5)); continue; }
    break
  done
  : > "$W/pd"
  for m in "${TLS[@]}"; do logf "$m" | awk '$1 == "P" && $3 ~ /^[0-9]+$/ && $5 ~ /^t=/ { d = tolower($4); sub(/^0x/, "", d); print d }' >> "$W/pd"; done
  awk -v f="$F" -v pd="$W/pd" -v n="$n" "$HX"' BEGIN { while ((getline x < pd) > 0) p[x] = 1 }
    $1 != "-" && $2 == "0x1" && hx($3) <= f { l++; h = tolower($4); sub(/^0x/, "", h); if (h in p) tl++ }
    END { print n, l + 0, tl + 0 }' "$W/$2.rc"
}
read -r s1 l1 tl1 <<< "$(phase "$TEMPO" to_tl 0)"
read -r s2 l2 tl2 <<< "$(phase "$TLRPC" to_tempo 4)"
te2=$((l2 - tl2))
echo "devp2p: to_tl sent=$s1 landed=$l1 in_tl_blocks=$tl1; to_tempo sent=$s2 landed=$l2 in_tempo_blocks=$te2"
# latency: one 0x2 transfer at a time from accounts 8 and 9
ms() { date +%s%3N; }
lat() { # rpc key nonce -> ms or "-"
  local raw h t0 r k=0
  raw=$(cast mktx --rpc-url "$TEMPO" --private-key "$2" --nonce "$3" --gas-limit 500000 0x000000000000000000000000000000000000dEaD 2> /dev/null) || { echo -; return; }
  t0=$(ms)
  h=$(q "$1" eth_sendRawTransaction "\"$raw\"")
  [ -n "$h" ] || { echo -; return; }
  while [ $k -lt 1200 ]; do
    r=$(q "$1" eth_getTransactionReceipt "\"$h\"")
    [ -n "$r" ] && [ "$r" != null ] && { echo "$(($(ms) - t0)) $(echo "$r" | jq -r .blockHash)"; return; }
    sleep 0.05; k=$((k + 1))
  done
  echo -
}
KA=$(cast wallet private-key "$MN" 8); KB=$(cast wallet private-key "$MN" 9)
NA=$(cast nonce --rpc-url "$TEMPO" "$(cast wallet address "$KA")"); NB=$(cast nonce --rpc-url "$TEMPO" "$(cast wallet address "$KB")")
: > "$W/lat"
i=0
while [ $i -lt "$NLAT" ]; do
  if [ $((i % 2)) = 0 ]; then echo "tempo $(lat "$TEMPO" "$KA" "$NA")" >> "$W/lat"; NA=$((NA + 1))
  else echo "tl $(lat "$TLRPC" "$KB" "$NB")" >> "$W/lat"; NB=$((NB + 1)); fi
  i=$((i + 1))
done
for m in "${TLS[@]}"; do logf "$m" | awk '$1 == "P" && $3 ~ /^[0-9]+$/ && $5 ~ /^t=/ { d = tolower($4); sub(/^0x/, "", d); print d }'; done > "$W/pd"
stat() { awk -v k="$1" '$1 == k && $2 != "-"' "$W/lat" | sort -k2,2n | awk -v pd="$W/pd" 'BEGIN { while ((getline x < pd) > 0) p[x] = 1 }
  { v[n++] = $2; s += $2; if ($2 > mx) mx = $2; h = tolower($3); sub(/^0x/, "", h); if (h in p) t++ }
  END { if (n == 0) { print "-/-/- 0 0"; exit } printf "%d/%d/%d %d %d\n", v[int((n - 1) / 2)], s / n, mx, n, t + 0 }'; }
read -r lt nt tt <<< "$(stat tempo)"; read -r ll nl tll <<< "$(stat tl)"
echo "mixdevp2p devp2p=$DEVP2P mempool_feed=$MEMPOOL to_tl sent=$s1 landed=$l1 tl_blocks=$tl1 to_tempo sent=$s2 landed=$l2 tempo_blocks=$te2 lat_tempo median/mean/max=$lt (n=$nt, $tt in tl blocks) lat_tl median/mean/max=$ll (n=$nl, $((nl - tll)) in tempo blocks) secs=$(($(date +%s) - T0))"
for n in "${TLS[@]}"; do echo "  $n: $(logf "$n" | grep -o 'devp2p peers.*served [0-9/]*' | tail -1)"; done
live=1
DIAL_IP=127.0.0.1 RPC=$TEMPO MODE=ann KEY=$(cast wallet private-key "$MN" 7) bash "$D/../../tests/net/rlpx_live.sh" 20 > "$W/live.log" 2>&1 || live=0
grep '^status \|^hello \|^done \|^PASS\|^FAIL\|node has' "$W/live.log" | sed 's/^/  live: /'
okall=1
[ $live = 1 ] || okall=0
[ "$s1" -gt 0 ] && [ "$l1" = "$s1" ] && [ "$s2" -gt 0 ] && [ "$l2" = "$s2" ] || okall=0
if [ "$DEVP2P" = 1 ]; then [ "$tl1" -ge 1 ] && [ "$te2" -ge 1 ] || okall=0; fi
if [ $okall = 1 ]; then echo "devp2p: ok"; else echo "devp2p: FAIL"; exit 1; fi
