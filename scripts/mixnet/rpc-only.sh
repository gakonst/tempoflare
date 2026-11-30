#!/usr/bin/env bash
# Transactions sent only to a tempolang validator's JSON-RPC land in the
# blocks it builds, and the tempo (Rust) validators finalize them. Brings up
# a mixed devnet from a generate-localnet directory (scripts/mixnet/up.sh,
# VALS tempo validators and one full-state tl validator with TL_HTTP=1, so
# it serves the JSON-RPC on its slot's HTTP port), waits until the tl
# validator answers RPC and proposes, then runs scripts/mixnet/load.sh
# against the tl validator's RPC alone (signed in tempolang, RATE tx/s for
# SECS seconds, KEEP=1). The tl node gossips no transactions (TL_DEVP2P=0:
# devp2p would share them with the tempo pools, scripts/mixnet/devp2p.sh
# checks that), so one can
# only be included in a block the tl validator proposes. After the load
# (and up to WAIT seconds more) every transaction sent must have a receipt
# with status 1 on a tempo validator's RPC, in a block whose digest the tl
# validator printed as its own proposal ("P <view> <number> <digest> ..."),
# at or below the tempo node's finalized height. Prints
#   rpc-only sent=<n> accepted=<n> landed=<n> ok=<status 1> tl_built=<n>
#            finalized=<n> blocks=<distinct blocks> tl_proposals=<P lines>
# and exits 0 when the RPC refused none and every one landed that way, 1
# otherwise; the devnet is stopped and its data removed after (KEEP_NET=1
# keeps it running).
# usage: scripts/mixnet/rpc-only.sh <localnet dir> [seconds, default 60]
# env: VALS (default "tempo tempo tempo tempo tempo tl": slot i runs the
#      i-th client, the other slots stay offline), RATE (default 10),
#      ACCOUNTS (default 8), WAIT (default 90), MIXNET (default a fresh
#      directory under /tmp), TEMPO_BIN, TL_VAL_BIN (as up.sh), MIX (load.sh's)
set -u
D=$(cd "$(dirname "$0")" && pwd)
L=${1:?usage: rpc-only.sh <localnet dir> [seconds]}; SECS=${2:-60}
export MIXNET=${MIXNET:-$(mktemp -d /tmp/rpc-only.XXXXXX)}
export VALS=${VALS:-tempo tempo tempo tempo tempo tl} FOLS=${FOLS-} TL_HTTP=1 TL_DEVP2P=0
RATE=${RATE:-10}; ACCOUNTS=${ACCOUNTS:-8}; WAIT=${WAIT:-90}
W=$MIXNET/rpc-only; mkdir -p "$W"
cleanup() { [ "${KEEP_NET:-0}" = 1 ] || RESET=1 sh "$D/down.sh" > /dev/null 2>&1; }
trap cleanup EXIT
sh "$D/up.sh" "$L" > "$W/up.log" 2>&1 || { echo "rpc-only: up.sh failed"; cat "$W/up.log"; exit 1; }
TL=; TLRPC=; TEMPO=
for d in "$MIXNET"/run/*; do
  k=$(cat "$d/kind")
  if [ "$k" = tl-validator ] && [ -f "$d/http" ] && [ -z "$TL" ]; then TL=$(basename "$d"); TLRPC=$(cat "$d/http"); fi
  if [ "$k" = tempo ] && [ -z "$TEMPO" ]; then TEMPO=$(cat "$d/rpc"); fi
done
[ -n "$TL" ] && [ -n "$TEMPO" ] || { echo "rpc-only: VALS needs a tempo validator and a tl validator"; exit 1; }
LOG=$(cat "$MIXNET/run/$TL/log")
q() { curl -sf -m 10 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":[${3:-}]}" "$1" | jq -r '.result // empty' 2> /dev/null; }
fin() { local h; h=$(q "$1" eth_getBlockByNumber '"finalized",false' | jq -r '.number // "0x0"' 2> /dev/null); printf '%d' "${h:-0x0}" 2> /dev/null || echo 0; }
# A node that exited leaves the devnet short of its quorum (5 of 7 slots):
# a tempo validator that cannot start its threads, on a host near its
# process limit (ulimit -u, kernel.threads-max), aborts with "Resource
# temporarily unavailable", and the tl validator then never sees a block.
# Prints the first such node's last error lines, its exit line and the
# limits (four lines, what scripts/test.sh shows of a failure), and fails.
dead() {
  for d in "$MIXNET"/run/*; do
    l=$(cat "$d/log"); grep -q '^=== exit' "$l" 2> /dev/null || continue
    { grep -iE 'panicked|what\(\)|unavailable|error' "$l" | tail -n 2; tail -n 1 "$l"; } | tr -d '\033' | cut -c1-300
    echo "rpc-only: $(basename "$d") exited (ulimit -u $(ulimit -u), kernel.threads-max $(cat /proc/sys/kernel/threads-max 2> /dev/null))"
    return 0
  done
  return 1
}
# the tl validator caught up, serving RPC and proposing (up to 10 minutes:
# it fetches the chain's history first)
t=0
until [ -n "$(q "$TLRPC" eth_blockNumber)" ] && grep -q '^P [0-9]* [0-9]* ' "$LOG" 2> /dev/null; do
  sleep 2; t=$((t + 2))
  ! dead || exit 1
  [ $t -lt 600 ] || { echo "rpc-only: $TL not proposing or no RPC at $TLRPC after ${t}s"; tail -5 "$LOG"; exit 1; }
done
echo "rpc-only: $TL serves $TLRPC and proposes after ${t}s; tempo finalized $(fin "$TEMPO")"
P0=$(grep -c '^P [0-9]* [0-9]* ' "$LOG")
# No nonce resync during the load (RESYNC past its end): only the tl
# validator's own blocks carry these transactions, so a sender's nonce can
# stand still longer than load.sh's 20 s while its transaction waits for
# the next tl view, and a resync would re-sign that nonce as a different
# transaction, which the pool refuses (replacement transaction underpriced).
LOAD_DIR=$W/load KEEP=1 RESYNC=$((SECS + 60)) RATE=$RATE ACCOUNTS=$ACCOUNTS bash "$D/load.sh" "$TLRPC" "$SECS" > "$W/load.log" 2>&1
grep '^load summary\|^load:' "$W/load.log"
[ -s "$W/load/sent" ] || { echo "rpc-only: nothing sent"; tail -5 "$W/load.log"; exit 1; }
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
awk '$1 == "P" && $3 ~ /^[0-9]+$/ { d = tolower($4); sub(/^0x/, "", d); print d }' "$LOG" | sort -u > "$W/pd"
read -r sent landed ok tl finl blocks <<EOF
$(awk -v f="$F" -v pd="$W/pd" "$HX"' BEGIN { while ((getline d < pd) > 0) p[d] = 1 }
  { n++; if ($1 == "-") next; l++; if ($2 == "0x1") s++
    h = tolower($4); sub(/^0x/, "", h); if (h in p) t++; if (hx($3) <= f) fz++; b[h] = 1 }
  END { nb = 0; for (k in b) nb++; print n + 0, l + 0, s + 0, t + 0, fz + 0, nb }' "$W/rc")
EOF
acc=$((sent - nerr))
np=$(( $(grep -c '^P [0-9]* [0-9]* ' "$LOG") - P0 ))
echo "rpc-only sent=$sent accepted=$acc landed=$landed ok=$ok tl_built=$tl finalized=$finl blocks=$blocks tl_proposals=$np"
if [ "$nerr" = 0 ] && [ "$sent" -gt 0 ] && [ "$landed" = "$sent" ] && [ "$ok" = "$sent" ] && [ "$tl" = "$sent" ] && [ "$finl" = "$sent" ]; then
  echo "rpc-only: ok"
else
  echo "rpc-only: FAIL"; head -5 "$W/load/errors" 2> /dev/null; exit 1
fi
