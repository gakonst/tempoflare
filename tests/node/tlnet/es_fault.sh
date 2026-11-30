#!/bin/sh
# Early seed partials (drivers/sx_validator.tl vd_es_send / vd_es_in) under
# faults: tests/node/tlnet's network (5 of a 7-validator localnet, slots
# 2..6, from genesis on loopback, "G *" on each input so the five send one
# another early partials on channel 6) with slot 2 running TL_ES=MODE, per
# mode in MODES (default "1 0 2 3 4 5"):
#   1  honest (the baseline: every view's seed recovered early)
#   0  missing: slot 2 sends none
#   2  bad: the partial of another round (a valid point, a wrong partial)
#   3  bytes that are no G1 point
#   4  a wrong epoch (dropped as it arrives)
#   5  each sent twice, and a far view's too (dropped: duplicate, window)
# In every mode the five must finalize FIN blocks (default 25) within WAIT
# seconds and agree on every digest, so a bad, wrong-round, wrong-epoch,
# duplicate or missing early partial changes neither safety nor liveness;
# every honest slot (3..6) must recover seeds (from the early partials or,
# where slot 2's are bad or missing, the votes'); in modes 2 and 3 every
# honest slot must have found slot 2's early partial bad (ps_es_fail: its
# one-by-one check, then the slot reopens for the votes' partials), and in
# the other modes none may have.
# usage: tests/node/tlnet/es_fault.sh <tlc>   (from the repository root)
# env: TLNET_BIN (a validator already built from this tree), MODES, FIN, WAIT,
#      PORT (RPC base port, default 18880), KEEP (copy logs there on failure)
set -eu
TLC=$1
D=$(pwd)/tests/node/tlnet
OUT=$(mktemp -d)
PIDS=""
stop() { for p in $PIDS; do kill $p 2> /dev/null || :; done; for p in $PIDS; do wait $p 2> /dev/null || :; done; PIDS=""; }
trap 'stop; rm -rf "$OUT"' EXIT
V=${TLNET_BIN:-}
if [ -z "$V" ]; then V=$OUT/val; sh scripts/node-devnet/build-validator.sh "$TLC" "$V"; fi
. "$D/lock.sh"
tlnet_lock
B=${PORT:-18880}
W=${WAIT:-240}
FIN=${FIN:-25}
MODES=${MODES:-1 0 2 3 4 5}
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
gzip -dc $D/node0.txt.gz > "$OUT/node0.txt"
SLOTS="2 3 4 5 6"
while read -r i k s; do echo "$k" > "$OUT/key$i"; echo "$s" > "$OUT/share$i"; done < $D/slots.txt
call() { curl -s -m 10 -X POST -H 'content-type: application/json' --data "$2" "http://127.0.0.1:$((B + $1))"; }
head_of() { x=$(call "$1" '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r '.result // "0x0"' 2> /dev/null || :); printf '%d' "${x:-0}" 2> /dev/null || echo 0; }
fail=0
check() { if [ "$2" = ok ]; then echo "$1: ok"; else echo "$1: FAIL ${3:-}"; fail=1; fi; }
for mode in $MODES; do
  R=$OUT/m$mode; mkdir -p "$R"
  for i in $SLOTS; do
    { echo "H $((B + i))"; echo "G *"; cat "$OUT/node0.txt"; } > "$R/in$i"
    es=1; [ "$i" = 2 ] && es=$mode
    TL_ES=$es "$V" "8${i}00" "$(cat "$OUT/key$i")" "$OUT/share$i" "$OUT/genesis.json" 1000 "$R/j$i" 2000 0 < "$R/in$i" >> "$R/o$i" 2>> "$R/e$i" &
    PIDS="$PIDS $!"
  done
  t=0; while [ "$(head_of 3)" -lt "$FIN" ] && [ $t -lt "$W" ]; do sleep 1; t=$((t + 1)); done
  h=$(head_of 3)
  sleep 6
  stop
  [ "$h" -ge "$FIN" ] && r=ok || r=bad
  check "mode $mode: finalized height $h after ${t}s" $r
  bad=$(cat "$R"/o? | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) bad++; d[n] = $3 } END { print bad + 0 }')
  [ "$bad" = 0 ] && r=ok || r=bad
  check "mode $mode: digests agree" $r "($bad heights)"
  for i in 3 4 5 6; do
    # the last " seeds out/in/recovered/bad a/b/c/d" of the slot's stats
    st=$(grep -o 'seeds out/in/recovered/bad [0-9/]*' "$R/e$i" | tail -1 | awk '{ print $3 }')
    rec=$(echo "$st" | cut -d/ -f3); nb=$(echo "$st" | cut -d/ -f4)
    echo "  mode $mode slot $i seeds out/in/recovered/bad $st" >&2
    [ "${rec:-0}" -ge 5 ] && r=ok || r=bad
    check "mode $mode slot $i: seeds recovered" $r "($st)"
    case $mode in 2|3) [ "${nb:-0}" -ge 1 ] && r=ok || r=bad; check "mode $mode slot $i: slot 2's bad early partial found" $r "($st)" ;;
      *) [ "${nb:-0}" = 0 ] && r=ok || r=bad; check "mode $mode slot $i: no early partial found bad" $r "($st)" ;; esac
  done
  [ $fail = 0 ] || [ -z "${KEEP:-}" ] || { mkdir -p "$KEEP/m$mode"; cp "$R"/o? "$R"/e? "$KEEP/m$mode"/ 2> /dev/null || :; }
done
[ $fail = 0 ] && echo "tlnet es_fault: ok" || echo "tlnet es_fault: FAIL"
exit $fail
