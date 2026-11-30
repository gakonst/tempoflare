#!/bin/bash
# scripts/engine/xe_adm_lat.sh: answer latency of xe's intake with ONE sender
# pipe (tests/node/pipe_devnet/run.sh LONE_HOOK, as tests/xe/in.sh runs its
# calls): node_load signs WARM + N txgen tip20 transfers (kind 8, xe's hot
# shape) from the 1000 senders the genesis funds; the WARM go first (one a
# sender, so every sender's balance is known, then included); then the N go
# over one keep-alive connection, open-loop at RATE a second
# (scripts/engine/xe_adm_lat.py: per-request latency, send to answer), while
# every validator process's CPU time is read before and after.
# Prints "lat ..." (the driver's summary) and "cpu <pid> <ppid> <ms>" per
# process, and the admission stats line.
# usage: xe_adm_lat.sh <rpc port> <prefix> <node_keys> <node_load> [validator pid]
#   env: N (20000), WARM (1000), RATE (10000), SIGNP (4)
# run (indicative; a Hand, both settings):
#   for e in "" TL_XE_ADM_PROC=1; do KEEP=1 W=/tmp/lat$e VAL=<xe ELF> REF=<full ELF> VAL_STATE=full \
#     VAL_ENV="TL_XE_SRC=1 $e" STEPS=1 ACCOUNTS=20 PER=1 EXP=0 NOFEED=1 \
#     LONE_HOOK=scripts/engine/xe_adm_lat.sh bash tests/node/pipe_devnet/run.sh; done
set -eu
PORT=$1; PFX=$2; KEYS=$3; LOAD=$4; VPID=${5:-}
N=${N:-20000}; WARM=${WARM:-1000}; RATE=${RATE:-10000}; SIGNP=${SIGNP:-4}
P0=0x20c0000000000000000000000000000000000000; P1=0x20c0000000000000000000000000000000000001
D0=$(cd "$(dirname "$0")" && pwd -P)
rpc() { curl -sf -m 30 -X POST -H 'content-type: application/json' --data-binary @- "http://127.0.0.1:$PORT"; }
head_n() { local h; h=$(printf '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | rpc | jq -r '.result // empty' 2> /dev/null || :); [ -n "$h" ] && echo $((h)); }
"$KEYS" 0 1000 | awk '{ $4 = 1; print }' > "$PFX.lk"
NT=$((N + WARM)); NOW=$(date +%s); per=$(( (NT + SIGNP - 1) / SIGNP )); i=0
while [ $i -lt "$SIGNP" ]; do
  f=$((i * per)); c=$per; [ $((f + c)) -le "$NT" ] || c=$((NT - f))
  { echo "C 1337 40000000000 300000 $NOW $c $f 280 0 0 0 0 0 0 $P1 $P0 0 0 1"; cat "$PFX.lk"; } | "$LOAD" | awk '$1 == "X" { print $4 }' > "$PFX.ltx.$i" &
  i=$((i + 1))
done
wait
cat "$PFX".ltx.[0-9]* > "$PFX.lall"; rm -f "$PFX".ltx.[0-9]*
head -n "$WARM" "$PFX.lall" > "$PFX.lw"; tail -n +"$((WARM + 1))" "$PFX.lall" > "$PFX.ln"
h0=$(head_n || echo 0)
python3 -I "$D0/xe_adm_lat.py" "$PORT" "$PFX.lw" 2000 "$PFX.lwlat" | sed 's/^lat /warm /'
# until a block past the warm-up's and one more were finalized
end=$(( $(date +%s) + 30 ))
while [ "$(head_n || echo 0)" -le $((h0 + 3)) ] && [ "$(date +%s)" -lt $end ]; do sleep 0.2; done
cpu() { for p in $(ps -o pid= --ppid "$VPID") "$VPID"; do [ -r /proc/$p/stat ] && awk -v p=$p '{ print p, $4, ($14 + $15) * 10 }' /proc/$p/stat; done; }
cpu > "$PFX.cpu0"
python3 -I "$D0/xe_adm_lat.py" "$PORT" "$PFX.ln" "$RATE" "$PFX.llat"
cpu > "$PFX.cpu1"
join <(sort "$PFX.cpu0") <(sort "$PFX.cpu1") | awk '{ printf "cpu %s %s %d\n", $1, $2, $5 - $3 }'
sleep 2
grep -h 'node: xin in/adm' "$PFX.err" "$PFX.out" 2> /dev/null | tail -n 1 || :
