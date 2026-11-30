#!/bin/bash
# tests/xe/lat.sh's calls (tests/node/pipe_devnet/run.sh LONE_HOOK): to the
# lone validator's RPC on port $1, LAT_WARM then LAT_N txgen tip20
# transfers (drivers/node_load.tl kind 8: xe's hot shape) from the funded
# senders, one request at a time over one keep-alive connection
# (tests/xe/lat_post.py); the warm-up's answers are not timed. Prints
# "lat_send: ok" when every timed one was admitted (a hash answered) with
# a mean answer time under LAT_MAX_US, else "lat_send: FAIL".
# usage: lat_send.sh <rpc port> <prefix> <node_keys> <node_load> [validator pid]
#   env: LAT_N (300), LAT_WARM (50), LAT_MAX_US (1500)
set -eu
PORT=$1; PFX=$2; KEYS=$3; LOAD=$4
N=${LAT_N:-300}; WARM=${LAT_WARM:-50}; MAX=${LAT_MAX_US:-1500}
P0=0x20c0000000000000000000000000000000000000; P1=0x20c0000000000000000000000000000000000001
"$KEYS" 0 1000 | awk '{ $4 = 1; print }' > "$PFX.lk"
{ echo "C 1337 40000000000 300000 $(date +%s) $((N + WARM)) 0 120 0 0 0 0 0 0 $P1 $P0 0 0 1"; cat "$PFX.lk"; } | "$LOAD" | awk '$1 == "X" { print $4 }' > "$PFX.ltx"
[ "$(wc -l < "$PFX.ltx")" = $((N + WARM)) ] || { echo "lat_send: FAIL node_load signed $(wc -l < "$PFX.ltx") of $((N + WARM))"; exit 1; }
if python3 -I "$(dirname "$0")/lat_post.py" "$PORT" "$PFX.ltx" "$WARM" "$MAX"; then :; else exit 1; fi
