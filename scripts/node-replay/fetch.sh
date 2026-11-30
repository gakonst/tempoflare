#!/bin/sh
# Streams Tempo blocks first..last as "R <debug_getRawBlock hex>" lines, in
# order, for drivers/node_follow.tl (the follower takes each block's number
# and hash from its header and links every block to its parent).
# usage: scripts/node-replay/fetch.sh <rpc url> <first> <last>
# env: JOBS   requests in flight (default 8)
#      CHUNK  blocks per chunk and cache file (default 1000)
#      REQ    blocks per batch request (default 50; rpc.tempo.xyz refuses
#             larger bodies, HTTP 413, and bursts over 240 units, 4 per block, HTTP 429)
#      CACHE  directory of gzip chunks (<first block of chunk>.gz): read when
#             there, written after a fetch while the disk keeps CACHE_MIN_GB
#             free (default 12)
# Chunks are aligned to CHUNK so cached chunks line up across runs.
set -eu
RPC=$1; FIRST=$2; LAST=$3
JOBS=${JOBS:-8}; CHUNK=${CHUNK:-1000}; REQ=${REQ:-50}; CACHE=${CACHE:-}; CACHE_MIN_GB=${CACHE_MIN_GB:-12}
W=$(mktemp -d); PIDS=""
# workers that already finished make kill fail: that must not become the exit status
trap 'kill $PIDS 2>/dev/null || :; rm -rf "$W"' EXIT INT TERM
[ -z "$CACHE" ] || mkdir -p "$CACHE"
# one chunk [a, b] into $W/<a>.txt
chunk() {
  a=$1; b=$2; c=$(( a / CHUNK * CHUNK ))
  if [ -n "$CACHE" ] && [ -f "$CACHE/$c.gz" ] && [ $(( b / CHUNK * CHUNK )) = "$c" ]; then
    # a cached chunk holds blocks c .. c + CHUNK - 1, one R line each
    gzip -dc "$CACHE/$c.gz" | tail -n +$(( a - c + 1 )) | head -n $(( b - a + 1 )) > "$W/$a.tmp"
    if [ "$(wc -l < "$W/$a.tmp")" = $(( b - a + 1 )) ]; then mv "$W/$a.tmp" "$W/$a.txt"; return 0; fi
  fi
  : > "$W/$a.tmp"
  s=$a
  while [ "$s" -le "$b" ]; do
    e=$(( s + REQ - 1 )); [ "$e" -le "$b" ] || e=$b
    awk -v a="$s" -v b="$e" 'BEGIN { printf "["; for (n = a; n <= b; n++) printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"debug_getRawBlock\",\"params\":[\"0x%x\"]}", (n > a ? "," : ""), n, n; printf "]" }' > "$W/$a.req"
    tries=0
    # a refused or rate-limited request (HTTP 413 / 429) backs off and retries
    until curl -sf -m 300 -X POST -H 'content-type: application/json' --data @"$W/$a.req" "$RPC" -o "$W/$a.json" \
        && jq -r --argjson k $(( e - s + 1 )) 'if length == $k and all(.[]; .result != null) then (sort_by(.id) | .[] | "R \(.result)") else error("incomplete") end' "$W/$a.json" >> "$W/$a.tmp" 2> /dev/null; do
      tries=$((tries+1)); [ "$tries" -lt 100 ] || { echo "fetch $s..$e failed" >&2; exit 1; }; sleep $(( tries < 30 ? tries : 30 ))
    done
    s=$(( e + 1 ))
  done
  rm -f "$W/$a.req" "$W/$a.json"
  if [ -n "$CACHE" ] && [ "$a" = "$c" ] && [ $(( b - a + 1 )) = "$CHUNK" ] \
      && [ "$(df -Pk "$CACHE" | awk 'NR==2 {print int($4 / 1048576)}')" -ge "$CACHE_MIN_GB" ]; then
    gzip -6 -c "$W/$a.tmp" > "$CACHE/$c.gz.tmp" && mv "$CACHE/$c.gz.tmp" "$CACHE/$c.gz"
  fi
  mv "$W/$a.tmp" "$W/$a.txt"
}
# worker k takes chunks k, k + JOBS, ...; stays at most 2 * JOBS chunks ahead
# of the writer (its position in $W/pos)
echo 0 > "$W/pos"
k=0
while [ "$k" -lt "$JOBS" ]; do
  (
    i=$k
    while :; do
      a=$(( (FIRST / CHUNK + i) * CHUNK )); [ "$a" -ge "$FIRST" ] || a=$FIRST
      [ "$a" -le "$LAST" ] || exit 0
      b=$(( (FIRST / CHUNK + i + 1) * CHUNK - 1 )); [ "$b" -le "$LAST" ] || b=$LAST
      while [ "$i" -ge $(( $(cat "$W/pos") + 2 * JOBS )) ]; do sleep 0.2; done
      chunk "$a" "$b"
      i=$((i + JOBS))
    done
  ) &
  PIDS="$PIDS $!"
  k=$((k+1))
done
i=0
while :; do
  a=$(( (FIRST / CHUNK + i) * CHUNK )); [ "$a" -ge "$FIRST" ] || a=$FIRST
  [ "$a" -le "$LAST" ] || break
  while [ ! -f "$W/$a.txt" ]; do sleep 0.05; done
  cat "$W/$a.txt"; rm -f "$W/$a.txt"
  i=$((i+1)); echo "$i" > "$W/pos"
done
wait
