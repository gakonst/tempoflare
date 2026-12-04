#!/bin/sh
# scripts/snap-upload.sh URL SNAPSHOT [CHAIN]: a TLSNAP02 snapshot into a
# deployed full-state core (scripts/cf-full-core.sh), without R2: POST
# /_tf/snap?chain=CHAIN&off=N with the snapshot's bytes from N, CHUNK_MB at
# a time (default 4: one "#snap" step per request, so the request body,
# its event copy and the core's 116 MiB stay under the isolate's 128 MB), at the offset
# the core asks for next, until the core reports phase 2 (the header's
# state root matched) or 3 (refused). Resumable: run it again and it
# starts where the core is (one request with no bytes asks). The admin
# token comes from ~/.tempoflare-admin-token (scripts/deploy.sh push;
# TF_ADMIN_TOKEN_FILE overrides).
# Prints one line per request: next offset, phase, accounts, slots, ms.
set -eu
URL=$1; SNAP=$2; CHAIN=${3:-chain}
CHUNK=$(( ${CHUNK_MB:-4} * 1048576 - 13 ))
TF=${TF_ADMIN_TOKEN_FILE:-$HOME/.tempoflare-admin-token}
SIZE=$(wc -c < "$SNAP")
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# the token reaches curl in a header file (-H @file), never in argv; no
# token file: no header (a local wrangler dev, TF_ADMIN=1)
(umask 077; : > "$T/hdr"; [ ! -s "$TF" ] || { printf 'x-tf-admin: '; tr -d '\r\n' < "$TF"; echo; } > "$T/hdr")
post() { # off file
  curl -fsS -m 600 -X POST -H @"$T/hdr" -H 'content-type: application/octet-stream' \
    --data-binary @"$2" "$URL/_tf/snap?chain=$CHAIN&off=$1"
}
: > "$T/empty"
r=$(post 0 "$T/empty")
off=$(echo "$r" | sed -n 's/.*"next":\([0-9]*\).*/\1/p')
t0=$(date +%s)
while :; do
  phase=$(echo "$r" | sed -n 's/.*"phase":\([0-9]*\).*/\1/p')
  echo "snap-upload: next=$off/$SIZE phase=$phase $(echo "$r" | tr -d '{}"' | tr ',' ' ' | cut -c1-200) elapsed=$(( $(date +%s) - t0 ))s"
  [ "$phase" = 2 ] && { echo "snap-upload: ready (state root ok)"; exit 0; }
  [ "$phase" = 3 ] && { echo "snap-upload: refused: $r" >&2; exit 1; }
  [ "$off" -lt "$SIZE" ] || { echo "snap-upload: all bytes sent but not ready: $r" >&2; exit 1; }
  tail -c +$(( off + 1 )) "$SNAP" | head -c "$CHUNK" > "$T/c"
  tries=0
  until r=$(post "$off" "$T/c"); do
    tries=$((tries + 1)); [ "$tries" -lt 20 ] || { echo "snap-upload: POST at $off failed" >&2; exit 1; }
    sleep 5
    r=$(post 0 "$T/empty") && break
  done
  off=$(echo "$r" | sed -n 's/.*"next":\([0-9]*\).*/\1/p')
done
