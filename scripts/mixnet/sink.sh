#!/bin/sh
# Runs drivers/loadsink.tl, the JSON-RPC sink that answers every
# eth_sendRawTransaction batch at once and keeps nothing, so
# scripts/mixnet/blast.sh OFFLINE=1 measures the loader alone:
#   sh scripts/mixnet/sink.sh 18600 2 &
#   OFFLINE=1 bash scripts/mixnet/blast.sh http://127.0.0.1:18600 30
# Builds it into SINK_DIR (default ~/mixnet/sink) once.
# usage: scripts/mixnet/sink.sh <port> [workers, default 2]
set -eu
D=$(cd "$(dirname "$0")" && pwd); R=$(cd "$D/../.." && pwd)
P=${1:?usage: sink.sh <port> [workers]}; N=${2:-2}
S=${SINK_DIR:-$HOME/mixnet/sink}; mkdir -p "$S"
if [ ! -x "$S/loadsink" ]; then
  for x in rt.tl lib/mem.tl lib/layout.tl node/hex.tl sys.tl drivers/loadsink.tl; do cat "$R/src-tl/$x"; printf '\n\034'; done |
    "$R/seed/tlc" build0 > "$S/loadsink.tmp" && chmod +x "$S/loadsink.tmp" && mv "$S/loadsink.tmp" "$S/loadsink"
fi
exec "$S/loadsink" "$P" "$N"
