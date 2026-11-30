#!/bin/sh
# Stops every node of the mixed devnet that up.sh started (MIXNET, default
# ~/mixnet/net; node.sh stop: the node's process group, then the rest of its
# session, so no forked worker keeps its ports), heals faults (fault.sh heal)
# when fault.sh is there, and with RESET=1 deletes the nodes' data so the
# next up.sh starts from genesis.
# usage: scripts/mixnet/down.sh
set -eu
D=$(cd "$(dirname "$0")" && pwd)
export MIXNET=${MIXNET:-$HOME/mixnet/net}
[ ! -x "$D/fault.sh" ] || "$D/fault.sh" heal > /dev/null 2>&1 || true
for d in "$MIXNET"/run/*/; do [ -f "$d/cmd" ] && "$D/node.sh" stop "$(basename "$d")"; done
if [ "${RESET:-0}" = 1 ]; then rm -rf "$MIXNET/data" "$MIXNET"/run/*/out "$MIXNET/check.log" "$MIXNET/mismatch.log" "$MIXNET/metrics" "$MIXNET/chk"; fi
echo down
