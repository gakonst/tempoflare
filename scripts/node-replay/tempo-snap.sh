#!/bin/sh
# Converts tempo's newest mainnet (or CHAIN's) snapshot into a follower snapshot (the
# path of scripts/node-replay/bench-later.sh): tempo download
# --with-state-history fetches the snapshot of block B with every changeset
# (about 40 GB), and drivers/node_snapconv.tl turns its hashed state plus the
# changesets' preimages into a TLSNAP02 snapshot of B whose state root must
# match B's header: the converter reads the hashed tables straight from the
# datadir's MDBX file ("T", with CONVW workers) and the changeset static
# files scripts/node-replay/state-lines.sh -s lists (TEXT=1: the older path,
# "tempo db list --json" through state-lines.sh as text lines); the follower then
# resumes from it (scripts/node-replay/run.sh SNAP=<out>). Prints B.
# usage: scripts/node-replay/tempo-snap.sh <tempo> <converter> <out snapshot>   (from the repository root)
# env: W     work directory (default <out>.d: the datadir, conv.log)
#      CHAIN mainnet (default) or moderato (testnet; chain id 42431)
#      SNAP  a snapshot manifest URL (default: the newest block listed)
#      RPC   for block B (default https://rpc.tempo.xyz, moderato's
#            https://rpc.moderato.tempo.xyz)
#      M     the converter's slab sizes (default: 5/4 of the datadir's counts)
#      KEEP=1 keeps the datadir afterwards (default: removed once converted)
#      CONVW  converter workers for the preimages and storage tries
#             (default: nproc); TEXT=1 the text-line path
set -eu
TEMPO=$1; CONV=$2; OUT=$3
W=${W:-$OUT.d}; CHAIN=${CHAIN:-mainnet}
case $CHAIN in
mainnet) CID=4217; RPC=${RPC:-https://rpc.tempo.xyz} ;;
moderato|testnet) CHAIN=moderato; CID=42431; RPC=${RPC:-https://rpc.moderato.tempo.xyz} ;;
*) echo "tempo-snap: unknown CHAIN $CHAIN" >&2; exit 64 ;;
esac
mkdir -p "$W"
if [ -z "${SNAP:-}" ]; then
  # every manifest listed, the one with the highest block
  SNAP=$("$TEMPO" download --chain $CHAIN --list 2> /dev/null | grep -o 'https://[^ ]*manifest.json' | sort -u \
    | while read -r u; do echo "$(curl -sf "$u" | jq -r '.block // 0') $u"; done | sort -n | tail -1 | cut -d' ' -f2)
fi
[ -n "$SNAP" ] || { echo "tempo-snap: no snapshot listed" >&2; exit 1; }
B=$(curl -sf "$SNAP" | jq -r .block)
echo "tempo-snap: $SNAP block $B" >&2
DD=$W/datadir
if [ ! -e "$DD.ok" ]; then
  rm -rf "$DD"
  t0=$(date +%s)
  "$TEMPO" download --chain $CHAIN --manifest-url "$SNAP" -y --with-state-history --datadir "$DD" > "$W/download.log" 2>&1
  echo "tempo-snap: download $(( $(date +%s) - t0 )) s" >&2
  touch "$DD.ok"
fi
"$TEMPO" db --chain $CHAIN --datadir "$DD" stats > "$W/stats.txt" 2> /dev/null
cnt() { awk -F'|' -v t="$1" '{ n = $2; gsub(/ /, "", n) } n == t { v = $3; gsub(/ /, "", v); print v; exit }' "$W/stats.txt"; }
if [ -z "${M:-}" ]; then
  na=$(cnt HashedAccounts); ns=$(cnt HashedStorages); nc=$(cnt Bytecodes)
  M="$(( na + na / 4 + 65536 )) $(( ns + ns / 4 + 65536 )) $(( nc + nc / 4 + 4096 )) 0"
fi
t0=$(date +%s)
{ echo "C $CID"; echo "M $M"; echo "P 67108864"; sh scripts/node-replay/fetch.sh "$RPC" "$B" "$B"
  if [ "${TEXT:-0}" = 1 ]; then sh scripts/node-replay/state-lines.sh "$TEMPO" "$DD" "$CHAIN"
  else echo "T $DD/db/mdbx.dat ${CONVW:-$(nproc)}"; sh scripts/node-replay/state-lines.sh -s "$DD"; fi
  echo "W $OUT"; } | "$CONV" > "$W/conv.log" 2>&1 \
  || { echo "tempo-snap: converter exit $?" >&2; tail -3 "$W/conv.log" >&2; exit 1; }
grep -q 'root_ok=ok' "$W/conv.log" || { echo "tempo-snap: root mismatch" >&2; tail -3 "$W/conv.log" >&2; exit 1; }
echo "tempo-snap: converted in $(( $(date +%s) - t0 )) s: $(grep '^snapconv ' "$W/conv.log")" >&2
[ "${KEEP:-0}" = 1 ] || rm -rf "$DD" "$DD.ok"
echo "$B"
