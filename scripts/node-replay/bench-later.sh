#!/bin/sh
# Import speed of tl against the Rust tempo node on a later mainnet range,
# both started from a snapshot instead of the genesis: tempo's snapshot of
# mainnet at block B (tempo download; by default the oldest one the
# snapshot API lists, for the most blocks after it) seeds tempo's datadir,
# and the same state goes through drivers/node_snapconv.tl
# (scripts/node-replay/state-lines.sh: tempo's hashed state plus the
# changesets' preimages) into the follower's snapshot of B, whose state
# root must match B's header. Blocks B+1..B+N (fetch.sh, one file of block
# RLPs) are then imported by the follower from that snapshot ("U") with
# every state root, receipts root, bloom and gas checked, on one pinned
# core (the fastest of RUNS runs), and by tempo on the same file: import
# into the snapshot's datadir (all stages, state roots included; its
# single-threaded Execution stage is timed from its log), then re-execute
# of B+1..B+N with one task (pinned) and with its default task count
# (tempo v1.18.3's re-execute fails on a snapshot datadir: it reports
# that). Prints one line per run and the ratios.
# usage: scripts/node-replay/bench-later.sh <tlc> [N]   (from the repo root;
#        default N 1000000, fewer when the chain head is closer to B)
# env: W      work directory (default target/bench-later): tempo's datadir
#             (rdb, --minimal, about 25 GB), the same snapshot with all its
#             changesets for the conversion (rdbh, about 40 GB), the
#             blocks, the follower's snapshot, logs
#      SNAP   a snapshot manifest URL (default: the oldest listed)
#      CACHE  fetch.sh's chunk cache (default $W/cache)
#      RPC    (default https://rpc.tempo.xyz)
#      TEMPO, TEMPO_VERSION, FOLLOW_BIN, CPU, RUNS, RUST=0: as bench-rust.sh
#      CONV   a built converter (default: built here)
#      M      the converter's slab sizes "<accounts> <slots> <codes> <code
#             bytes>" (default: 5/4 of the datadir's counts)
#      CONVW  converter workers (default nproc; it reads the datadir's
#             MDBX file itself, "T"); TEXT=1 the text-line path
#             (state-lines.sh through "tempo db list --json")
#      TLSNAP a follower snapshot of block B already converted (a path, or
#             an http(s) URL fetched once into $W/tl-$B.snap), with B=<its
#             block>: tl runs alone (RUST=0), no tempo download, datadir or
#             conversion; the load still checks the snapshot's state root
#             against block B's header (snapshot_root=ok)
#      BLOCKS the block file B+1..B+N (a path or URL) instead of fetch.sh
# The datadir is downloaded once ($W/rdb.ok) and imported into once
# ($W/rdb.imported); a later run reuses both (rm -rf $W/rdb* starts over).
set -eu
TLC=$1; NWANT=${2:-1000000}
R=$(cd "$(dirname "$0")/../.." && pwd)
W=${W:-$R/target/bench-later}; CACHE=${CACHE:-$W/cache}; RPC=${RPC:-https://rpc.tempo.xyz}
TV=${TEMPO_VERSION:-1.18.3}; CPU=${CPU:-2}; RUNS=${RUNS:-3}; BIN=${FOLLOW_BIN:-}; CONV=${CONV:-}
mkdir -p "$W"
pin() { if command -v taskset > /dev/null; then taskset -c "$CPU" "$@"; else "$@"; fi; }
ms() { echo $(( $(date +%s%N) / 1000000 )); }
TLONLY=
if [ -n "${TLSNAP:-}" ]; then
  [ -n "${B:-}" ] || { echo "bench: TLSNAP needs B=<its block>" >&2; exit 1; }
  TLONLY=1; RUST=0
fi
# a path or URL into $2 (once)
getf() {
  [ ! -s "$2" ] || return 0
  case $1 in http://*|https://*) curl -sfL "$1" -o "$2.tmp" && mv "$2.tmp" "$2";; *) ln -sf "$(realpath "$1")" "$2";; esac
}
TEMPO=${TEMPO:-}
if [ -z "$TEMPO" ] && [ -z "$TLONLY" ]; then
  TEMPO=$W/tempo-$TV
  if [ ! -x "$TEMPO" ]; then
    curl -sfL "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$TV/tempo-v$TV-x86_64-unknown-linux-gnu.tar.gz" | tar xz -C "$W"
    mv "$W/tempo-v$TV-x86_64-unknown-linux-gnu" "$TEMPO"
  fi
fi
if [ -z "$BIN" ]; then
  BIN=$W/node_follow
  (cd "$R" && STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$BIN") >&2
fi
if [ -z "$CONV" ] && [ -z "$TLONLY" ]; then
  CONV=$W/node_snapconv
  (cd "$R" && STATE_FILES=full DRIVER=src-tl/drivers/node_snapconv.tl sh scripts/node-follow/build.sh "$TLC" "$CONV") >&2
fi
# the snapshot: its manifest names its block
if [ -n "$TLONLY" ]; then SNAP=$TLSNAP
elif [ -z "${SNAP:-}" ]; then
  if [ -s "$W/snap.url" ]; then SNAP=$(cat "$W/snap.url"); else
    SNAP=$("$TEMPO" download --chain mainnet --list 2> /dev/null | awk '/manifest.json/ { u = $NF } END { print u }')
  fi
fi
[ -n "$SNAP" ] || { echo "bench: no snapshot listed" >&2; exit 1; }
if [ -z "$TLONLY" ]; then echo "$SNAP" > "$W/snap.url"; B=$(curl -sf "$SNAP" | jq -r .block); fi
rpc() { curl -sf -H 'content-type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[]}" "$RPC" | jq -r .result; }
HEAD=$(( $(rpc eth_blockNumber) ))
N=$NWANT; [ $(( B + N )) -le $(( HEAD - 16 )) ] || N=$(( HEAD - 16 - B ))
LAST=$(( B + N ))
echo "snapshot: $SNAP block=$B blocks $((B + 1))..$LAST (N=$N, head $HEAD)"
D=$W/rdb
if [ -z "$TLONLY" ] && [ ! -e "$D.ok" ]; then
  rm -rf "$D" "$D.imported"
  t0=$(ms); "$TEMPO" download --chain mainnet --manifest-url "$SNAP" -y --minimal --datadir "$D" > "$W/download.log" 2>&1
  echo "tempo download: wall_ms=$(( $(ms) - t0 ))"
  touch "$D.ok"
fi
# the same snapshot with every changeset (--minimal keeps the last ~100k
# blocks'): the preimages of the hashed state, for the conversion only
if [ -z "$TLONLY" ] && [ ! -e "$D"h.ok ] && [ ! -s "$W/tl-$B.snap" ]; then
  rm -rf "$D"h
  "$TEMPO" download --chain mainnet --manifest-url "$SNAP" -y --with-state-history --datadir "$D"h > "$W/download-history.log" 2>&1
  touch "$D"h.ok
fi
# block B (the snapshot's header) and B+1..LAST as one file of block RLPs
F=$W/blocks-$((B + 1))-$LAST.rlp
[ -z "${BLOCKS:-}" ] || getf "$BLOCKS" "$F"
if [ ! -s "$F" ]; then
  CACHE=$CACHE sh "$R/scripts/node-replay/fetch.sh" "$RPC" "$((B + 1))" "$LAST" \
    | cut -c3- | sed 's/^0x//' | tr -d '\n' | tr a-f A-F | basenc --base16 -d > "$F.tmp"
  mv "$F.tmp" "$F"
fi
S=$W/tl-$B.snap
[ -z "$TLONLY" ] || getf "$TLSNAP" "$S"
if [ ! -s "$S" ]; then
  [ ! -e "$D.imported" ] || { echo "bench: $D is past block $B (imported); rm -rf $D* for a fresh one" >&2; exit 1; }
  "$TEMPO" db --chain mainnet --datadir "$D" stats > "$W/stats.txt" 2> /dev/null
  cnt() { awk -F'|' -v t="$1" '{ n = $2; gsub(/ /, "", n) } n == t { v = $3; gsub(/ /, "", v); print v; exit }' "$W/stats.txt"; }
  if [ -z "${M:-}" ]; then
    na=$(cnt HashedAccounts); ns=$(cnt HashedStorages); nc=$(cnt Bytecodes)
    M="$(( na + na / 4 + 65536 )) $(( ns + ns / 4 + 65536 )) $(( nc + nc / 4 + 4096 )) 0"
  fi
  echo "converter slabs: $M"
  t0=$(ms)
  { echo "C 4217"; echo "M $M"; echo "P 67108864"; CACHE=$CACHE sh "$R/scripts/node-replay/fetch.sh" "$RPC" "$B" "$B"
    if [ "${TEXT:-0}" = 1 ]; then SF="$D"h/static_files sh "$R/scripts/node-replay/state-lines.sh" "$TEMPO" "$D" mainnet
    else echo "T $D/db/mdbx.dat ${CONVW:-$(nproc)}"; SF="$D"h/static_files sh "$R/scripts/node-replay/state-lines.sh" -s "$D"; fi
    echo "W $S"; } | "$CONV" > "$W/conv.log" 2>&1 \
    || { echo "bench: converter exit $?" >&2; tail -3 "$W/conv.log" >&2; exit 1; }
  echo "snapshot conversion: wall_ms=$(( $(ms) - t0 )) $(grep '^snapshot ' "$W/conv.log")"
fi
best=
i=1
while [ "$i" -le "$RUNS" ]; do
  { echo "C 4217"; echo "Q 100000 1"; echo "U $S"; echo "Y $F"; } | pin "$BIN" > "$W/tl.log" 2>&1 || { echo "bench: follower exit $?" >&2; tail -3 "$W/tl.log" >&2; exit 1; }
  grep -q '^snapshot_load .*snapshot_root=ok' "$W/tl.log" || { echo "bench: snapshot load failed" >&2; grep '^snapshot_load' "$W/tl.log" >&2; exit 1; }
  s=$(grep '^summary ' "$W/tl.log" | tail -1)
  v() { echo "$s" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  [ "$(v all_ok)" = "$N" ] || { echo "bench: all_ok=$(v all_ok) of $N blocks ($((B + 1))..$LAST)" >&2; exit 1; }
  echo "tl run $i: blocks=$N wall_ms=$(v wall_ms) blocks_per_s=$(( $(v blocks_per_s_x100) / 100 )) mgas_per_s=$(v mgas_per_s_x100 | awk '{ printf "%.2f", $1 / 100 }') txs=$(v txs_total)"
  if [ -z "$best" ] || [ "$(v wall_ms)" -lt "$best" ]; then best=$(v wall_ms); fi
  i=$((i + 1))
done
echo "tl: wall_ms=$best"
[ "${RUST:-1}" != 0 ] || exit 0
# tempo import exits 1 on a snapshot datadir after importing every block
# ("Chain was partially imported ... Imported N/N blocks, <more>/<fewer>
# transactions": it counts transactions from the snapshot's first one), so
# success is every block imported; its Execution stage (one thread, no
# state roots) and MerkleExecute stage (one state root for the range) are
# timed from its log.
if [ ! -e "$D.imported" ]; then
  t0=$(ms); "$TEMPO" import --chain mainnet --datadir "$D" "$F" > "$W/import.log" 2>&1 || :; ti=$(( $(ms) - t0 ))
  grep -q "Imported $N/$N blocks\|Imported $N blocks" "$W/import.log" \
    || grep -q "stage=Finish checkpoint=$LAST" "$W/import.log" \
    || sed 's/\x1b\[[0-9;]*m//g' "$W/import.log" | grep -q "Finished stage.*stage=Finish checkpoint=$LAST" \
    || { echo "bench: tempo import did not reach block $LAST" >&2; tail -3 "$W/import.log" >&2; exit 1; }
  echo "$ti" > "$D.imported"
fi
ti=$(cat "$D.imported")
# the wall time of stage $1 in the import log, ms
stage() {
  sed 's/\x1b\[[0-9;]*m//g' "$W/import.log" | awk -v s="stage=$1 " '
    index($0, s) && /Executing stage/ && a == "" { a = $1 } index($0, s) && /Finished stage/ { b = $1 }
    END { print a, b }' | { read -r a b; echo $(( $(date -d "$b" +%s%3N) - $(date -d "$a" +%s%3N) )); }
}
te=$(stage Execution); tm=$(stage MerkleExecute)
echo "tempo import: wall_ms=$ti (Execution stage $te ms, MerkleExecute $tm ms)"
# tempo v1.18.3 re-execute reads the state below the range from history a
# snapshot datadir lacks: it stops at once (an EVM error on the first
# block, zero balances); its lines say so when it does
rx() {
  t0=$(ms)
  if "$@" > "$W/reexec.log" 2>&1; then echo $(( $(ms) - t0 )); else echo "failed ($(grep -o 'EVM reported[^:]*: .*' "$W/reexec.log" | head -1 | cut -c1-120))"; fi
}
t1=$(rx pin "$TEMPO" re-execute --chain mainnet --datadir "$D" --from "$((B + 1))" --to "$LAST" --num-tasks 1)
echo "tempo re-execute 1 task: wall_ms=$t1"
tn=$(rx "$TEMPO" re-execute --chain mainnet --datadir "$D" --from "$((B + 1))" --to "$LAST")
echo "tempo re-execute $(nproc) cores: wall_ms=$tn"
awk -v tl="$best" -v i="$ti" -v e="$te" 'BEGIN { printf "tempo/tl wall: import %.2fx, import Execution stage %.2fx\n", i / tl, e / tl }'
