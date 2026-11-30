#!/bin/sh
# The full-state tempolang validator (scripts/node-devnet/build-validator.sh) in one
# validator slot of a devnet, as scripts/mixnet/tl-validator.sh runs the
# stub one: builds it (once per commit, into BIN_DIR; validators starting
# together wait on the first one's build, BIN.lock), decrypts the slot's
# age-encrypted signing.key, writes the node input (val-input.sh: genesis
# alloc, then the RPC's finalized blocks; block 0 from genesis.json alone,
# with no RPC, when no RPC answers within RPC_WAIT seconds or the chain has
# finalized nothing yet, so validators start a devnet from genesis without
# a tempo node) and runs the validator in the
# foreground on the slot's consensus port with its BLS share (none when
# the slot has no signing.share: it follows until a reshare deals it one;
# a signing.key that starts with 0x is a plain key), journaling
# votes to JOURNAL, the node input on stdin. Blocks finalized after the
# input come over the resolver.
# usage: scripts/node-devnet/tl-validator-full.sh <slot dir ip:port> <genesis.json> [journal]
# env: RPC (a tempo node's HTTP RPC, or a comma-separated list: the one
#      with the highest finalized block; "-" none, the input from genesis;
#      default http://127.0.0.1:10005), RPC_WAIT (seconds to wait for one
#      to answer on a first start, default 10),
#      BIN_DIR (default ~/mixnet/net/bin), BIN (a validator binary already
#      built from the same tempolang sources; default BIN_DIR/sx_validator_full-<commit>), AGE (default ~/devnet/bin/age),
#      SECRET (the localnet key passphrase), SECONDS_RUN (default 1000000000),
#      TMO_MS, VERBOSE, DROP3, FETCH_MS, DROP1, DROP1K, ALONE_MS
#      (sx_validator's arguments; VERBOSE default 0, ALONE_MS 20000),
#      ON_REMOVED (follow, the default: when the validator exits 3,
#      removed by a reshare and alone, run scripts/mixnet/tl-follow.sh on
#      RPC with snapshot JOURNAL.snap, which the validator wrote of its
#      committed state as it exited, its binary TL_FOLLOW_BIN, default
#      BIN_DIR/node_follow_full-<commit>, and mark JOURNAL.removed, so a
#      restart goes straight back to following; anything else: exit 3),
#      CACHE (val-input.sh's cache, default JOURNAL.input; the node input
#      itself goes to JOURNAL.node; refreshed every REFRESH seconds, default
#      30, and a restart starts from it without waiting on an RPC),
#      MEMPOOL (1, the default without DEVP2P: scripts/node-devnet/
#      mempool-feed.sh copies the RPCs' pending transactions to
#      JOURNAL.mempool, emptied at each start (MEMPOOL_PRE: filled with that
#      file instead), which the node input names on
#      an "M" line, and the validator builds its proposals from them; 2, the
#      default with DEVP2P=1: the "M" file without the feed, as devp2p
#      delivers the tempo nodes' pool and the feed's copies were refused as
#      duplicates after being read, parsed and hashed; 0: empty proposals),
#      HTTP (a port: "H <port>" on the node input, so the validator serves
#      the JSON-RPC on 127.0.0.1:HTTP and its eth_sendRawTransaction feeds
#      its block builder; default none), RPC_RING (bytes: the JSON-RPC's
#      block ring, "H <port> <bytes>"; default node/rpc.tl's RS_CAP, 6 GiB,
#      11 minutes of full devnet blocks at 1 a second),
#      GOSSIP (comma-separated ed25519 public keys in hex, or "*": "G <key>"
#      lines, or "G *", on the node input, so the transactions its RPC pool
#      turns pending go to those peers on commonware channel 6 and reach
#      their pools; name only tempolang validators: a tempo validator
#      drops a connection that sends on channel 6; default none),
#      RECW (a number: "W <n>" on the node input, the validator's sender
#      recovery workers for its mempool, 0 for none; default the
#      validator's 2), VXLOG (1: "U 1", a "node: vx" line per verified
#      block; TL_PAR in the environment gives verification its persistent
#      workers, node/vpx.tl),
#      SPEC ("P <n>": 2 speculative builds in a forked child, the default;
#      1 between messages on the validator's thread; 0 none), BUILD_MS
#      ("K <ms>": the build deadline, default 300; selection a third),
#      BLOCK_MS ("T <ms>": the block cadence, a proposal no sooner than its
#      parent's timestamp plus this, as tempo's target block time; default
#      550, 0 at once),
#      DEVP2P (1: "D" lines, so the validator speaks devp2p eth/68 to tempo
#      nodes: its node key is the slot's enode.key (created when missing),
#      it listens on the slot's execution p2p port (consensus port + 1, the
#      address the other validators' --trusted-peers name) and its fork id
#      comes from the genesis config; default 0), DEVP2P_PEERS
#      (comma-separated enode:// URLs it dials and keeps dialed, such as the
#      tempo validators' --trusted-peers; default none)
set -eu
SLOT=$1; G=$2
R=$(cd "$(dirname "$0")/../.." && pwd)
RPC=${RPC:-http://127.0.0.1:10005}
BIN_DIR=${BIN_DIR:-$HOME/mixnet/net/bin}
J=${3:-$BIN_DIR/../journal-$(basename "$SLOT")}
AGE=${AGE:-$HOME/devnet/bin/age}; SECRET=${SECRET:-tempo-localnet-signing-key-secret}
BIN=${BIN:-$BIN_DIR/sx_validator_full-$(git -C "$R" rev-parse --short HEAD 2> /dev/null || echo local)}
if [ ! -x "$BIN" ]; then
  mkdir -p "$BIN_DIR"
  # one build of BIN: the others wait on its lock and find it built
  ( flock 9; [ -x "$BIN" ] || (cd "$R" && nice -n 10 sh scripts/node-devnet/build-validator.sh seed/tlc "$BIN") ) 9> "$BIN.lock"
  [ -x "$BIN" ] || { echo "tl-validator-full: no validator at $BIN" >&2; exit 1; }
fi
# a removed validator follows the chain from the RPCs (comma-separated in
# $1) as the tl follower does (scripts/mixnet/tl-follow.sh, from snapshot
# JOURNAL.snap)
follow() {
  echo "tl-validator-full: removed; following from $1" >&2
  export TL_FOLLOW_BIN=${TL_FOLLOW_BIN:-$BIN_DIR/node_follow_full-$(git -C "$R" rev-parse --short HEAD 2> /dev/null || echo local)}
  exec env SNAP="$J.snap" sh "$R/scripts/mixnet/tl-follow.sh" "$G" "$1" 0
}
# removed before this (re)start: keep following
if [ -f "$J.removed" ] && [ "${ON_REMOVED:-follow}" = follow ]; then follow "$RPC"; fi
K=$(mktemp -d); trap 'rm -rf "$K"' EXIT
if head -c 2 "$SLOT/signing.key" | grep -q '^0x'; then
  # a plain key ('tempo consensus generate-signing-key': 0x and 64 hex digits)
  SK=$(tr -d ' \n' < "$SLOT/signing.key" | cut -c3-)
else
  # age reads the passphrase from a terminal and drops what was typed before
  # it asked (a loaded host, validators starting together): typed after 1,
  # 2, 4 and 8 s, each try ended 20 s later
  for t in 1 2 4 8; do
    (sleep $t; printf '%s\n' "$SECRET") | timeout $((t + 20)) script -qec "$AGE -d -o $K/k $SLOT/signing.key" /dev/null > /dev/null 2>&1 || :
    [ ! -s "$K/k" ] || break
  done
  SK=$(od -An -tx1 -v "$K/k" | tr -d ' \n'); rm -f "$K/k"
fi
[ ${#SK} = 64 ] || { echo "tl-validator-full: cannot decrypt $SLOT/signing.key" >&2; exit 1; }
# of the RPCs that answer (a devnet coming up, or a fault that took one of
# them down), the one with the highest finalized block (0 when it answers
# with none finalized yet) in best: a stalled node answers too, and a node
# input cut at its head leaves the validator more blocks behind than its
# block slots can backfill; waits up to $1 seconds
pick() {
  i=0
  while :; do
    best=-1
    [ "$RPCS" != - ] || return 1
    for u in $(echo "$RPCS" | tr , ' '); do
      a=$(curl -sf -m 5 -X POST -H "content-type: application/json" --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}' "$u") || a=
      case $a in *'"result"'*) ;; *) continue ;; esac
      h=$(echo "$a" | sed -n 's/.*"number":"0x\([0-9a-fA-F]*\)".*/\1/p')
      h=$(printf '%d' "0x0${h}")
      [ "$h" -gt "$best" ] && { best=$h; RPC=$u; }
    done
    [ "$best" -lt 0 ] || return 0
    i=$((i + 1)); [ $i -lt "$1" ] || return 1; sleep 1
  done
}
RPCS=$RPC
rm -rf "$K"
export CACHE=${CACHE:-$J.input}
if [ -s "$CACHE" ] && [ "$(awk '$1 == "B" { n = $2 } END { print n + 0 }' "$CACHE")" -gt 0 ]; then
  # a restart: the cache topped up with the blocks finalized since its
  # last refresh when an RPC answers at once (a second or two), else as it
  # is (the resolver fetches the rest), so the validator listens again
  # within seconds
  if pick 2; then
    timeout 20 sh "$R/scripts/node-devnet/val-input.sh" "$G" "$RPC" > /dev/null || echo "tl-validator-full: cache top-up failed, starting from the cache" >&2
  fi
  cp "$CACHE" "$J.node"
elif ! pick "${RPC_WAIT:-10}" || [ "$best" -le 0 ]; then
  # from genesis: no RPC (none named, or none answering), or nothing
  # finalized yet (a devnet starting); block 0 from genesis.json, the rest
  # from the peers
  echo "tl-validator-full: node input from genesis ($([ "$best" = 0 ] && echo "nothing finalized at $RPC" || echo "no RPC at $RPCS"))" >&2
  sh "$R/scripts/node-devnet/val-input.sh" "$G" - > "$J.node"
else
  echo "tl-validator-full: node input from $RPC" >&2
  # twice: the second pass adds what was finalized while the first one
  # fetched (minutes on a cold cache), so the validator starts a few blocks
  # behind the tip; it catches up the rest over the resolver
  sh "$R/scripts/node-devnet/val-input.sh" "$G" "$RPC" > /dev/null
  sh "$R/scripts/node-devnet/val-input.sh" "$G" "$RPC" > "$J.node"
fi
echo "tl-validator-full: node input $(grep -c '^R' "$J.node") blocks$(grep -q '^E' "$J.node" && echo ", block 0 from genesis.json")" >&2
# keeps the cache near the tip (every REFRESH seconds, default 30) while
# the validator runs (the launcher, $$, waits on it), so the next restart starts close
V=$$
( while sleep "${REFRESH:-30}" && kill -0 "$V" 2> /dev/null; do
    pick 1 && sh "$R/scripts/node-devnet/val-input.sh" "$G" "$RPC" > /dev/null 2>&1 || :
  done ) < /dev/null > /dev/null 2>&1 &
RF=$!
FD=
MP_DEF=1
[ "${DEVP2P:-0}" = 1 ] && MP_DEF=2
MEMPOOL=${MEMPOOL:-$MP_DEF}
# the feed reads the RPCs' pools: none, the mempool file alone
[ "$MEMPOOL" != 1 ] || [ "$RPCS" != - ] || MEMPOOL=2
if [ "$MEMPOOL" = 1 ] || [ "$MEMPOOL" = 2 ]; then
  # MEMPOOL_PRE: a file of transactions the mempool starts with (a
  # capacity run's pre-signed load, admitted before the first block)
  if [ -n "${MEMPOOL_PRE:-}" ]; then cat "$MEMPOOL_PRE" > "$J.mempool"; else : > "$J.mempool"; fi
  if [ "$MEMPOOL" = 1 ]; then
    sh "$R/scripts/node-devnet/mempool-feed.sh" "$RPCS" "$J.mempool" < /dev/null > /dev/null 2>&1 &
    FD=$!
  fi
  { echo "M $J.mempool"; cat "$J.node"; } > "$J.node.m" && mv "$J.node.m" "$J.node"
fi
if [ -n "${HTTP:-}" ]; then
  { echo "H $HTTP${RPC_RING:+ $RPC_RING}"; cat "$J.node"; } > "$J.node.h" && mv "$J.node.h" "$J.node"
fi
if [ -n "${SPEC:-}" ]; then
  { echo "P $SPEC"; cat "$J.node"; } > "$J.node.w" && mv "$J.node.w" "$J.node"
fi
if [ -n "${BUILD_MS:-}" ]; then
  { echo "K $BUILD_MS"; cat "$J.node"; } > "$J.node.w" && mv "$J.node.w" "$J.node"
fi
if [ -n "${BLOCK_MS:-}" ]; then
  { echo "T $BLOCK_MS"; cat "$J.node"; } > "$J.node.w" && mv "$J.node.w" "$J.node"
fi
if [ -n "${RECW:-}" ]; then
  { echo "W $RECW"; cat "$J.node"; } > "$J.node.w" && mv "$J.node.w" "$J.node"
fi
# VXLOG=1: "U 1", a "node: vx" line for each block the validator executes
# to verify it (node/val_glue.tl)
if [ "${VXLOG:-0}" = 1 ]; then
  { echo "U 1"; cat "$J.node"; } > "$J.node.w" && mv "$J.node.w" "$J.node"
fi
if [ -n "${GOSSIP:-}" ]; then
  { echo "$GOSSIP" | tr , '\n' | sed '/^$/d; s/^/G /'; cat "$J.node"; } > "$J.node.g" && mv "$J.node.g" "$J.node"
  echo "tl-validator-full: gossip to $(echo "$GOSSIP" | tr , '\n' | grep -c .) peer(s)" >&2
fi
# BP (block parts, node/val_glue.tl vg_bp_*: "I <mode>", 2 sends each
# finished proposal's parts to the GOSSIP peers before its channel 3
# broadcast, 1 is the build's in-build hook)
if [ -n "${BP:-}" ]; then
  { echo "I $BP"; cat "$J.node"; } > "$J.node.i" && mv "$J.node.i" "$J.node"
fi
# STREAM (a build budget in ms, 0 the default one: "Z <ms>", so each
# proposal's selection goes to the GOSSIP peers before it executes and they
# rebuild the block meanwhile, node/val_glue.tl)
# OVERLAP (1: "O 1", the speculative child's selection streamed while it
# executes, and a rebuilt streamed block forked on at once: val_glue.tl
# vg_co; turns STREAM on)
if [ -n "${OVERLAP:-}" ]; then
  { echo "O $OVERLAP"; cat "$J.node"; } > "$J.node.o" && mv "$J.node.o" "$J.node"
fi
if [ -n "${STREAM:-}" ]; then
  { echo "Z $STREAM"; cat "$J.node"; } > "$J.node.z" && mv "$J.node.z" "$J.node"
fi
PORT=${SLOT##*:}
if [ "${DEVP2P:-0}" = 1 ]; then
  # every *Block and *Time activation in the genesis config, and the genesis
  # timestamp (EIP-2124 skips forks at or before it)
  GT=$(jq -r '.timestamp // "0x0"' "$G"); GT=$(printf '%d' "$GT")
  FK=$(jq -r '.config | to_entries[] | select((.key|test("(Block|Time)$")) and (.value|type=="number"))
    | (if (.key|test("Time$")) then "t" else "b" end) + (.value|tostring)' "$G" | paste -sd, -)
  { echo "D key $SLOT/enode.key"; echo "D port $((PORT + 1))"; echo "D forks $GT ${FK:-b0}"
    echo "${DEVP2P_PEERS:-}" | tr , '\n' | sed '/^$/d; s/^/D peer /'; cat "$J.node"; } > "$J.node.d" && mv "$J.node.d" "$J.node"
  echo "tl-validator-full: devp2p on port $((PORT + 1)), $(echo "${DEVP2P_PEERS:-}" | tr , '\n' | grep -c .) peer(s) to dial" >&2
fi
trap '' PIPE
# no share (a validator that joins through a reshare): "-"
SHARE=$SLOT/signing.share; [ -f "$SHARE" ] || SHARE=-
st=0
nice -n 5 "$BIN" "$PORT" "$SK" "$SHARE" "$G" "${SECONDS_RUN:-1000000000}" "$J" "${TMO_MS:-2000}" "${VERBOSE:-0}" "${DROP3:-0}" "${FETCH_MS:-300}" "${DROP1:-0}" "${DROP1K:-5}" "${ALONE_MS:-20000}" < "$J.node" || st=$?
[ -z "$FD" ] || kill "$FD" 2> /dev/null || :
# 3: removed by a reshare and then alone (no peer or no finalization for
# a while): follow the chain from the RPCs as the tl follower does
# (scripts/mixnet/tl-follow.sh, snapshot JOURNAL.snap) instead of stalling
[ "$st" = 3 ] && [ "${ON_REMOVED:-follow}" = follow ] || exit "$st"
: > "$J.removed"
kill "$RF" 2> /dev/null || :
follow "$RPCS"
