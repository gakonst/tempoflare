#!/bin/sh
# Brings up a mixed-client Tempo devnet from a generate-localnet directory
# (scripts/mixnet/genesis.sh): validator slot i (sorted by port) runs the
# client named by the i-th word of VALS, and each word of FOLS adds a
# follower of that client. Every node goes into the registry
# (scripts/mixnet/node.sh, MIXNET/run) and is started; check.sh, fault.sh and
# soak.sh then work on it. Clients:
#   tempo  the Rust reference (TEMPO_BIN): validator with the slot's keys,
#          HTTP RPC p+5 and WS RPC p+6 (consensus namespace, for --follow);
#          follower: tempo node --follow ws://<first tempo validator>
#   tl     validator: scripts/node-devnet/tl-validator-full.sh (the
#          full-state validator: executes every block, checks its roots,
#          votes and proposes; history up to now from the tempo validators'
#          RPCs, then over the consensus resolver; from genesis, with block
#          0 built from genesis.json, when nothing is finalized yet or there
#          is no tempo validator, so tl validators alone, or a tl majority,
#          start the chain; they build their binary once, BIN_DIR's lock), or with
#          TL_VAL=stub scripts/mixnet/tl-validator.sh (votes on headers only);
#          follower: scripts/mixnet/tl-follow.sh (full state from genesis,
#          every state root checked; reads the first tempo validator RPC
#          that answers, resumes from its snapshot DATA/fN-tl.snap)
#   tlfull validator only: the full-state validator whatever TL_VAL says,
#          with TL_VERBOSE its VERBOSE (default 2: epoch and DKG lines)
#   zempo  scripts/mixnet/zempo-node.sh validator|follower (ZEMPO_BIN,
#          ZEMPO_DEV_BIN)
# A devnet with no tempo validator (VALS all tl or tlfull) takes no
# followers (FOLS=""): they read a tempo RPC.
# Ports: a slot's own (p consensus, p+1 execution p2p, p+2 metrics, p+3
# authrpc, p+4 discv5, p+5 HTTP, p+6 WS); follower k: FBASE + 100 k + same
# offsets.
# usage: scripts/mixnet/up.sh <localnet dir>
# env: MIXNET (registry and data, default ~/mixnet/net), VALS (default
#      "tempo tempo tempo tl tl zempo zempo"), FOLS (default "tempo tl zempo"),
#      FBASE (default 11000), TEMPO_BIN (default ~/devnet/bin/tempo),
#      TEMPO_BLOCK_MS (tempo validators' --consensus.target-block-time in
#      ms; default tempo's own, 550), RECW, SPEC, BUILD_MS (each full-state
#      tl validator's, scripts/node-devnet/tl-validator-full.sh),
#      TL_PAR, TL_VPX (passed to the full-state tl validators: in-block
#      parallel verification on persistent workers, node/vpx.tl),
#      TL_BLOCK_MS (the full-state tl validators' block cadence,
#      tl-validator-full.sh BLOCK_MS; default TEMPO_BLOCK_MS, else theirs,
#      550),
#      TL_VAL (full or stub; default full when this tree has
#      scripts/node-devnet/tl-validator-full.sh), TL_VAL_BIN (a prebuilt
#      full-state validator; a BIN set in the environment is ignored),
#      NO_START=1 (register only), TL_HTTP (1: each full-state tl validator
#      serves its JSON-RPC on its slot's HTTP port p+5, recorded in
#      MIXNET/run/<name>/http; transactions sent there reach only its own
#      block builder; with TL_GOSSIP also every other tl validator's
#      pool), TL_RPC_RING (bytes: their JSON-RPC block rings, default 6 GiB),
#      TL_GOSSIP (1, the default: each full-state tl validator gets
#      "G <ed25519 key>" lines naming every other full-state tl validator,
#      so the transactions its RPC pool turns pending reach theirs on
#      commonware channel 6; never a tempo or zempo validator, whose
#      network registers channels 0..5 only and drops a connection that
#      sends on another; 0: none), TL_BP (block parts on channel 6 to
#      those gossip peers, node/val_glue.tl vg_bp_*: 1 sends them as the
#      build executes (node/pr_bp.tl), 2 each finished proposal's parts
#      before its block, tl-validator-full.sh BP), TL_NSEND (on by
#      default: each tl validator's sends sealed and written by its sender
#      processes, net/peers.tl np_nq_start; 0 seals inline; the wire is the
#      same), TL_DEVP2P (1, the default: each
#      full-state tl validator speaks devp2p eth/68 on its slot's execution
#      p2p port with the slot's enode.key, which every validator's
#      --trusted-peers already names, and dials every other slot's enode,
#      so tempo and tl validators share one mempool; 0: none), TL_MEMPOOL
#      (tl-validator-full.sh's MEMPOOL: 0 no mempool; 1 the feed of the
#      RPCs' pending transactions into the tl validators' mempools, the
#      default without devp2p; 2 the mempool files without the feed, the
#      default with devp2p, which delivers the same transactions),
#      TL_MEMPOOL_PRE (a file of transactions every tl validator's mempool
#      starts with: tl-validator-full.sh MEMPOOL_PRE)
set -eu
L=$(cd "$1" && pwd); G=$L/genesis.json
D=$(cd "$(dirname "$0")" && pwd)
export MIXNET=${MIXNET:-$HOME/mixnet/net}
VALS=${VALS:-tempo tempo tempo tl tl zempo zempo}; FOLS=${FOLS-tempo tl zempo}
FBASE=${FBASE:-11000}; T=${TEMPO_BIN:-$HOME/devnet/bin/tempo}; R=$(cd "$D/../.." && pwd)
# full where this tree has the full-state validator, else the stub
TL_BLOCK_MS=${TL_BLOCK_MS:-${TEMPO_BLOCK_MS:-}}
TL_VAL=${TL_VAL:-$([ -f "$R/scripts/node-devnet/tl-validator-full.sh" ] && echo full || echo stub)}
N="$D/node.sh"; W=$MIXNET/data; mkdir -p "$W"
printf 'tempo-localnet-signing-key-secret\n' > "$MIXNET/secret"; chmod 600 "$MIXNET/secret"
SLOTS=$(ls -d "$L"/*:* | sort -t: -k2 -n)
PEERS=""
for d in $SLOTS; do p=${d##*:}; ip=${d##*/}; ip=${ip%:*}
  PEERS="$PEERS${PEERS:+,}enode://$(cat "$d/enode.identity")@$ip:$((p + 1))"; done
# the enodes but slot $1's, for its devp2p dials (TL_DEVP2P)
dpeers() { [ "${TL_DEVP2P:-1}" = 1 ] || return 0; echo "$PEERS" | tr , '\n' | grep -v "^enode://$(cat "$1/enode.identity")@" | paste -sd, -; }
# the ed25519 public key of each full-state tl validator slot ("<slot dir>
# <key>" lines), for the others' "G" lines
GK=$MIXNET/gossip-keys; : > "$GK"
if [ "${TL_GOSSIP:-1}" = 1 ]; then
  set -- $VALS
  for d in $SLOTS; do
    [ $# -gt 0 ] || break; k=$1; shift
    case $k in tl) [ "$TL_VAL" != stub ] || continue ;; tlfull) ;; *) continue ;; esac
    if head -c 2 "$d/signing.key" | grep -q '^0x'; then sec=; else sec="--secret $MIXNET/secret"; fi
    pk=$($T consensus show-verification-key -p "$d/signing.key" $sec 2> /dev/null < /dev/null | sed -n 's/^public key: *\(0x\)\{0,1\}\([0-9a-fA-F]\{64\}\)$/\2/p')
    [ -n "$pk" ] || { echo "up.sh: no ed25519 public key for $d (TL_GOSSIP=0 to run without gossip)" >&2; exit 2; }
    echo "$d $pk" >> "$GK"
  done
fi
# the keys of every full-state tl validator but slot $1, comma-separated
gkeys() { awk -v d="$1" '$1 != d { printf "%s%s", (n++ ? "," : ""), $2 }' "$GK"; }
# every tempo validator's HTTP RPC, for the tl validators in any slot ("-":
# none, they start from genesis)
set -- $VALS; RPCS=
for d in $SLOTS; do
  [ $# -gt 0 ] || break; k=$1; shift
  [ "$k" != tempo ] || RPCS="$RPCS${RPCS:+,}http://127.0.0.1:$((${d##*:} + 5))"
done
TRPC=${RPCS:--}
set -- $VALS; i=0; RPC0=; WS0=; names=
for d in $SLOTS; do
  [ $# -gt 0 ] || break; k=$1; shift
  p=${d##*:}; ip=${d##*/}; ip=${ip%:*}; nm=v$i-$k; i=$((i + 1))
  case $k in
  tempo)
    dd=$W/$nm
    cmd="[ -d $dd/db ] || $T init --chain $G --datadir $dd > /dev/null 2>&1; exec nice -n 5 $T node --chain $G --datadir $dd \
 --consensus.signing-key $d/signing.key --consensus.secret $MIXNET/secret --consensus.signing-share $d/signing.share \
 --consensus.listen-address $ip:$p --consensus.metrics-address $ip:$((p + 2)) --trusted-peers $PEERS \
 --port $((p + 1)) --discovery.port $((p + 1)) --discovery.v5.port $((p + 4)) --p2p-secret-key $d/enode.key --authrpc.port $((p + 3)) \
 --http --http.addr 127.0.0.1 --http.port $((p + 5)) --http.api admin,eth,net,web3,debug,txpool,consensus \
 --ws --ws.addr 127.0.0.1 --ws.port $((p + 6)) --ws.api eth,net,web3,consensus --rpc.eth-proof-window 1000000 \
 --consensus.use-local-defaults --consensus.bypass-ip-check --tempo.bootnodes-endpoint none${TEMPO_BLOCK_MS:+ --consensus.target-block-time ${TEMPO_BLOCK_MS}ms}"
    "$N" add "$nm" tempo validator "http://127.0.0.1:$((p + 5))" "$p,$((p + 1)),$((p + 4))" - "$cmd" > /dev/null
    [ -n "$RPC0" ] || { RPC0=http://127.0.0.1:$((p + 5)); WS0=ws://127.0.0.1:$((p + 6)); };;
  tl)
    if [ "$TL_VAL" = stub ]; then c="exec sh $D/tl-validator.sh $d $G $W/$nm.journal"
    else gk=$(gkeys "$d"); dp=$(dpeers "$d"); c="exec env ${TL_PAR:+TL_PAR=$TL_PAR} ${TL_VPX:+TL_VPX=$TL_VPX} ${TL_HTTP:+HTTP=$((p + 5))} ${TL_RPC_RING:+RPC_RING=$TL_RPC_RING} ${gk:+GOSSIP=$gk} ${TL_BP:+BP=$TL_BP} ${TL_NSEND:+TL_NSEND=$TL_NSEND} ${TL_NSEND_N:+TL_NSEND_N=$TL_NSEND_N} ${dp:+DEVP2P=1 DEVP2P_PEERS=$dp} ${TL_MEMPOOL:+MEMPOOL=$TL_MEMPOOL} ${TL_MEMPOOL_PRE:+MEMPOOL_PRE=$TL_MEMPOOL_PRE} ${RECW:+RECW=$RECW} ${SPEC:+SPEC=$SPEC} ${BUILD_MS:+BUILD_MS=$BUILD_MS} ${TL_BLOCK_MS:+BLOCK_MS=$TL_BLOCK_MS} RPC=$TRPC BIN_DIR=$MIXNET/bin BIN=${TL_VAL_BIN:-} sh $R/scripts/node-devnet/tl-validator-full.sh $d $G $W/$nm.journal"; fi
    "$N" add "$nm" tl-validator validator - "$p" - "$c" > /dev/null
    if [ -n "${TL_HTTP:-}" ] && [ "$TL_VAL" != stub ]; then echo "http://127.0.0.1:$((p + 5))" > "$MIXNET/run/$nm/http"; else rm -f "$MIXNET/run/$nm/http"; fi;;
  tlfull)
    gk=$(gkeys "$d"); dp=$(dpeers "$d")
    "$N" add "$nm" tl-validator validator - "$p" - "exec env ${TL_PAR:+TL_PAR=$TL_PAR} ${TL_VPX:+TL_VPX=$TL_VPX} ${gk:+GOSSIP=$gk} ${dp:+DEVP2P=1 DEVP2P_PEERS=$dp} ${RECW:+RECW=$RECW} ${SPEC:+SPEC=$SPEC} ${BUILD_MS:+BUILD_MS=$BUILD_MS} ${TL_BLOCK_MS:+BLOCK_MS=$TL_BLOCK_MS} RPC=$TRPC BIN_DIR=$MIXNET/bin BIN=${TL_VAL_BIN:-} VERBOSE=${TL_VERBOSE:-2} sh $R/scripts/node-devnet/tl-validator-full.sh $d $G $W/$nm.journal" > /dev/null;;
  zempo)
    "$N" add "$nm" zempo validator "http://127.0.0.1:$((p + 5))" "$p,$((p + 1)),$((p + 4))" - \
      "exec sh $D/zempo-node.sh validator $d $W/$nm $p $G auto" > /dev/null;;
  *) echo "up.sh: unknown client $k" >&2; exit 2;;
  esac
  names="$names $nm"
done
[ -n "$RPC0" ] || [ -z "$FOLS" ] || { echo "up.sh: followers need a tempo validator (RPC); FOLS= for none" >&2; exit 2; }
j=0
for k in $FOLS; do
  b=$((FBASE + 100 * j)); nm=f$j-$k; j=$((j + 1))
  case $k in
  tempo)
    dd=$W/$nm
    cmd="[ -d $dd/db ] || $T init --chain $G --datadir $dd > /dev/null 2>&1; exec nice -n 5 $T node --chain $G --datadir $dd --follow $WS0 \
 --port $((b + 1)) --discovery.port $((b + 1)) --discovery.v5.port $((b + 4)) --authrpc.port $((b + 3)) --consensus.metrics-address 127.0.0.1:$((b + 2)) \
 --trusted-peers $PEERS --http --http.addr 127.0.0.1 --http.port $((b + 5)) --http.api eth,net,web3,debug,consensus --tempo.bootnodes-endpoint none"
    "$N" add "$nm" tempo follower "http://127.0.0.1:$((b + 5))" "$((b + 1)),$((b + 4))" - "$cmd" > /dev/null;;
  tl)
    "$N" add "$nm" tl-follow follower - - - "exec env SNAP=$W/$nm.snap nice sh $D/tl-follow.sh $G $RPCS 0" > /dev/null;;
  zempo)
    "$N" add "$nm" zempo-follow follower - - - "exec sh $D/zempo-node.sh follower - $W/$nm - $G $RPC0" > /dev/null
    echo "$W/$nm/status.json" > "$MIXNET/run/$nm/status";;
  *) echo "up.sh: unknown client $k" >&2; exit 2;;
  esac
  names="$names $nm"
done
echo "$L" > "$MIXNET/localnet"
if [ "${NO_START:-0}" != 1 ]; then for nm in $names; do "$N" start "$nm"; done; fi
"$N" list
