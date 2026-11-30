#!/bin/sh
# Streams Tempo blocks as node/fetch.sh vector lines (PRE=1: prestate A/S
# lines per block) for drivers/node_follow.tl, following the chain head.
# usage: scripts/node-follow/fetch-live.sh <rpc url> [first block|head] [count, 0 = forever]
# env: POLL (seconds between head polls when caught up, default 0.3),
#      BATCH (max blocks per fetch.sh call, default 10), PRE (default 1),
#      FIN (default 1: follow finalized blocks only; before a block's R line
#      emit "Z <certificate hex>", its consensus_getFinalization certificate,
#      which the driver verifies (a height tempo finalized only through a
#      later block's certificate has no Z line: the driver holds it until
#      that certificate verifies, fin=desc); and first "K <extra data hex>", the DKG
#      outcome in the boundary block before the first block's epoch (its
#      last block, or genesis): that epoch's network identity),
#      EPOCH (epoch length, default 21600).
#      WITNESS (default 0; 1: also the W lines of eth_getProof at N-1 for the
#      state root, through node/fetch_witness.sh, fetch_state.sh and
#      fetch_witness_fix.sh, keeping B/T/F/A/S/W/R; needs TLC and the
#      crypto sources as scripts/node-witness/fetch-recent.sh).
#      PROOFS (with WITNESS=1): a file the follower's proof_miss lines are
#      appended to (scripts/node-follow/run.sh does): before each poll,
#      the new ones at the last block sent are asked upstream
#      (scripts/node-witness/fetch-proofs.sh) and their nodes sent as M
#      lines, so the follower's eth_getProof answers them from then on;
#      and after each batch the last PROOFS_KEEP (default 64) distinct
#      missed address/key sets are asked again at its last block, so a
#      key a client keeps asking for proves at every new head.
# Reorgs: before each batch the parent hash of the next block is checked
# against the hash this script last emitted for the block before it; on a
# mismatch it walks back to the newest block whose hash still matches and
# re-sends from there (the driver links the re-sent block to that ancestor
# from its ring). Notes go to stderr.
set -eu
RPC=$1; FIRST=${2:-head}; COUNT=${3:-0}
POLL=${POLL:-0.3}; BATCH=${BATCH:-10}; export PRE=${PRE:-1}; FIN=${FIN:-1}
D=$(dirname "$0")/../../src-tl/node
H=$(mktemp -d); trap 'rm -rf "$H"' EXIT
WITNESS=${WITNESS:-0}
if [ "$WITNESS" = 1 ]; then
  # the state driver and slot grinder fetch_witness_fix.sh runs
  S=$D/..; C=${CRYPTO_DIR:-$S/crypto}; K="$C/keccak.tl $C/keccak_f.tl"
  "$TLC" build0 $S/rt.tl $D/hex.tl $K $S/lib/mem.tl $D/rlp.tl $D/vectors.tl $D/iface.tl $D/witness.tl $D/state_store.tl $D/state_api.tl $S/drivers/node_state.tl -o "$H/node_state" > /dev/null
  "$TLC" build0 $S/rt.tl $D/hex.tl $K $S/lib/mem.tl $D/rlp.tl $D/vectors.tl $S/drivers/node_state_grind.tl -o "$H/grind" > /dev/null
fi
rpc() { # method params-json -> result
  n=0
  until r=$(curl -sf -m 30 -X POST -H 'content-type: application/json' \
      --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC"); do
    n=$((n+1)); [ "$n" -lt 20 ] || { echo "rpc $1 failed" >&2; exit 1; }; sleep 1
  done
  printf '%s' "$r" | jq -r '.result'
}
head_num() { printf '%d' "$(rpc eth_blockNumber '[]')"; }
field_of() { rpc eth_getBlockByNumber "[\"$(printf '0x%x' "$1")\",false]" | jq -r ".$2"; }
# "<height> <certificate> <parent hash>" for heights first..first+count-1
# that are finalized, stopping at the first that is not yet.
fins() {
  req="["; sep=""; k=0
  while [ "$k" -lt "$2" ]; do
    req="$req$sep{\"jsonrpc\":\"2.0\",\"id\":$(($1 + k)),\"method\":\"consensus_getFinalization\",\"params\":[{\"height\":$(($1 + k))}]}"
    sep=","; k=$((k+1))
  done
  n=0
  until r=$(curl -sf -m 60 -X POST -H 'content-type: application/json' --data "$req]" "$RPC"); do
    n=$((n+1)); [ "$n" -lt 20 ] || { echo "rpc fins failed" >&2; exit 1; }; sleep 1
  done
  # A height finalized only through a descendant's certificate has none of
  # its own (tempo answers "consensus subservice was not available"): up to
  # the last height of the batch that has one, or the whole batch when the
  # node's finalized head is past it, such heights get "-" (no Z line).
  fh=$(rpc eth_getBlockByNumber '["finalized",false]' | jq -r '.number // "0x0"'); fh=$(printf '%d' "$fh")
  printf '%s' "$r" | jq -r --argjson fh "$fh" 'sort_by(.id)
      | (map(select((.result.certificate // null) != null) | .id) | max // -1) as $last
      | (if $fh >= (map(.id) | max) then (map(.id) | max) else $last end) as $upto
      | .[] | select(.id <= $upto)
      | if (.result.certificate // null) != null then "\(.id) \(.result.certificate) \(.result.block.header.parentHash)" else "\(.id) - -" end'
}
seen() { if [ -f "$H/$1" ]; then cat "$H/$1"; else echo none; fi; }
PROOFS=${PROOFS:-}; PSEEN=0; LAST=; : > "$H/want"
FP=$D/../../scripts/node-witness/fetch-proofs.sh
proofs() { # the new proof_miss lines: remembered, and those at LAST asked now
  [ -n "$PROOFS" ] && [ -f "$PROOFS" ] && [ -n "$LAST" ] || return 0
  pn=$(wc -l < "$PROOFS"); [ "$pn" -gt "$PSEEN" ] || return 0
  sed -n "$((PSEEN + 1)),${pn}p" "$PROOFS" > "$H/new"; PSEEN=$pn
  sed 's/^proof_miss //' "$H/new" | jq -c '.params[0:2]' 2> /dev/null | cat "$H/want" - | awk '{ l[NR] = $0 } END { for (i = NR; i > 0; i--) if (!s[l[i]]++) o[++n] = l[i]; for (i = (n < K ? n : K); i > 0; i--) print o[i] }' K="${PROOFS_KEEP:-64}" > "$H/want2"
  mv "$H/want2" "$H/want"
  grep -F ",\"$(printf '0x%x' "$LAST")\"]}" "$H/new" | sh "$FP" "$RPC" || echo "fetch: upstream proofs failed" >&2
}
again() { # every remembered miss at LAST
  [ -s "$H/want" ] && [ -n "$LAST" ] || return 0
  jq -c --arg b "$(printf '0x%x' "$LAST")" '{jsonrpc: "2.0", id: 1, method: "eth_getProof", params: (. + [$b])}' "$H/want" |
    sh "$FP" "$RPC" || echo "fetch: upstream proofs failed" >&2
}
if [ "$FIRST" = head ]; then NEXT=$(head_num); else NEXT=$FIRST; fi
END=0; if [ "$COUNT" -gt 0 ]; then END=$((NEXT + COUNT)); fi
HELD=
if [ "$FIN" = 1 ]; then
  L=${EPOCH:-21600}; EP=$((NEXT / L)); KB=0; [ "$EP" -eq 0 ] || KB=$((EP * L - 1))
  echo "K $(field_of "$KB" extraData | sed 's/^0x//')"
fi
while [ "$END" = 0 ] || [ "$NEXT" -lt "$END" ]; do
  proofs
  N=$BATCH
  if [ "$END" != 0 ] && [ $((NEXT + N)) -gt "$END" ]; then N=$((END - NEXT)); fi
  if [ "$FIN" = 1 ]; then
    # finalized blocks only: the certificates bound the batch, and the
    # first one's block gives the parent hash for the reorg check
    fins "$NEXT" "$N" > "$H/fins"
    N=$(wc -l < "$H/fins")
    if [ "$N" -eq 0 ]; then sleep "$POLL"; continue; fi
    PH=$(head -1 "$H/fins" | cut -d' ' -f3); [ "$PH" != - ] || PH=
  else
    HEAD=$(head_num)
    if [ "$NEXT" -gt "$HEAD" ]; then sleep "$POLL"; continue; fi
    [ $((HEAD - NEXT + 1)) -ge "$N" ] || N=$((HEAD - NEXT + 1))
    PH=
  fi
  P=$((NEXT - 1)); S=$(seen $P)
  if [ "$S" != none ] && [ -z "$PH" ]; then PH=$(field_of $NEXT parentHash); fi
  if [ "$S" != none ] && [ "$PH" != "$S" ]; then
    K=$P
    while [ "$K" -gt 0 ] && [ "$(seen $K)" != none ]; do
      KH=$(field_of $K hash)
      [ "$KH" != null ] || { K=-1; break; }
      [ "$KH" != "$(seen $K)" ] || break
      K=$((K-1))
    done
    if [ "$K" -lt 0 ] || [ "$K" = "$P" ]; then
      # no reorg: block P as sent is still on the chain (or the RPC can't
      # say), so the parent hash read for NEXT came from an RPC that does
      # not hold NEXT yet (null) or answered for another chain; wait for it
      [ "$HELD" = "$NEXT" ] || echo "fetch: parent of $NEXT is $PH, not the hash sent for $P: waiting for the RPC" >&2
      HELD=$NEXT; sleep "$POLL"; continue
    fi
    echo "fetch: reorg at $NEXT, re-sending from $((K+1))" >&2
    NEXT=$((K + 1)); continue
  fi
  HELD=
  if [ "$WITNESS" = 1 ]; then
    sh "$D/fetch_witness.sh" "$RPC" "$NEXT" "$N" > "$H/w"
    sh "$D/fetch_state.sh" "$RPC" "$H/w" > "$H/s"
    sh "$D/fetch_witness_fix.sh" "$RPC" "$H/node_state" "$H/grind" "$H/s" 2> "$H/fix.log" || cat "$H/fix.log" >&2
    grep -v '^[HXYZ] ' "$H/s" > "$H/raw"
  else
    sh "$D/fetch.sh" "$RPC" "$NEXT" "$N" > "$H/raw"
  fi
  if [ "$FIN" = 1 ]; then
    awk -v F="$H/fins" 'BEGIN { while ((getline l < F) > 0) { split(l, a, " "); c[a[1]] = a[2] } }
      $1 == "B" { n = $2 } $1 == "R" && c[n] != "-" { print "Z " c[n] } { print }' "$H/raw" > "$H/batch"
  else
    mv "$H/raw" "$H/batch"
  fi
  awk '$1 == "B" { print $2, $3 }' "$H/batch" | while read -r b h; do printf '%s' "$h" > "$H/$b"; rm -f "$H/$((b - 1100))"; done
  cat "$H/batch"
  LAST=$(awk '$1 == "B" { n = $2 } END { print n }' "$H/batch")
  again
  NEXT=$((NEXT + N))
done
