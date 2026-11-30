#!/bin/sh
# Runs one zempo node (tempoxyz/zempo, built by scripts/mixnet/zempo-build.sh)
# against a Tempo devnet made by tempo-xtask generate-localnet, in the
# foreground (exec; Ctrl-C / SIGTERM stops it).
#
# usage: scripts/mixnet/zempo-node.sh ROLE SLOT_DIR DATA_DIR PORT_BASE GENESIS PEERS
#   ROLE       follower | validator
#   SLOT_DIR   validator: a generate-localnet slot dir <ip>:<port>/ holding
#              signing.key (age, localnet secret), signing.share, enode.key,
#              enode.identity. Its name is the consensus listen address baked
#              into the genesis' validator set (override: CONSENSUS_ADDR).
#              follower: ignored (pass -).
#   DATA_DIR   zempo's datadir (created; an empty one is initialized from
#              GENESIS). Never point it at a reference node's datadir.
#   PORT_BASE  validator ports: +1 devp2p TCP/UDP (--port, --discovery.port),
#              +2 consensus metrics, +3 authrpc, +4 discv5, +5 HTTP and WS
#              JSON-RPC (127.0.0.1, all modules), +6 reth-style metrics.
#              follower: unused (it serves no RPC; status in DATA_DIR/status.json).
#   GENESIS    the devnet genesis.json (zempo executes T11..T15 only, so the
#              chain must be at T11 or later from its head).
#   PEERS      validator: comma-separated enode:// URLs (--trusted-peers), or
#              "auto": every slot dir next to GENESIS but SLOT_DIR, as
#              enode://<enode.identity>@<ip>:<port+1>.
#              follower: the HTTP JSON-RPC URL of a reference node serving the
#              consensus_ namespace (consensus_getFinalization), e.g.
#              http://127.0.0.1:8005.
#
# What each role is in zempo:
#   follower  = zempo-dev devnet-follow --genesis GENESIS --rpc PEERS
#               --datadir DATA_DIR/db --status DATA_DIR/status.json.
#               zempo's 'tempo node' refuses a follower on a genesis file
#               (src/cli/config.zig from_matches: UnsupportedChain, DEVIATIONS
#               R28), so the devnet follower is this dev command: it fetches
#               every block with its finalization certificate over RPC,
#               verifies the BLS threshold certificate under the epoch's group
#               key (from block 0's DKG outcome), executes the block and stops
#               unless gas used, receipts root, bloom and state root equal the
#               header's; it also checks the DKG outcome at each boundary and
#               the proposer named in each header.
#               zempo-dev logs only a 30 s summary and rewrites status.json
#               ({"head":N,"tip":T,"lag":L,...}) every 30 s, so this script
#               adds the per-block record the mixnet checker reads, on stdout
#               and in DATA_DIR/blocks.log, for every height up to zempo's
#               verified head:
#                 blk <n> 0x<hash> state_root=0x<root> ok
#               and DATA_DIR/head.json {"number":N,"hash":..,"stateRoot":..}.
#               The values are read from PEERS' eth_getBlockByNumber once
#               zempo's head passed n: zempo only advances past n when its own
#               header hash is the certified digest and its executed state
#               root is the header's (src/tempo/devnet/follow.zig apply,
#               src/tempo/block/replay_store.zig execute_one), else it exits
#               non-zero and this prints 'blk <n> FAIL <zempo error line>'.
#               zempo-dev's own log goes to DATA_DIR/follow.log and stderr.
#   validator = tempo node --chain GENESIS with the slot's keys: simplex
#               consensus over commonware p2p at the slot address, devp2p for
#               transactions, builder, DKG participant, JSON-RPC. A slot whose
#               share is not for the current epoch runs as a verifier until a
#               ceremony deals it one.
#
# env:
#   ZEMPO_BIN       zempo tempo binary      (default ~/zempo/zig-out/bin/tempo)
#   ZEMPO_DEV_BIN   zempo-dev binary        (default ~/zempo/zig-out/bin/zempo-dev)
#   SECRET          file with the signing-key passphrase (default: written to
#                   DATA_DIR/secret with generate-localnet's fixed secret)
#   CONSENSUS_ADDR  consensus listen address (default: basename of SLOT_DIR)
#   LOCK            a file to hold with flock(1) while the validator runs (the
#                   shared devnet guards slot 8400 with ~/devnet/slot4.lock:
#                   two processes signing with one share is equivocation)
#   HOLD            seconds to run before SIGTERM (0 = no limit; use with LOCK
#                   so other users of the slot can interleave)
#   RESTARTS        follower: restarts after RPC/transport errors (default 1000)
#   STUCK           follower: give up after this many restarts with no new
#                   height (default 5)
#   SETTLE          seconds to wait after taking LOCK, before starting (default 5)
#   LOG_FILTER      --log.stdout.filter     (default info)
#   EXTRA           more tempo node flags, word-split
set -eu
[ $# -eq 6 ] || { sed -n '2,72p' "$0" >&2; exit 2; }
ROLE=$1 SLOT=$2 DATA=$3 B=$4 G=$5 PEERS=$6
ZEMPO_BIN=${ZEMPO_BIN:-$HOME/zempo/zig-out/bin/tempo}
ZEMPO_DEV_BIN=${ZEMPO_DEV_BIN:-$HOME/zempo/zig-out/bin/zempo-dev}
HOLD=${HOLD:-0} LOCK=${LOCK:-} SETTLE=${SETTLE:-5} RESTARTS=${RESTARTS:-1000} STUCK=${STUCK:-5} LOG_FILTER=${LOG_FILTER:-info} EXTRA=${EXTRA:-}
[ -f "$G" ] || { echo "zempo-node: no genesis $G" >&2; exit 1; }
mkdir -p "$DATA"

case $ROLE in
follower)
  [ -x "$ZEMPO_DEV_BIN" ] || { echo "zempo-node: no $ZEMPO_DEV_BIN (zempo-build.sh)" >&2; exit 1; }
  command -v jq > /dev/null || { echo "zempo-node: follower needs jq" >&2; exit 1; }
  touch "$DATA/follow.log"
  tail -n 0 -f "$DATA/follow.log" >&2 &
  tailer=$!
  child=""
  trap 'stop=1; [ -z "$child" ] || kill $child 2> /dev/null' INT TERM
  stop=0 restarts=0 stuck=0 prev=""
  touch "$DATA/blocks.log"
  last=$(awk '$1 == "blk" && $NF == "ok" { n = $2 } END { print n + 0 }' "$DATA/blocks.log")
  # blk lines for heights $1..$2 from PEERS, 100 per JSON-RPC batch.
  emit() {
    n=$1
    while [ "$n" -le "$2" ]; do
      e=$((n + 99)); [ "$e" -le "$2" ] || e=$2
      body="" i=$n
      while [ "$i" -le "$e" ]; do
        body="$body${body:+,}$(printf '{"jsonrpc":"2.0","id":%d,"method":"eth_getBlockByNumber","params":["0x%x",false]}' "$i" "$i")"
        i=$((i + 1))
      done
      out=$(curl -sf -X POST -H 'content-type: application/json' --data "[$body]" "$PEERS" |
        jq -r 'sort_by(.id)[] | select(.result != null) |
          "blk \(.id) \(.result.hash) state_root=\(.result.stateRoot) ok"') || return 0
      [ -n "$out" ] || return 0
      printf '%s\n' "$out" | tee -a "$DATA/blocks.log"
      printf '%s\n' "$out" | tail -n 1 | awk '{ sub("state_root=", "", $4);
        printf "{\"number\":%s,\"hash\":\"%s\",\"stateRoot\":\"%s\"}\n", $2, $3, $4 }' \
        > "$DATA/head.json.tmp" && mv "$DATA/head.json.tmp" "$DATA/head.json"
      last=$(printf '%s\n' "$out" | tail -n 1 | awk '{ print $2 }')
      n=$((last + 1))
      [ "$last" -ge "$e" ] || return 0
    done
  }
  flush() {
    head=$(jq -r '.head // 0' "$DATA/status.json" 2> /dev/null || echo 0)
    [ "$head" -le "$last" ] || emit $((last + 1)) "$head"
  }
  # zempo-dev exits on any RPC error (e.g. the reference answering 'the
  # consensus subservice was not available'); it resumes from its datadir,
  # so a transport/RPC failure restarts it (at most RESTARTS times, 3 s apart).
  # Any other exit (a mismatch, a bad certificate) is final.
  # The first height from $1 on (up to PEERS' finalized head) whose own
  # finalization PEERS refuses: a height finalized only through a
  # descendant's certificate. devnet-follow needs one certificate per block
  # and fetches them in batches, so one such height fails the whole batch;
  # it is given --to just below it and verifies everything before it.
  refused_from() {
    fh=$(curl -sf -m 10 -X POST -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}' "$PEERS" |
      jq -r '.result.number // "0x0"') || return 0
    fh=$(printf '%d' "$fh"); s=$1
    while [ "$s" -le "$fh" ]; do
      e=$((s + 199)); [ "$e" -le "$fh" ] || e=$fh
      body="" i=$s
      while [ "$i" -le "$e" ]; do
        body="$body${body:+,}{\"jsonrpc\":\"2.0\",\"id\":$i,\"method\":\"consensus_getFinalization\",\"params\":[{\"height\":$i}]}"
        i=$((i + 1))
      done
      r=$(curl -sf -m 30 -X POST -H 'content-type: application/json' --data "[$body]" "$PEERS" |
        jq -r '[.[] | select(.error) | .id] | min // empty') || return 0
      [ -z "$r" ] || { echo "$r"; return 0; }
      s=$((e + 1))
    done
  }
  while :; do
    to=$(refused_from $((last + 1)))
    if [ -n "$to" ] && [ "$to" -le $((last + 1)) ]; then
      # not a FAIL line: nothing was checked and found wrong (check.sh skips it)
      echo "blk $to GAP the RPC has no proof of its own for this height (finalized through a descendant), zempo devnet-follow stops here" | tee -a "$DATA/blocks.log"
      rc=0; break
    fi
    [ -z "$to" ] || echo "zempo-node: follower verifies up to $((to - 1)) (height $to has no finalization of its own)" >&2
    "$ZEMPO_DEV_BIN" devnet-follow --genesis "$G" --rpc "$PEERS" ${to:+--to $((to - 1))} \
      --datadir "$DATA/db" --status "$DATA/status.json" >> "$DATA/follow.log" 2>&1 &
    child=$!
    while kill -0 "$child" 2> /dev/null; do flush; sleep 2; done
    rc=0; wait "$child" || rc=$?
    flush
    # reached --to: look for the next gap (the loop ends at it)
    if [ "$rc" -eq 0 ] && [ -n "$to" ] && [ "$stop" -eq 0 ]; then continue; fi
    [ "$rc" -ne 0 ] && [ "$stop" -eq 0 ] || break
    why=$(grep -E 'error|mismatch|Mismatch' "$DATA/follow.log" | tail -n 1)
    case $why in
    *RpcError* | *Transport* | *Connection* | *Timeout* | *"retried later"* | *EndOfStream*) ;;
    *) break ;;
    esac
    restarts=$((restarts + 1))
    [ "$restarts" -le "$RESTARTS" ] || break
    # No new height across STUCK restarts: the RPC keeps refusing the same
    # heights (e.g. 503 'certificate': a height the reference finalized
    # only through a descendant has no finalization of its own, and
    # devnet-follow needs one per block). Final.
    if [ "$last" = "$prev" ]; then stuck=$((stuck + 1)); else stuck=0; fi
    prev=$last
    [ "$stuck" -lt "$STUCK" ] || break
    echo "zempo-node: follower restart $restarts after: $why" >&2
    sleep 3
  done
  kill "$tailer" 2> /dev/null || true
  if [ "$rc" -ne 0 ] && [ "$stop" -eq 0 ]; then
    why=$(grep -E 'error|mismatch|Mismatch' "$DATA/follow.log" | tail -n 1)
    # The first height past the last record whose finalization PEERS refuses.
    body="" i=$((last + 1))
    while [ "$i" -le $((last + 200)) ]; do
      body="$body${body:+,}{\"jsonrpc\":\"2.0\",\"id\":$i,\"method\":\"consensus_getFinalization\",\"params\":[{\"height\":$i}]}"
      i=$((i + 1))
    done
    refused=$(curl -sf -X POST -H 'content-type: application/json' --data "[$body]" "$PEERS" |
      jq -r '[.[] | select(.error)] | sort_by(.id) | first | select(. != null) |
        "consensus_getFinalization(\(.id)) -> \(.error.code) \(.error.data)"' 2> /dev/null || true)
    echo "blk $((last + 1)) FAIL rc=$rc $why${refused:+ (first refused: $refused)}" | tee -a "$DATA/blocks.log"
  fi
  exit "$rc"
  ;;
validator) ;;
*) echo "zempo-node: ROLE must be follower or validator" >&2; exit 2 ;;
esac

[ -x "$ZEMPO_BIN" ] || { echo "zempo-node: no $ZEMPO_BIN (zempo-build.sh)" >&2; exit 1; }
for f in signing.key signing.share enode.key; do
  [ -f "$SLOT/$f" ] || { echo "zempo-node: no $SLOT/$f" >&2; exit 1; }
done
SLOT=$(cd "$SLOT" && pwd)
ADDR=${CONSENSUS_ADDR:-$(basename "$SLOT")}
if [ -z "${SECRET:-}" ]; then
  SECRET=$DATA/secret
  printf 'tempo-localnet-signing-key-secret\n' > "$SECRET"; chmod 600 "$SECRET"
fi
if [ "$PEERS" = auto ]; then
  PEERS=""
  for d in "$(dirname "$G")"/*:*; do
    [ -f "$d/enode.identity" ] || continue
    [ "$(cd "$d" && pwd)" = "$SLOT" ] && continue
    n=$(basename "$d"); ip=${n%:*}; p=${n##*:}
    PEERS="$PEERS${PEERS:+,}enode://$(tr -d '[:space:]' < "$d/enode.identity")@$ip:$((p + 1))"
  done
fi

set -- "$ZEMPO_BIN" node --chain "$G" --datadir "$DATA/db" \
  --consensus.signing-key "$SLOT/signing.key" --consensus.secret "$SECRET" \
  --consensus.signing-share "$SLOT/signing.share" \
  --consensus.listen-address "$ADDR" --consensus.metrics-address "127.0.0.1:$((B + 2))" \
  --trusted-peers "$PEERS" --port $((B + 1)) --discovery.port $((B + 1)) \
  --discovery.v5.port $((B + 4)) --p2p-secret-key "$SLOT/enode.key" --authrpc.port $((B + 3)) \
  --http --http.addr 127.0.0.1 --http.port $((B + 5)) --http.api all \
  --ws --ws.addr 127.0.0.1 --ws.port $((B + 5)) --ws.api all \
  --metrics "127.0.0.1:$((B + 6))" --ipcpath "$DATA/reth.ipc" \
  --consensus.use-local-defaults --consensus.bypass-ip-check \
  --log.stdout.filter "$LOG_FILTER"
# shellcheck disable=SC2086
set -- "$@" $EXTRA
if [ "$HOLD" -gt 0 ]; then set -- timeout -s TERM -k 30 "$HOLD" "$@"; fi
if [ -n "$LOCK" ]; then
  # Once the lock is ours, wait SETTLE seconds before signing, so the
  # previous holder's last view (a vote or a proposal with the same share)
  # is over: two signers in one view is equivocation.
  echo "zempo-node: waiting for $LOCK" >&2
  set -- flock "$LOCK" sh -c 'echo "zempo-node: got the lock" >&2; sleep "$0"; exec "$@"' "$SETTLE" "$@"
fi
echo "zempo-node: validator $ADDR rpc http://127.0.0.1:$((B + 5)) data $DATA" >&2
exec "$@"
