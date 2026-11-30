#!/bin/sh
# Sync from the peer network with no RPC: tests/node/tlnet's network (5 of a
# 7-validator localnet, slots 2..6, every one the full-state tl validator of
# scripts/node-devnet/build-validator.sh) with devp2p on ("D" lines), so each
# validator serves eth/68 headers and bodies from its finalized block store
# and gossips each finalization certificate on tempo/1, as tempo's nodes do
# (net/dpeers.tl). Once the chain is past CATCH blocks, the follower
# (scripts/node-follow/p2p.sh: net/p2p_fetch.tl into drivers/node_follow.tl,
# full state from genesis) is started with the five enodes and nothing else:
# block 0 and the genesis alloc, then a catch-up to the certified tip (the
# blocks before it finalized through its certificate, fin=desc) and live
# following, every block executed with its state root, receipts and bloom
# checked, until it imported COUNT blocks. Checks: every block all ok, each
# finalized (fin=ok or desc, none na or bad), some with their own
# certificate, no reorg or gap, and the hashes the follower imported are the
# validators' finalized digests (their F lines).
# usage: tests/node/tlnet/p2p.sh <tl0c>   (the seed; from the repository root; needs jq)
# env: TLNET_BIN (a validator already built from this tree), FOLLOW_BIN (a
#      node_follow built with STATE_FILES=full), FETCH_BIN (a p2p_fetch),
#      PORT (devp2p base port, default 18790), CATCH (default 60), COUNT
#      (default 120), KEEP (copy logs there on failure)
#      (the consensus ports are the localnet's 8200..8600: one run per host,
#      which TLNET_LOCK enforces: tests/node/tlnet/lock.sh)
set -eu
TLC=$1
D=$(pwd)/tests/node/tlnet
OUT=$(mktemp -d)
PIDS=""
trap 'for p in $PIDS; do kill $p 2> /dev/null || :; done; rm -rf "$OUT"' EXIT
V=${TLNET_BIN:-}
if [ -z "$V" ]; then V=$OUT/val; sh scripts/node-devnet/build-validator.sh "$TLC" "$V" > /dev/null; fi
FB=${FOLLOW_BIN:-}
if [ -z "$FB" ]; then FB=$OUT/follow; STATE_FILES=full TL0C=$TLC sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$FB" > /dev/null; fi
PF=${FETCH_BIN:-}
if [ -z "$PF" ]; then PF=$OUT/p2p_fetch; sh scripts/node-follow/build-p2p.sh "$TLC" "$PF" > /dev/null; fi
. "$D/lock.sh"
tlnet_lock
B=${PORT:-18790}
CATCH=${CATCH:-60}
COUNT=${COUNT:-120}
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
gzip -dc $D/node0.txt.gz > "$OUT/node0.txt"
G=$OUT/genesis.json
GT=$(jq -r '.timestamp // "0x0"' "$G"); GT=$(printf '%d' "$GT")
FK=$(jq -r '.config | to_entries[] | select((.key|test("(Block|Time)$")) and (.value|type=="number"))
  | (if (.key|test("Time$")) then "t" else "b" end) + (.value|tostring)' "$G" | paste -sd, -)
SLOTS="2 3 4 5 6"
while read -r i k s; do echo "$k" > "$OUT/key$i"; echo "$s" > "$OUT/share$i"; done < $D/slots.txt
for i in $SLOTS; do
  { echo "D key $OUT/enode$i.key"; echo "D port $((B + i))"; echo "D forks $GT ${FK:-b0}"; cat "$OUT/node0.txt"; } > "$OUT/in$i"
  "$V" "8${i}00" "$(cat "$OUT/key$i")" "$OUT/share$i" "$G" 1000 "$OUT/j$i" 2000 0 < "$OUT/in$i" >> "$OUT/o$i" 2>> "$OUT/e$i" &
  PIDS="$PIDS $!"
done
fail=0
check() { if [ "$2" = ok ]; then echo "$1: ok"; else echo "$1: FAIL ${3:-}"; fail=1; fi; }
fin_of() { x=$(grep -h '^F .* n=' "$OUT/o$1" 2> /dev/null | tail -n 1 | sed 's/.* n=\([0-9]*\).*/\1/'); echo "${x:-0}"; }
t=0; while [ "$(fin_of 3)" -lt "$CATCH" ] && [ $t -lt 600 ]; do sleep 1; t=$((t + 1)); done
PEERS=""
for i in $SLOTS; do
  e=$(grep -ho 'enode://[0-9a-f]*' "$OUT/o$i" "$OUT/e$i" | head -n 1)
  [ -n "$e" ] && PEERS="$PEERS${PEERS:+,}$e@127.0.0.1:$((B + i))"
done
np=$(echo "$PEERS" | tr , '\n' | grep -c enode || :)
check "validators finalized $(fin_of 3) blocks in ${t}s, $np enodes" "$([ "$np" = 5 ] && [ "$(fin_of 3)" -ge "$CATCH" ] && echo ok || echo bad)"
t0=$(date +%s%3N)
W=$OUT/fw SECS=600 FOLLOW_BIN=$FB FETCH=$PF sh scripts/node-follow/p2p.sh "$G" "$PEERS" "$COUNT" > "$OUT/f" 2> "$OUT/fe" || echo "follower exited $?" >> "$OUT/fe"
t1=$(date +%s%3N)
nb=$(grep -c '^blk ' "$OUT/f" || :)
nok=$(grep '^blk ' "$OUT/f" | grep -c 'code=ok\|genesis=ok' || :)
fok=$(grep -c '^blk .* fin=ok' "$OUT/f" || :)
fdesc=$(grep -c '^blk .* fin=desc' "$OUT/f" || :)
fbad=$(grep -c '^blk .* fin=\(na\|bad\)' "$OUT/f" || :)
nstate=$(grep -c '^blk .* state=ok' "$OUT/f" || :)
sum=$(grep '^summary' "$OUT/f" | tail -n 1)
check "follower imported $nb blocks over devp2p alone, all ok $nok, state=ok $nstate" "$([ "$nb" -ge "$COUNT" ] && [ "$nok" = "$nb" ] && [ "$nstate" = $((nb - 1)) ] && echo ok || echo bad)" "$(tail -n 2 "$OUT/fe" | tr '\n' ' ')"
check "finalized: $fok own certificate, $fdesc through a descendant, $fbad na/bad" "$([ "$fbad" = 0 ] && [ "$fok" -gt 0 ] && [ "$fdesc" -gt 0 ] && [ $((fok + fdesc)) = $((nb - 1)) ] && echo ok || echo bad)"
check "no reorg or gap" "$(echo "$sum" | grep -q 'reorgs=0 gaps=0' && echo ok || echo bad)" "$sum"
# the follower's hashes are the validators' finalized digests
grep -h '^F .* n=' "$OUT"/o? | sed 's/^F [0-9]* \(0x\)\{0,1\}\([0-9a-f]*\).* n=\([0-9]*\).*/\3 \2/' | sort -u > "$OUT/fd"
grep '^blk ' "$OUT/f" | awk '$2 > 0 { h = $3; sub(/^0x/, "", h); print $2, h }' | sort -u > "$OUT/bd"
nm=$(join "$OUT/fd" "$OUT/bd" | awk '$2 != $3' | wc -l); nj=$(join "$OUT/fd" "$OUT/bd" | wc -l)
check "$nj imported heights named in validators' F lines, $nm differ" "$([ "$nj" -gt 0 ] && [ "$nm" = 0 ] && echo ok || echo bad)"
grep '^p2p: next=' "$OUT/fe" | tail -n 1
echo "sync: $nb blocks in $((t1 - t0)) ms; $(echo "$sum" | grep -o 'blocks_per_s_x100=[0-9]*\|lag_ms_avg=[0-9]*' | tr '\n' ' ')"
for i in $SLOTS; do grep -h '^node: ' "$OUT/o$i" | tail -n 1 | cut -c1-200; done | head -n 1
if [ "$fail" != 0 ] && [ -n "${KEEP:-}" ]; then mkdir -p "$KEEP"; cp "$OUT"/o? "$OUT"/e? "$OUT/f" "$OUT/fe" "$KEEP"/ 2> /dev/null || :; fi
exit $fail
