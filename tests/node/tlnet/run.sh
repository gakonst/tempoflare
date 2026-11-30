#!/bin/sh
# A Tempo network of tempolang validators only: 5 of a 7-validator localnet
# (tempo v1.18.3 generate-localnet --seed 1, chain 1337, slots on
# 127.0.0.1:8000 + 100 i; genesis.json.gz with its epoch length set to 40)
# run the full-state validator (scripts/node-devnet/build-validator.sh)
# from genesis on loopback, slots 2..6 (slots.txt: slot, ed25519 key, BLS
# share; test keys), with the genesis-only node input from genesis.json alone
# (src-tl/node/genesis.sh with no RPC: block 0 is built by each validator,
# whose anchored genesis must be node0.txt.gz's block 0, tempo's). The two
# missing slots leave exactly a quorum (5 of 7), so the chain finalizes only
# while all five vote and propose, and no tempo node is there to start it.
# A sixth validator, slot 7 (no genesis player, no share: "-"), joins and
# slot 6 leaves through one reshare among the tempolang validators. Each
# validator's node input names a mempool file (an "M" line) that gets, at
# genesis, the two Validator Config V2 transactions of txs.txt, both from
# the V2 owner (test key 0, 0xf39f..2266): "add" (addValidator of slot 7's
# key, address 0x2361..1E8f, ingress 127.0.0.1:8700) and "remove"
# (deactivateValidator(6), slot 6's V2 index). The outcome at block 39
# names slots 0..5 and 7 the next players, epoch 1's round (all five
# genesis dealers' logs needed, each in a block its dealer proposes: every
# dealer builds its log once its five live players acked, early in the
# epoch, and must lead a view before the boundary; at 20 blocks one of them
# still often leads none, so the round fails and the players carry over)
# deals slot 7 a share, and from epoch 2 the players are
# slots 0..5 and 7: 5 live of 7, so nothing finalizes without slot 7's
# votes, and slot 6 is removed.
#  1. slot 6 stopped in epoch 0: finality stalls (4 of 7).
#  2. slot 6 restarted from its journal and the genesis input: it commits
#     the blocks it had from its own block store (JOURNAL.blocks), catches
#     up the rest from its peers and finality resumes.
#  3. every validator finalizes block 85 with the same digests, each genesis
#     one proposed blocks and ended epochs 0 and 1, slot 7 entered epochs 0
#     and 1 with no share and a later one (epoch 2, or 3 after a failed
#     round) with one, and slot 6 that epoch with none, saying it was
#     removed.
#  4. slot 6 stopped: the other five, slot 7 among them, finalize 10 more
#     blocks.
#  5. slot 7, which the quorum now needs, restarted without its block store
#     and from the genesis-only input (more than two epochs behind): it
#     catches up from its peers (Finalized{h}, which they answer from their
#     stores) and finality resumes; all agree on every digest, and every F
#     line is whole.
# txs.txt was made with tempo v1.18.3 and cast 1.8.7 (both deterministic:
# RFC 8032 and RFC 6979 signatures), key7 holding 0x and slot 7's key:
#   sig=$(tempo consensus create-add-validator-signature \
#     --validator-address 0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f \
#     --consensus.public-key 0x11938a5584ddbe9652747ea177d68a8ad51b78d1b600377bcc806d54fcec23d2 \
#     --ingress 127.0.0.1:8700 --egress 127.0.0.1 \
#     --fee-recipient 0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f \
#     --signing-key key7 --chain-id-from-rpc-url <anvil --chain-id 1337>)
#   cast mktx --private-key <test key 0> --chain 1337 --nonce 0 \
#     --gas-limit 10000000 --gas-price 40gwei --priority-gas-price 0 \
#     0xCCCCCCCC00000000000000000000000000000001 \
#     'addValidator(address,bytes32,string,string,address,bytes)' \
#     0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f <slot 7's public key> \
#     127.0.0.1:8700 127.0.0.1 0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f $sig
#   cast mktx (the same, --nonce 1) ... 'deactivateValidator(uint64)' 6
# usage: tests/node/tlnet/run.sh <tlc>   (from the repository root)
# env: TLNET_BIN (a validator already built from this tree), KEEP (a directory
#      to copy the validators' logs and journals into on failure), TLNET_LOCK
#      (the lock that keeps runs on one host apart: tests/node/tlnet/lock.sh)
# Exits 1 on any failure.
set -eu
TLC=$1
D=$(pwd)/tests/node/tlnet
OUT=$(mktemp -d)
PIDS=""
trap 'for p in $PIDS; do kill $p 2> /dev/null || :; done; rm -rf "$OUT"' EXIT
V=${TLNET_BIN:-}
if [ -z "$V" ]; then V=$OUT/val; sh scripts/node-devnet/build-validator.sh "$TLC" "$V"; fi
# one localnet at a time on this host: its ports are fixed (lock.sh)
. "$D/lock.sh"
tlnet_lock
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
# block 0 from genesis.json (genesis.sh's E line), not tempo's block 0
sh src-tl/node/genesis.sh "$OUT/genesis.json" - > "$OUT/node0.txt"
GH=$(gzip -dc $D/node0.txt.gz | awk '$1 == "B" && $2 == 0 { print substr($3, 3) }')
GEN="2 3 4 5 6"; ALL="$GEN 7"; SLOTS=$ALL
while read -r i k s; do
  echo "$k" > "$OUT/key$i"
  if [ "$s" = - ]; then echo - > "$OUT/sharearg$i"; else echo "$s" > "$OUT/share$i"; echo "$OUT/share$i" > "$OUT/sharearg$i"; fi
  : > "$OUT/m$i"; { echo "M $OUT/m$i"; cat "$OUT/node0.txt"; } > "$OUT/in$i"
done < $D/slots.txt
# tx NAME: txs.txt's transaction NAME into every validator's mempool
tx() { x=$(awk -v n="$1" '$1 == n { print $2 }' $D/txs.txt); for i in $ALL; do echo "T $x" >> "$OUT/m$i"; done; }
# slot 2 runs with TL_TRACE=1 (scripts/mixnet/trace.sh's stage lines), the rest without
start() {
  tr=0; [ "$1" != 2 ] || tr=1
  TL_TRACE=$tr "$V" "8${1}00" "$(cat "$OUT/key$1")" "$(cat "$OUT/sharearg$1")" "$OUT/genesis.json" 1000 "$OUT/j$1" 2000 0 < "$OUT/in$1" >> "$OUT/o$1" 2>> "$OUT/e$1" &
  eval "P$1=$!"; PIDS="$PIDS $!"
}
# the highest finalized height of slot $1 (F <view> <digest>[ *] n=<height> w=<ms>;
# a finalization still missing blocks says pending, and n= comes later)
fin() { awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/ && substr($i, 3) + 0 > m) m = substr($i, 3) + 0 } END { print m + 0 }' "$OUT/o$1" 2> /dev/null || echo 0; }
low() { m=; for i in $SLOTS; do f=$(fin $i); [ -z "$m" ] || [ "$f" -lt "$m" ] && m=$f; done; echo "$m"; }
high() { m=0; for i in $SLOTS; do f=$(fin $i); [ "$f" -gt "$m" ] && m=$f; done; echo "$m"; }
# every slot reaches height $1 within $2 seconds: the seconds it took, or fails
reach() { t=0; while [ "$(low)" -lt "$1" ]; do [ $t -lt "$2" ] || return 1; sleep 1; t=$((t + 1)); done; echo $t; }
# heights at which two validators finalized different digests
disagree() { cat "$OUT"/o* | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) { bad++; print "tlnet: height " n ": " d[n] " and " $3 > "/dev/stderr" } d[n] = $3 } END { print bad + 0 }'; }
# slot $1 entered epoch $2 with (share) or without (noshare) a share
# ("E <epoch> <boundary digest> share <index>|noshare")
entered() { cat "$OUT/o$1" "$OUT/e$1" | awk -v e="$2" -v s="$3" '$1 == "E" && $2 == e && $4 == s { f = 1 } END { exit !f }'; }
fail=0
tx add; tx remove
for i in $ALL; do start $i; done
# slot 7 follows as an observer until epoch 2: the genesis players set the pace
SLOTS=$GEN
if x=$(reach 8 120); then echo "genesis to 8: ok"; echo "  took ${x}s" >&2; else echo "genesis to 8: FAIL (lowest $(low))"; fail=1; fi
ng=0; for i in $ALL; do grep -q "^node: anchored genesis $GH\$" "$OUT/o$i" && ng=$((ng + 1)); done
[ $ng = 6 ] && echo "block 0 built from genesis.json: 6 of 6" || { echo "block 0 built from genesis.json: FAIL ($ng of 6 anchored $GH)"; fail=1; }
kill $P6; wait $P6 2> /dev/null || :
SLOTS="2 3 4 5"
sleep 8; a=$(high); sleep 20; b=$(high)
[ "$b" -le $((a + 1)) ] && echo "4 of 7 stall: ok" || { echo "4 of 7 stall: FAIL ($a -> $b)"; fail=1; }
start 6; SLOTS=$GEN
if x=$(reach $((b + 10)) 180); then echo "slot 6 back, finality resumed: ok"; echo "  took ${x}s" >&2; else echo "slot 6 back, finality resumed: FAIL (lowest $(low), stalled at $b)"; fail=1; fi
# the restart resumed from its own block store, not from its peers
sr=$(sed -n 's/^node: from the block store \([0-9]*\) blocks 1\.\..*/\1/p' "$OUT/o6" | tail -n 1)
[ "${sr:-0}" -ge 8 ] && echo "slot 6 restart from its block store: ok" || { echo "slot 6 restart from its block store: FAIL (${sr:-none})"; fail=1; }
SLOTS=$ALL
if x=$(reach 85 240); then echo "to 85: ok"; echo "  took ${x}s" >&2; else echo "to 85: FAIL (lowest $(low))"; fail=1; fi
# the epoch slot 7 took its share in: 2, or 3 when epoch 1's round failed
k=2; entered 7 2 share || k=3
if [ $k = 3 ] && [ $fail = 0 ]; then echo "  epoch 1's round failed; waiting for epoch 3" >&2; reach 125 120 > /dev/null || :; fi
bad=$(disagree); [ "$bad" = 0 ] && echo "digests agree: ok" || { echo "digests agree: FAIL ($bad heights)"; fail=1; }
np=0; for i in $GEN; do [ "$(grep -c '^P ' "$OUT/o$i")" -gt 0 ] && np=$((np + 1)); done
[ $np = 5 ] && echo "proposers: 5 of 5" || { echo "proposers: FAIL ($np of 5)"; fail=1; }
# speculative builds (node/propose.tl pr_sp_build): some validator proposed a
# block it built on a verified parent before its view, in a forked child
# (pr_fork: spec forks > 0) whose overlay it sealed from the write set
nsp=0; nfk=0; for i in $GEN; do u=$(grep -ao 'spec built/used [0-9]*/[0-9]*' "$OUT/e$i" | tail -1 | sed 's/.*\///'); nsp=$((nsp + ${u:-0}))
  f=$(grep -ao 'spec forks/waits/lost [0-9/]*' "$OUT/e$i" | tail -1); echo "  slot $i: $(grep -ao 'spec built/used [0-9/]*' "$OUT/e$i" | tail -1) $f $(grep -ao 'spec other leader [0-9]*' "$OUT/e$i" | tail -1)"
  f=${f#spec forks/waits/lost }; f=${f%%/*}; nfk=$((nfk + ${f:-0})); done
[ $nsp -gt 0 ] && [ $nfk -gt 0 ] && echo "speculative blocks proposed: ok" || { echo "speculative blocks proposed: FAIL"; fail=1; }
ne=0; for i in $GEN; do grep -q '^EPOCH 0 ' "$OUT/e$i" && grep -q '^EPOCH 1 ' "$OUT/e$i" && ne=$((ne + 1)); done
[ $ne = 5 ] && echo "epochs 0 and 1 ended: 5 of 5" || { echo "epochs 0 and 1 ended: FAIL ($ne of 5)"; fail=1; }
entered 7 0 noshare && entered 7 1 noshare && entered 7 $k share && echo "slot 7 added: ok" || { echo "slot 7 added: FAIL"; fail=1; }
# each genesis dealer built epoch 1's log from 5 acks before the epoch's
# first block (it deals on entering the epoch and builds the log once every
# player it is connected to acked; it used to take until around block 60):
# "dealt in epoch 1 acks 5/7 ... at height H", H the finalized height then
nd=0; for i in $GEN; do awk '/dealt in epoch 1 acks/ { split($7, a, "/"); if (a[1] >= 5 && $NF + 0 < 40) f = 1 } END { exit !f }' "$OUT/e$i" && nd=$((nd + 1)); done
[ $nd = 5 ] && echo "early logs: 5 of 5" || { echo "early logs: FAIL ($nd of 5)"; fail=1; }
echo "  slot 7 a player from epoch $k: $(grep -c '^V ' "$OUT/o7") votes, $(grep -c '^P ' "$OUT/o7") proposals" >&2
entered 6 $k noshare && grep -q 'removed, following' "$OUT/e6" && echo "slot 6 removed: ok" || { echo "slot 6 removed: FAIL"; fail=1; }
kill $P6; wait $P6 2> /dev/null || :
SLOTS="2 3 4 5 7"; c=$(high)
if x=$(reach $((c + 10)) 60); then echo "slot 6 gone, 5 of 7 finalize: ok"; echo "  took ${x}s" >&2; else echo "slot 6 gone, 5 of 7 finalize: FAIL (lowest $(low), from $c)"; fail=1; fi
kill $P7; wait $P7 2> /dev/null || :
rm -f "$OUT/j7.blocks"; d=$(high); mv "$OUT/o7" "$OUT/o7.1"
start 7
if x=$(reach $((d + 10)) 180); then echo "slot 7 back from genesis, caught up from its peers: ok"; echo "  took ${x}s from block $d ($(grep -o 'sync gap [0-9]*' "$OUT/e7" | tail -n 1 || :))" >&2; else echo "slot 7 back from genesis, caught up from its peers: FAIL (lowest $(low), from $d)"; fail=1; fi
bad=$(disagree); [ "$bad" = 0 ] && echo "digests agree: ok" || { echo "digests agree: FAIL ($bad heights)"; fail=1; }
# every F line whole: nothing printed while a block commits lands in it
nf=$(cat "$OUT"/o* | grep '^F' | grep -cvE '^F [0-9]+ [0-9a-f]{64}( \*)?( n=[0-9]+( fin_us=[0-9]+)?| pend| fail=[0-9]+) w=[0-9]{13}$' || :)
[ "$nf" = 0 ] && echo "F lines whole: ok" || { echo "F lines whole: FAIL ($nf)"; fail=1; }
# TL_TRACE: slot 2 logged every stage (build, proposal, verify, votes,
# finalization, commit) and its committed transactions; slot 3 nothing
tb=$(awk '$1 == "TB" && length($4) == 16 { e[$2] = 1 } END { print e["b"] + e["p"] + e["v"] + e["w"] + e["n"] + e["k"] + e["f"] + e["c"] }' "$OUT/o2")
[ "$tb" = 8 ] && ! grep -q '^T[ABC] ' "$OUT/o3" && echo "TL_TRACE stage lines: ok" || { echo "TL_TRACE stage lines: FAIL ($tb of 8 kinds)"; fail=1; }
echo "tlnet: finalized $(low)..$(high), disagreements $bad" >&2
[ $fail = 0 ] && echo "tlnet: ok" || { echo "tlnet: FAIL"; [ -z "${KEEP:-}" ] || { mkdir -p "$KEEP"; cp "$OUT"/o* "$OUT"/e? "$OUT"/j? "$OUT"/j?.blocks "$OUT"/m? "$KEEP"/ 2> /dev/null || :; }; }
exit $fail
