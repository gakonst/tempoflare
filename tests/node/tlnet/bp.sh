#!/bin/sh
# Block parts (node/val_glue.tl vg_bp_*, net/bparts.tl) between tempolang
# validators: with TL_BP=1 ("I 1" on each node input, the default here)
# every proposer's build sends its block's parts on channel 6 to its gossip
# peers ("G *") as it executes (node/pr_bp.tl), the final part once the
# block is sealed, before the channel 3 broadcast; with BP=2 (the test mode)
# the finished block's parts go right before the broadcast. Each peer checks
# the streamed transactions, env and digest against the block when it
# arrives. With BP=1 and CUT=<n> (TL_BP_CUT), streams are cut once their
# first part went out, as a retry round cuts them (node/pr_bp.tl: by turns
# one left aborted, one aborted and opened again, n - 1 not cut): those
# blocks still verify.
# tests/node/tlnet's network (5 of a 7-validator localnet, slots 2..6, from
# genesis on loopback, exactly a quorum; the localnet has no 4-validator
# genesis), full state, each slot's mempool file fed its own test key's
# pre-signed EIP-1559 pathUSD transfers (slot 2 + k: key k; NONCES each,
# CHUNK more every FEED_MS, so the larger blocks take more than BP_TXS and
# go in several parts); TL_RX3=1 prints a "node: bp rx3" line per streamed
# block. Checks:
#  - the five finalize and agree on every digest, every transfer is
#    included and every proposal verifies (invalid 0, no X line): parts
#    change nothing in consensus;
#  - parts were sent and received, streams ended (some of more than one
#    part: more parts received than streams ended), and the channel 3 blocks
#    they preceded were hits whose transactions, env and digest matched
#    ("bp sent/bytes/in/end/hit/miss/match/mismatch/drop" sums: hit and
#    match above 0, mismatch 0), and rx3 bp lines were printed;
#  - BP=1: the builds opened and closed streams ("bp build
#    open/close/abort/again/cut" sums), part 0 came earlier than the final
#    part (mean p0_us above fin_us: parts left during the build; without
#    CUT), and with CUT the cut streams were aborted on the wire (peer
#    aborts above 0);
#  - BP=1 without CUT: part 0 left as the build began executing: of the
#    streams of blocks of at least LEAD_TXS transactions (rx3 txs=), 90%
#    or more led their channel 3 block by more than LEAD_MS ms (p0_us; an
#    empty block's only part is its final part, and a block of a few
#    transactions executes in less than LEAD_MS); with SPEC=1 the views
#    proposed with an in-process speculative block (P lines' pre=2) are
#    left out, as such a stream goes out whole after its seal (its part 0
#    leads by the time from the seal to the proposal, ~0 when the view
#    began during the build);
#  - BP=1 with speculative builds (SPEC unset or 2: in a forked child on
#    this full state; 1: in the validator's process, as disk3 builds them):
#    the speculative blocks streamed and were proposed ("bp spec
#    open/close/used/drop/abort/unled" sums: open, close and used above 0;
#    with SPDROP=<n> (TL_BP_SPDROP) every n-th of them is not proposed but
#    built again: dropped above 0 and peer aborts above 0, and every block
#    still verifies, with no mismatch).
# Prints the sums, the abort reasons, the streams opened before their
# view and their hits ("bp next open/hit/viewdrop": a speculative build's
# stream of the next view) and the mean p0_us / fin_us (smoke numbers of
# this host, not a benchmark).
# usage: tests/node/tlnet/bp.sh <tlc>   (from the repository root; needs curl, jq)
# env: TLNET_BIN (the validator; default built from this tree), NONCES (3000),
#      CHUNK (1500), FEED_MS (200), WAIT (seconds, 240), PORT (RPC base port,
#      18980), BP (the mode, 1), CUT (TL_BP_CUT with BP=1; 0, the default, none), KEEP
#      (copy the logs there on failure), LOGS (copy them there always), SPEC
#      (the node input's "P <n>": unset or 2, speculative builds in a forked
#      child; 1, in the validator's process, as disk3 builds them; 0, every
#      proposal built by node_propose), SPDROP (TL_BP_SPDROP with BP=1; 0,
#      the default, none),
#      LEAD_MS (3), LEAD_TXS (256)
#      (the consensus ports are the localnet's 8200..8600: one run per host,
#      tests/node/tlnet/lock.sh)
set -eu
TLC=$1
D=$(pwd)/tests/node/tlnet
S=$(pwd)/src-tl
OUT=$(mktemp -d)
PIDS=""
stop() { for p in $PIDS; do kill $p 2> /dev/null || :; done; for p in $PIDS; do wait $p 2> /dev/null || :; done; PIDS=""; }
trap 'stop; rm -rf "$OUT"' EXIT
V=${TLNET_BIN:-}
if [ -z "$V" ]; then V=$OUT/val; sh scripts/node-devnet/build-validator.sh "$TLC" "$V" > "$OUT/build.log" 2>&1 || { tail -n 3 "$OUT/build.log"; echo "tlnet bp: FAIL validator build"; exit 1; }; fi
for x in rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl \
  crypto/secp256k1_sign.tl drivers/tx_sign.tl; do cat "$S/$x"; printf '\n\034'; done | "$TLC" build0 > "$OUT/sign"
chmod +x "$OUT/sign"
. "$D/lock.sh"
tlnet_lock
B=${PORT:-18980}; W=${WAIT:-240}; N=${NONCES:-3000}; CH=${CHUNK:-1500}; FMS=${FEED_MS:-200}; BPM=${BP:-1}
CUT=${CUT:-0}; [ "$BPM" = 1 ] || CUT=0; SPD=${SPDROP:-0}; [ "$BPM" = 1 ] || SPD=0
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
gzip -dc $D/node0.txt.gz > "$OUT/node0.txt"
SLOTS="2 3 4 5 6"
while read -r i k s; do echo "$k" > "$OUT/key$i"; echo "$s" > "$OUT/share$i"; done < $D/slots.txt
# the localnet's test keys 0..4 (tests/node/tlnet/rpc.sh) and their addresses
KEYS="ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d 5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a 7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6 47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"
ADDRS="f39fd6e51aad88f6f4ce6ab8827279cfffb92266 70997970c51812dc3a010c7d01b50e0d17dc79c8 3c44cdddb6a900fa2b585dd299e03d12fa4293bc 90f79bf6eb2c4f870365e785982e1f101e93b906 15d34aaf54267db7d7c367839aaf71a00a2c6a65"
P=20c0000000000000000000000000000000000000
A1=70997970c51812dc3a010c7d01b50e0d17dc79c8
k=0
for key in $KEYS; do
  j=0; while [ $j -lt "$N" ]; do printf 'E %s 1337 %d 1000000000 40000000000 300000 %s 0 a9059cbb000000000000000000000000%s%064x\n' "$key" $j $P $A1 $((j + 1)); j=$((j + 1)); done | "$OUT/sign" > "$OUT/raw$k"
  [ "$(grep -c '^0x' "$OUT/raw$k")" = "$N" ] || { echo "tlnet bp: FAIL signing key $k"; exit 1; }
  k=$((k + 1))
done
for i in $SLOTS; do
  : > "$OUT/m$i"
  { echo "M $OUT/m$i"; echo "H $((B + i))"; echo "G *"; echo "I $BPM"; [ -z "${SPEC:-}" ] || echo "P $SPEC"; cat "$OUT/node0.txt"; } > "$OUT/in$i"
  env TL_RX3=1 TL_BP_CUT=$CUT TL_BP_SPDROP=$SPD "$V" "8${i}00" "$(cat "$OUT/key$i")" "$OUT/share$i" "$OUT/genesis.json" 1000 "$OUT/j$i" 2000 0 < "$OUT/in$i" >> "$OUT/o$i" 2>> "$OUT/e$i" &
  PIDS="$PIDS $!"
done
call() { curl -s -m 10 -X POST -H 'content-type: application/json' --data "$2" "http://127.0.0.1:$((B + $1))"; }
hexn() { x=$(jq -r '.result // "0x0"' 2> /dev/null || :); printf '%d' "${x:-0}" 2> /dev/null || echo 0; }
head_of() { call "$1" '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | hexn; }
nonce_of() { call 3 "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionCount\",\"params\":[\"0x$1\",\"latest\"]}" | hexn; }
landed() { m=0; for a in $ADDRS; do [ "$(nonce_of $a)" = "$N" ] && m=$((m + 1)); done; echo $m; }
fail=0
check() { if [ "$2" = ok ]; then echo "$1: ok"; else echo "$1: FAIL ${3:-}"; fail=1; fi; }
t0=$(date +%s)
t=0; while [ "$(head_of 3)" -lt 3 ] && [ $t -lt "$W" ]; do sleep 1; t=$((t + 1)); done
j=1
while [ $j -le "$N" ]; do
  e=$((j + CH - 1)); [ $e -le "$N" ] || e=$N
  k=0
  for i in $SLOTS; do sed -n "${j},${e}p" "$OUT/raw$k" | sed 's/^/T /' >> "$OUT/m$i"; k=$((k + 1)); done
  j=$((e + 1))
  sleep "$(awk -v m="$FMS" 'BEGIN { printf "%.3f", m / 1000 }')"
done
while [ "$(landed)" != 5 ] && [ $(($(date +%s) - t0)) -lt "$W" ]; do sleep 1; done
h=$(head_of 3); ld=$(landed)
# a stats line comes every 10 s, on finalizations (node/val_glue.tl vg_stats)
sleep 12
stop
echo "  head $h in $(($(date +%s) - t0))s" >&2
bad=$(cat "$OUT"/o? | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) bad++; d[n] = $3 } END { print bad + 0 }')
nf=$(cat "$OUT"/o? | awk '$1 == "F"' | wc -l)
[ "$bad" = 0 ] && [ "$nf" -gt 0 ] && r=ok || r=bad
check "digests agree ($nf F lines, head $h)" $r "($bad heights)"
[ "$ld" = 5 ] && r=ok || r=bad
check "every transfer included ($N of each of 5 keys)" $r "($ld of 5 keys at nonce $N)"
nb=0; nx=0; nv=0
for i in $SLOTS; do
  vl=$(grep -ao 'verify ok/invalid/pending [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $3 }')
  x=$(grep -c '^X ' "$OUT/o$i" || :)
  nv=$((nv + $(echo "${vl:-0/0/0}" | cut -d/ -f1))); nb=$((nb + $(echo "${vl:-0/1/0}" | cut -d/ -f2))); nx=$((nx + x))
done
[ "$nb" = 0 ] && [ "$nx" = 0 ] && [ "$nv" -gt 0 ] && r=ok || r=bad
check "every proposal verified ($nv verified)" $r "($nb invalid, $nx X lines)"
# the last stats line's bp fields of each slot, summed
add() { echo "$1 $2" | awk '{ n = split($1, x, "/"); split($2, y, "/"); o = ""; for (k = 1; k <= n; k++) o = o (k > 1 ? "/" : "") x[k] + y[k]; print o }'; }
sum=0/0/0/0/0/0/0/0/0; abs=0/0/0/0/0/0/0/0/0; bld=0/0/0/0/0; nxt=0/0/0; spc=0/0/0/0/0/0
for i in $SLOTS; do
  s=$(grep -ao 'bp sent/bytes/in/end/hit/miss/match/mismatch/drop [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $3 }')
  a=$(grep -ao 'bp aborts malformed/leader/order/timeout/newer/peer/count/block/verify [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $4 }')
  o=$(grep -ao 'bp build open/close/abort/again/cut [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $4 }')
  x=$(grep -ao 'bp next open/hit/viewdrop [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $4 }')
  q=$(grep -ao 'bp spec open/close/used/drop/abort/unled [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $4 }')
  echo "  slot $i: bp sent/bytes/in/end/hit/miss/match/mismatch/drop ${s:-none} aborts ${a:-none} build ${o:-none} spec ${q:-none}"
  sum=$(add "$sum" "${s:-0/0/0/0/0/0/0/0/0}"); abs=$(add "$abs" "${a:-0/0/0/0/0/0/0/0/0}"); bld=$(add "$bld" "${o:-0/0/0/0/0}"); nxt=$(add "$nxt" "${x:-0/0/0}"); spc=$(add "$spc" "${q:-0/0/0/0/0/0}")
done
echo "  total: bp sent/bytes/in/end/hit/miss/match/mismatch/drop $sum aborts malformed/leader/order/timeout/newer/peer/count/block/verify $abs build open/close/abort/again/cut $bld next open/hit/viewdrop $nxt spec open/close/used/drop/abort/unled $spc"
f() { echo "$sum" | cut -d/ -f"$1"; }
cat "$OUT"/e? | grep -a '^node: bp rx3 ' > "$OUT/rx3" || :
nr=$(wc -l < "$OUT/rx3")
awk '{ for (i = 1; i <= NF; i++) { split($i, g, "="); if (g[1] == "p0_us") a += g[2]; if (g[1] == "fin_us") b += g[2] } n++ }
  END { if (n) printf "%.0f %.0f\n", a / n, b / n; else print "0 0" }' "$OUT/rx3" > "$OUT/rx3m"
p0=$(cut -d' ' -f1 "$OUT/rx3m"); pf=$(cut -d' ' -f2 "$OUT/rx3m")
echo "  rx3: $nr streamed blocks, mean p0_us $p0 fin_us $pf (part 0 / final part to the channel 3 block)"
# part 0's lead over the channel 3 block per stream (p0_us) by its
# transactions (txs=; an empty block's only part is its final part, so its
# lead is ~0 by design): of the streams with transactions, the share whose
# part 0 led by more than LEAD_MS ms (default 3), the parts per stream
LMS=${LEAD_MS:-3}; LTX=${LEAD_TXS:-256}
: > "$OUT/spv"; [ "${SPEC:-2}" != 1 ] || cat "$OUT"/o? | awk '$1 == "P" && / pre=2 / { print $2 }' > "$OUT/spv"
awk -v lms="$LMS" -v ltx="$LTX" -v spf="$OUT/spv" 'FILENAME == spf { sp[$1] = 1; next }
  { p = ""; t = ""; k = 0; v = ""; for (i = 1; i <= NF; i++) { split($i, g, "="); if (g[1] == "p0_us") p = g[2]; if (g[1] == "txs") t = g[2]; if (g[1] == "parts") k = g[2]; if (g[1] == "view") v = g[2] } if (p == "" || t == "") next
    if (t == 0) { e++; next }
    if (v in sp) { sl++; next }
    n++; q += k; if (p > lms * 1000) ok++
    if (t >= ltx) { bn++; if (p > lms * 1000) bok++ }
    if (p < 1000) b[1]++; else if (p < 20000) b[2]++; else if (p < 100000) b[3]++; else if (p < 200000) b[4]++; else b[5]++ }
  END { printf "%d %d %d %d/%d/%d/%d/%d %.1f %d %d %d\n", n, ok, e, b[1], b[2], b[3], b[4], b[5], n ? q / n : 0, bn, bok, sl }' "$OUT/spv" "$OUT/rx3" > "$OUT/lead"
read ln lok le lb lq lbn lbok lsp < "$OUT/lead"
echo "  lead: $ln streams with transactions (mean $lq parts), part 0 before the block <1/1-20/20-100/100-200/>200 ms: $lb; $lok by more than $LMS ms; $le empty blocks' streams; $lsp in-process speculative streams (sent after their seal) left out"
[ -z "${LOGS:-}" ] || { mkdir -p "$LOGS"; cp "$OUT"/o? "$OUT"/e? "$OUT/rx3" "$LOGS"/ 2> /dev/null || :; }
[ "$(f 1)" -gt 0 ] && [ "$(f 4)" -gt 0 ] && [ "$(f 3)" -gt "$(f 4)" ] && r=ok || r=bad
check "parts sent $(f 1) ($(f 2) bytes), received $(f 3), streams ended $(f 4)" $r
[ "$(f 5)" -gt 0 ] && [ "$(f 7)" -gt 0 ] && [ "$(f 8)" = 0 ] && [ "$nr" -gt 0 ] && r=ok || r=bad
check "hits $(f 5) (misses $(f 6)), matches $(f 7), mismatches $(f 8), rx3 lines $nr" $r
if [ "$BPM" = 1 ]; then
  g() { echo "$bld" | cut -d/ -f"$1"; }
  [ "$(g 1)" -gt 0 ] && [ "$(g 2)" -gt 0 ] && { [ "$CUT" -gt 0 ] || [ "$p0" -gt "$pf" ]; } && r=ok || r=bad
  check "in-build streams: opened $(g 1), closed $(g 2), aborted $(g 3), again $(g 4); mean p0_us $p0 > fin_us $pf" $r
  if [ "$CUT" -gt 0 ]; then
    pa=$(echo "$abs" | cut -d/ -f6)
    [ "$(g 5)" -gt 0 ] && [ "$pa" -gt 0 ] && r=ok || r=bad
    check "cut streams $(g 5) aborted on the wire (peer aborts $pa; $(($(g 1) - $(g 2))) left aborted), their blocks verified" $r
  else
    [ $((lbok * 10)) -ge $((lbn * 9)) ] && r=ok || r=bad   # none: every such block a speculative build's
    check "part 0 led the block by more than $LMS ms in $lbok of $lbn streams of $LTX or more transactions" $r
  fi
  if [ "${SPEC:-2}" != 0 ]; then
    h() { echo "$spc" | cut -d/ -f"$1"; }
    [ "$(h 1)" -gt 0 ] && [ "$(h 2)" -gt 0 ] && [ "$(h 3)" -gt 0 ] && r=ok || r=bad
    check "speculative streams: opened $(h 1), closed $(h 2), proposed $(h 3), dropped $(h 4), aborted $(h 5), unled $(h 6)" $r
    if [ "$SPD" -gt 0 ]; then
      pa=$(echo "$abs" | cut -d/ -f6)
      [ "$(h 4)" -gt 0 ] && [ "$pa" -gt 0 ] && r=ok || r=bad
      check "dropped speculative streams $(h 4) aborted on the wire (peer aborts $pa), their views' blocks built again and verified" $r
    fi
  fi
fi
[ $fail = 0 ] || [ -z "${KEEP:-}" ] || { mkdir -p "$KEEP"; cp "$OUT"/o? "$OUT"/e? "$KEEP"/ 2> /dev/null || :; }
[ $fail = 0 ] && echo "tlnet bp: ok" || echo "tlnet bp: FAIL"
exit $fail
