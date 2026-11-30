#!/bin/sh
# A peer's block from arrival to verdict, on the network a benchmark runs:
# tests/node/tlnet's five validators (5 of a 7-validator localnet, slots
# 2..6, from genesis on loopback, exactly a quorum) on the disk3 validator by
# default (VAL_STATE), "G *" on each input (gossip to all, as the AWS
# harness runs with TL_GOSSIP_DEEP=0), each slot's mempool file fed its own
# test key's pre-signed EIP-1559 pathUSD transfers (slot 2 + k: key k;
# NONCES each, CHUNK more every FEED_MS), so a leader's block holds
# transactions its peers took by gossip. Each node input has "U 1": every
# block node_verify executes prints its "node: vx" line (node/val_glue.tl
# vg_vx_vline: txs, us its vt_apply, arr_ms from its bytes' arrival to the
# verdict, vs_ms from the arrival to node_verify, nv_us node_verify's time,
# vpx= TL_PAR's persistent workers forked/restarted so far, dl_us= the
# last seal of a verified block after its vote: its us/deferred/failed so
# far/the site that ran it/us from the verdict). VAL_ENV
# defaults to TL_PAR=4, so the validators have TL_PAR workers as the
# validator's default gives them on 8 CPUs or more (a quarter of its CPUs).
# On disk3 the validators run as scripts/harness/tempo runs a v2 bundle,
# with the stager (TL_D3_STX=1: v2's staging, WAL and merges in a process
# of their own) and the lagging mempool reads (TL_D3R_LAG=1); either set
# to 0 runs the binary's default. Without the stager the validator itself
# forks a merger every 32 finalized blocks (store/v2_merge.tl v2m_fork,
# under v2_finalize_kept), which the benchmark network never does, and
# its vx line's flt= (in node_verify plus since the line before) counted
# about twice the faults a peer block (smoke on a 5-CPU host, NONCES=40000,
# N=2 each: 1,465 and 1,421 without the stager, 690 and 805 with it).
# Checks:
#  - the five finalize and agree on every digest;
#  - every transfer is included (each key's nonce on slot 3's RPC);
#  - no proposal fails verification (invalid 0, no X line), and peers
#    verified blocks with transactions (vx lines with txs > 0);
#  - peers sealed verified blocks after their vote (node/voter.tl
#    vt_settle: dl_us='s deferred count above 0) and no such seal failed
#    (its failed count 0: a failed one leaves the block to execute again);
#  - disk3 (VAL_STATE=disk3): no TL_PAR verify worker was ever forked
#    (every vx line's vpx= is 0/0). disk3 has no write-set mirror
#    (node/state_disk3_stub.tl), so node/vpx.tl's workers cannot follow its
#    state; before node/vpx.tl's vpx_hand stopped at if_par_veto, every block of
#    TL_PAR_MIN transactions forked and reaped them twice between its
#    arrival and its verdict (bugrev/d3_vpx_churn).
# Then prints the mean of each split over the blocks with transactions
# (smoke numbers of this host, not a benchmark).
# usage: tests/node/tlnet/verify_net.sh <tlc>   (from the repository root; needs curl, jq)
# env: TLNET_BIN (the validator; default STATE_FILES=VAL_STATE built from this
#      tree), VAL_STATE (disk3, disk2 or full), VAL_ENV (default
#      "TL_PAR=4 TL_GOSSIP_DEEP=0"), GOSSIP (1; 0: no G line, so every
#      sender is recovered in verify), NONCES (2000), CHUNK (250), FEED_MS
#      (300), WAIT (seconds, 240), PORT (RPC base port, 18980), DT (the V2
#      datadir tool; default built), PAIRS (2000), KEEP (copy the logs there
#      on failure), LOGS (copy them there always)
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
ST=${VAL_STATE:-disk3}
case $ST in full|disk2|disk3) ;; *) echo "tlnet verify_net: VAL_STATE is full, disk2 or disk3"; exit 2 ;; esac
V=${TLNET_BIN:-}
if [ -z "$V" ]; then V=$OUT/val; STATE_FILES=$ST sh scripts/node-devnet/build-validator.sh "$TLC" "$V" > "$OUT/build.log" 2>&1 || { tail -n 3 "$OUT/build.log"; echo "tlnet verify_net: FAIL validator build"; exit 1; }; fi
VE=${VAL_ENV-TL_PAR=4 TL_GOSSIP_DEEP=0}
GS=${GOSSIP:-1}
for x in rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl \
  crypto/secp256k1_sign.tl drivers/tx_sign.tl; do cat "$S/$x"; printf '\n\034'; done | "$TLC" build0 > "$OUT/sign"
chmod +x "$OUT/sign"
. "$D/lock.sh"
tlnet_lock
B=${PORT:-18980}; W=${WAIT:-240}; N=${NONCES:-2000}; CH=${CHUNK:-250}; FMS=${FEED_MS:-300}
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
gzip -dc $D/node0.txt.gz > "$OUT/node0.txt"
SLOTS="2 3 4 5 6"
while read -r i k s; do echo "$k" > "$OUT/key$i"; echo "$s" > "$OUT/share$i"; done < $D/slots.txt
SV=""
if [ "$ST" != full ]; then
  DTL=${DT:-}
  if [ -z "$DTL" ]; then DTL=$OUT/datadir_tool; V2=1 sh scripts/harness/build-datadir.sh "$DTL" > "$OUT/dt.log" 2>&1 || { tail -n 3 "$OUT/dt.log"; echo "tlnet verify_net: FAIL datadir tool build"; exit 1; }; fi
  tld() { env TL_DATADIR_V2=1 TL_DATADIR_TOOL="$DTL" bash scripts/harness/tl-datadir "$@"; }
  python3 -I tests/store/temposb_gen.py "$OUT/dump.bin" 0x20c0000000000000000000000000000000000000,0x20c0000000000000000000000000000000000001,0xfeec000000000000000000000000000000000000 "${PAIRS:-2000}" --blocks-per-addr 2 --seed 7 > "$OUT/dump.log" 2>&1
  tld init-from-binary-dump --chain "$OUT/genesis.json" --datadir "$OUT/dd" "$OUT/dump.bin" > "$OUT/dd.import" 2>&1 || { tail -n 3 "$OUT/dd.import"; echo "tlnet verify_net: FAIL datadir import"; exit 1; }
  rm -f "$OUT/dump.bin"
  SV="TL_SPLITVAL=${TL_SPLITVAL:-1}"
  # as scripts/harness/tempo runs a v2 bundle: the stager owns datadir v2
  # (its merges are forked from it, not from the validator) and the
  # mempool process's reads lag the table
  [ "$ST" != disk3 ] || SV="$SV TL_D3_STX=${TL_D3_STX:-1} TL_D3R_LAG=${TL_D3R_LAG:-1}"
  # disk3's record table and the stager's resident ring sized to this
  # run's few thousand accounts, not the host's defaults (8 GiB of table,
  # partly populated at the open, and 512 MiB of ring, each validator):
  # the five took some 20 GB at the defaults, 12 GB so
  [ "$ST" != disk3 ] || SV="$SV TL_V3_RT_MIB=${TL_V3_RT_MIB:-256} TL_D3X_RING=${TL_D3X_RING:-64}"
fi
# the localnet's test keys 0..4 (tests/node/tlnet/rpc.sh) and their addresses
KEYS="ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d 5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a 7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6 47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"
ADDRS="f39fd6e51aad88f6f4ce6ab8827279cfffb92266 70997970c51812dc3a010c7d01b50e0d17dc79c8 3c44cdddb6a900fa2b585dd299e03d12fa4293bc 90f79bf6eb2c4f870365e785982e1f101e93b906 15d34aaf54267db7d7c367839aaf71a00a2c6a65"
P=20c0000000000000000000000000000000000000
A1=70997970c51812dc3a010c7d01b50e0d17dc79c8
k=0
for key in $KEYS; do
  j=0; while [ $j -lt "$N" ]; do printf 'E %s 1337 %d 1000000000 40000000000 300000 %s 0 a9059cbb000000000000000000000000%s%064x\n' "$key" $j $P $A1 $((j + 1)); j=$((j + 1)); done | "$OUT/sign" > "$OUT/raw$k"
  [ "$(grep -c '^0x' "$OUT/raw$k")" = "$N" ] || { echo "tlnet verify_net: FAIL signing key $k"; exit 1; }
  k=$((k + 1))
done
for i in $SLOTS; do
  : > "$OUT/m$i"
  J=$OUT/j$i
  G=""; [ "$GS" = 1 ] && G="G *"
  if [ "$ST" = full ]; then { echo "M $OUT/m$i"; echo "H $((B + i))"; echo "U 1"; [ -z "$G" ] || echo "$G"; cat "$OUT/node0.txt"; } > "$OUT/in$i"
  else
    cp -a "$OUT/dd" "$OUT/dd$i"; J=$(tld run-dir --datadir "$OUT/dd$i")/journal
    { echo "M $OUT/m$i"; echo "H $((B + i))"; echo "U 1"; [ -z "$G" ] || echo "$G"; tld node-input --datadir "$OUT/dd$i"; } > "$OUT/in$i"
  fi
  # shellcheck disable=SC2086
  env $SV $VE "$V" "8${i}00" "$(cat "$OUT/key$i")" "$OUT/share$i" "$OUT/genesis.json" 1000 "$J" 2000 0 < "$OUT/in$i" >> "$OUT/o$i" 2>> "$OUT/e$i" &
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
stop
echo "  head $h in $(($(date +%s) - t0))s" >&2
bad=$(cat "$OUT"/o? | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) bad++; d[n] = $3 } END { print bad + 0 }')
nf=$(cat "$OUT"/o? | awk '$1 == "F"' | wc -l)
[ "$bad" = 0 ] && [ "$nf" -gt 0 ] && r=ok || r=bad
check "digests agree ($nf F lines)" $r "($bad heights)"
[ "$ld" = 5 ] && r=ok || r=bad
check "every transfer included ($N of each of 5 keys)" $r "($ld of 5 keys at nonce $N)"
nb=0; nx=0; nv=0
for i in $SLOTS; do
  vl=$(grep -ao 'verify ok/invalid/pending [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $3 }')
  x=$(grep -c '^X ' "$OUT/o$i" || :)
  nv=$((nv + $(echo "${vl:-0/0/0}" | cut -d/ -f1))); nb=$((nb + $(echo "${vl:-0/1/0}" | cut -d/ -f2))); nx=$((nx + x))
done
cat "$OUT"/e? "$OUT"/o? | grep -a 'node: vx [0-9]' | grep -a ' vs_ms=' > "$OUT/vx" || :
nvx=$(awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^txs=/ && substr($i, 5) + 0 > 0) n++ } END { print n + 0 }' "$OUT/vx")
[ "$nb" = 0 ] && [ "$nx" = 0 ] && [ "$nv" -gt 0 ] && [ "$nvx" -gt 0 ] && r=ok || r=bad
check "every proposal verified ($nv verified, $nvx peer blocks with transactions)" $r "($nb invalid, $nx X lines)"
ds=$(awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^dl_us=/) { split(substr($i, 7), a, "/"); if (a[2] > d) d = a[2]; if (a[3] > f) f = a[3] } } END { print d + 0, f + 0 }' "$OUT/vx")
[ "${ds% *}" -gt 0 ] && [ "${ds#* }" = 0 ] && r=ok || r=bad
check "verified blocks sealed after the vote (${ds% *} deferred)" $r "(${ds#* } failed)"
if [ "$ST" = disk3 ]; then
  vf=$(awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^vpx=/) { split(substr($i, 5), a, "/"); if (a[1] + a[2] > m) m = a[1] + a[2] } } END { print m + 0 }' "$OUT/vx")
  [ "$vf" = 0 ] && r=ok || r=bad
  check "disk3 forks no TL_PAR verify worker" $r "(vpx forks+restarts reached $vf)"
fi
awk '{ t = u = a = v = n = ""; for (i = 1; i <= NF; i++) { split($i, f, "="); if (f[1] == "txs") t = f[2]; if (f[1] == "at_us") u = f[2]; if (f[1] == "arr_ms") a = f[2]; if (f[1] == "vs_ms") v = f[2]; if (f[1] == "nv_us") n = f[2] }
  if (t + 0 > 0 && a != "?" && v != "?") { c++; st += t; su += u / 1000; sa += a; sv += v; sn += (n - u) / 1000 } }
  END { if (c) printf "  verify (mean of %d peer blocks, %d txs): arrival->verdict %.1f ms = to node_verify %.1f + vt_apply %.1f + rest of node_verify %.1f\n", c, st / c, sa / c, sv / c, su / c, sn / c }' "$OUT/vx"
[ -z "${LOGS:-}" ] || { mkdir -p "$LOGS"; cp "$OUT"/o? "$OUT"/e? "$LOGS"/ 2> /dev/null || :; }
[ $fail = 0 ] || [ -z "${KEEP:-}" ] || { mkdir -p "$KEEP"; cp "$OUT"/o? "$OUT"/e? "$KEEP"/ 2> /dev/null || :; }
[ $fail = 0 ] && echo "tlnet verify_net: ok" || echo "tlnet verify_net: FAIL"
exit $fail
