#!/bin/sh
# A pipelined validator (PIPE_PROPOSE=1, run with TL_PIPE=1) in a network of
# several keeps main's speculative builds: tests/node/tlnet's network (5 of
# a 7-validator localnet, slots 2..6, from genesis on loopback, exactly a
# quorum) with "G *" on each input (so they send one another early seed
# partials: the next leader is known before the block arrives and only it
# forks a speculative child, node/val_glue.tl vg_other_leads) and a mempool
# file each ("M"), all five fed the same pre-signed EIP-1559 pathUSD
# transfers (drivers/tx_sign.tl; test keys 0..4, NONCES each, CHUNK more of
# each key every FEED_MS) while they finalize. With more than one validator
# the pipeline idles (node/pipe_glue.tl gives every call to the old path),
# so the validators must behave as the plain one does:
#  - they finalize FIN blocks and agree on every digest;
#  - every transfer is included (each key's nonce on slot 3's RPC);
#  - no proposal fails verification (each slot's last "verify
#    ok/invalid/pending" has invalid 0, and no X line);
#  - speculative blocks were built and proposed: the five's "spec
#    built/used" sums are above 0, and with VAL_STATE=full so are their "spec
#    forks" (disk3 builds the child on the thread, no fork).
# Before node/pipe_glue.tl turned vg_spec off only on the lone path, the
# first pipelined call turned it off for good, so every count was 0/0
# (bugrev/pipe_spec_multi is the compile rule that keeps it there).
# With SPEC_MIN=0 the last check only prints the counts (the old build, to
# show the bug). With VAL_STATE=disk3 the validators are that
# backend's build: each opens its own copy of one datadir v2 that the V2
# datadir tool imported from the genesis and a small state-bloat dump
# (tests/store/temposb_gen.py, PAIRS pairs a block, as
# tests/node/pipe_devnet makes it), its node input tl-datadir's.
# usage: tests/node/tlnet/pipe_spec.sh <tlc>   (from the repository root; needs curl, jq)
# env: TLNET_BIN (the validator; default PIPE_PROPOSE=1 STATE_FILES=full built
#      from this tree), VAL_ENV (its environment, default "TL_PIPE=1"; ""
#      for a plain build), FIN (30), NONCES (240), CHUNK (8), FEED_MS (300),
#      WAIT (seconds, 240), PORT (RPC base port, 18980), SPEC_MIN (1),
#      KEEP (copy the logs there on failure), VAL_STATE (full or disk3; disk2 is retired:
#      TLNET_BIN's backend), DT (the V2 datadir tool for disk3;
#      default built, scripts/harness/build-datadir.sh V2=1), PAIRS (2000)
#      (the consensus ports are the localnet's 8200..8600: one run per
#      host, tests/node/tlnet/lock.sh)
set -eu
TLC=$1
D=$(pwd)/tests/node/tlnet
S=$(pwd)/src-tl
OUT=$(mktemp -d)
PIDS=""
stop() { for p in $PIDS; do kill $p 2> /dev/null || :; done; for p in $PIDS; do wait $p 2> /dev/null || :; done; PIDS=""; }
trap 'stop; rm -rf "$OUT"' EXIT
V=${TLNET_BIN:-}
ST=${VAL_STATE:-full}
case $ST in full|disk3) ;; *) echo "tlnet pipe_spec: VAL_STATE is full or disk3 (disk2 is retired)"; exit 2 ;; esac
if [ -z "$V" ]; then V=$OUT/val; PIPE_PROPOSE=1 STATE_FILES=$ST sh scripts/node-devnet/build-validator.sh "$TLC" "$V"; fi
VE=${VAL_ENV-TL_PIPE=1}
for x in rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl \
  crypto/secp256k1_sign.tl drivers/tx_sign.tl; do cat "$S/$x"; printf '\n\034'; done | "$TLC" build0 > "$OUT/sign"
chmod +x "$OUT/sign"
. "$D/lock.sh"
tlnet_lock
B=${PORT:-18980}
W=${WAIT:-240}
FIN=${FIN:-30}
N=${NONCES:-240}
CH=${CHUNK:-8}
FMS=${FEED_MS:-300}
SMIN=${SPEC_MIN:-1}
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
gzip -dc $D/node0.txt.gz > "$OUT/node0.txt"
SLOTS="2 3 4 5 6"
while read -r i k s; do echo "$k" > "$OUT/key$i"; echo "$s" > "$OUT/share$i"; done < $D/slots.txt
# disk3: one datadir v2 imported once, a copy per validator
SV=""
if [ "$ST" != full ]; then
  DTL=${DT:-}
  if [ -z "$DTL" ]; then DTL=$OUT/datadir_tool; V2=1 sh scripts/harness/build-datadir.sh "$DTL" > "$OUT/dt.log" 2>&1 || { tail -n 3 "$OUT/dt.log"; echo "tlnet pipe_spec: FAIL datadir tool build"; exit 1; }; fi
  tld() { env TL_DATADIR_V2=1 TL_DATADIR_TOOL="$DTL" bash scripts/harness/tl-datadir "$@"; }
  python3 -I tests/store/temposb_gen.py "$OUT/dump.bin" 0x20c0000000000000000000000000000000000000,0x20c0000000000000000000000000000000000001,0xfeec000000000000000000000000000000000000 "${PAIRS:-2000}" --blocks-per-addr 2 --seed 7 > "$OUT/dump.log" 2>&1
  tld init-from-binary-dump --chain "$OUT/genesis.json" --datadir "$OUT/dd" "$OUT/dump.bin" > "$OUT/dd.import" 2>&1 || { tail -n 3 "$OUT/dd.import"; echo "tlnet pipe_spec: FAIL datadir import"; exit 1; }
  rm -f "$OUT/dump.bin"
  SV="TL_SPLITVAL=${TL_SPLITVAL:-1}"
fi
# the localnet's test keys 0..4 (tests/node/tlnet/rpc.sh) and their addresses
KEYS="ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d 5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a 7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6 47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"
ADDRS="f39fd6e51aad88f6f4ce6ab8827279cfffb92266 70997970c51812dc3a010c7d01b50e0d17dc79c8 3c44cdddb6a900fa2b585dd299e03d12fa4293bc 90f79bf6eb2c4f870365e785982e1f101e93b906 15d34aaf54267db7d7c367839aaf71a00a2c6a65"
P=20c0000000000000000000000000000000000000
A1=70997970c51812dc3a010c7d01b50e0d17dc79c8
# every key's NONCES transfers, signed once (raw<k>: nonce j on line j + 1)
k=0
for key in $KEYS; do
  j=0; while [ $j -lt "$N" ]; do printf 'E %s 1337 %d 1000000000 40000000000 300000 %s 0 a9059cbb000000000000000000000000%s%064x\n' "$key" $j $P $A1 $((j + 1)); j=$((j + 1)); done | "$OUT/sign" > "$OUT/raw$k"
  [ "$(grep -c '^0x' "$OUT/raw$k")" = "$N" ] || { echo "tlnet pipe_spec: FAIL signing key $k"; exit 1; }
  k=$((k + 1))
done
for i in $SLOTS; do
  : > "$OUT/m$i"
  J=$OUT/j$i
  if [ "$ST" = full ]; then { echo "M $OUT/m$i"; echo "H $((B + i))"; echo "G *"; cat "$OUT/node0.txt"; } > "$OUT/in$i"
  else
    cp -a "$OUT/dd" "$OUT/dd$i"; J=$(tld run-dir --datadir "$OUT/dd$i")/journal
    { echo "M $OUT/m$i"; echo "H $((B + i))"; echo "G *"; tld node-input --datadir "$OUT/dd$i"; } > "$OUT/in$i"
  fi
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
# the feed: CHUNK more nonces of every key into every pool, every FEED_MS
j=1
while [ $j -le "$N" ]; do
  e=$((j + CH - 1)); [ $e -le "$N" ] || e=$N
  for k in 0 1 2 3 4; do sed -n "${j},${e}p" "$OUT/raw$k"; done | sed 's/^/T /' > "$OUT/chunk"
  for i in $SLOTS; do cat "$OUT/chunk" >> "$OUT/m$i"; done
  j=$((e + 1))
  sleep "$(awk -v m="$FMS" 'BEGIN { printf "%.3f", m / 1000 }')"
done
while { [ "$(head_of 3)" -lt "$FIN" ] || [ "$(landed)" != 5 ]; } && [ $(($(date +%s) - t0)) -lt "$W" ]; do sleep 1; done
h=$(head_of 3); ld=$(landed)
# a stats line comes every 10 s (node/val_glue.tl vg_stats)
sleep 12
stop
echo "  finalized $h in $(($(date +%s) - t0))s" >&2
[ "$h" -ge "$FIN" ] && r=ok || r=bad
check "finalized height $h (want $FIN)" $r
bad=$(cat "$OUT"/o? | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) bad++; d[n] = $3 } END { print bad + 0 }')
[ "$bad" = 0 ] && r=ok || r=bad
check "digests agree" $r "($bad heights)"
[ "$ld" = 5 ] && r=ok || r=bad
check "every transfer included ($N of each of 5 keys)" $r "($ld of 5 keys at nonce $N)"
nb=0; nx=0; nv=0; sb=0; su=0; sf=0; np=0; npp=0; ntx=0
for i in $SLOTS; do
  vl=$(grep -ao 'verify ok/invalid/pending [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $3 }')
  sp=$(grep -ao 'spec built/used [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $3 }')
  fk=$(grep -ao 'spec forks/waits/lost [0-9/]*' "$OUT/e$i" | tail -1 | awk '{ print $3 }')
  ol=$(grep -ao 'spec other leader [0-9]*' "$OUT/e$i" | tail -1 | awk '{ print $4 }')
  x=$(grep -c '^X ' "$OUT/o$i" || :); p=$(grep -c '^P ' "$OUT/o$i" || :); pp=$(grep -c '^PP ' "$OUT/o$i" || :)
  tx=$(awk '$1 == "P" { for (f = 5; f <= NF; f++) if ($f ~ /^t=/) s += substr($f, 3) } END { print s + 0 }' "$OUT/o$i")
  echo "  slot $i: verify ok/invalid/pending ${vl:-none} spec built/used ${sp:-none} forks/waits/lost ${fk:-none} other leader ${ol:-none} P=$p (txs $tx) PP=$pp X=$x"
  nv=$((nv + $(echo "${vl:-0/0/0}" | cut -d/ -f1))); nb=$((nb + $(echo "${vl:-0/1/0}" | cut -d/ -f2))); nx=$((nx + x))
  sb=$((sb + $(echo "${sp:-0/0}" | cut -d/ -f1))); su=$((su + $(echo "${sp:-0/0}" | cut -d/ -f2))); sf=$((sf + $(echo "${fk:-0/0/0}" | cut -d/ -f1)))
  np=$((np + p)); npp=$((npp + pp)); ntx=$((ntx + tx))
done
echo "  total: verified $nv, proposals $np (txs $ntx), pipelined (PP lines) $npp, spec built/used $sb/$su, spec forks $sf"
[ "$nb" = 0 ] && [ "$nx" = 0 ] && [ "$nv" -gt 0 ] && r=ok || r=bad
check "every proposal verified ($nv verified)" $r "($nb invalid, $nx X lines)"
if [ "$SMIN" != 0 ]; then
  # full forks the child (pr_fork); disk3 builds it inline
  [ "$sb" -gt 0 ] && [ "$su" -gt 0 ] && { [ "$sf" -gt 0 ] || [ "$ST" != full ]; } && r=ok || r=bad
  check "speculative blocks built and proposed (spec built/used $sb/$su, forks $sf)" $r
fi
[ $fail = 0 ] || [ -z "${KEEP:-}" ] || { mkdir -p "$KEEP"; cp "$OUT"/o? "$OUT"/e? "$KEEP"/ 2> /dev/null || :; }
[ $fail = 0 ] && echo "tlnet pipe_spec: ok" || echo "tlnet pipe_spec: FAIL"
exit $fail
