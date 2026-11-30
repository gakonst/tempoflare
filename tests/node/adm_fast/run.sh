#!/bin/sh
# The RPC pool's admission fast path (src-tl/node/adm_fast.tl) against the
# full validation it may only stand in for: drivers/engine_admit.tl (built
# with the validator's sources by scripts/node-witness/build-valrpc.sh) runs
# every transaction through node/rpc_pool.tl pl_admit once, in order, into
# one pool (COUNT 2: "D <i> <result> <code> <message>" per transaction, then
# the pool's entries and the ready ring), twice per state, TL_ADM_FAST=1 and
# TL_ADM_FAST=0, and the two transcripts must be identical: same verdicts,
# error codes and messages, same pool. Transactions are signed by
# drivers/node_load.tl over a val_full genesis moved to TS (so seen and
# valid_after can lie in the past) with funded senders:
#   txgen's tip20 shape (kind 8) and its mutations: wrong chain id,
#   valid_before -1..+1000 s around the head (the 300 s nonce window's edge),
#   gas limits across the intrinsic gas, max fees from 0 to 2^64 - 1 (below
#   the head's base fee too), priority fees 0, mid, the max fee, above it,
#   fee tokens AlphaUSD / unknown TIP-20 / non-TIP-20 / zero, a non-TIP-20
#   call target, a call value, valid_after past / now / future / past the
#   pool's limit, pathUSD balances exactly at max_fee, one below and zero,
#   a sender with code, a sender with no account, duplicates (already
#   known), seen[replay hash] live / stale / not a u64 (Q lines), the other
#   kinds (EIP-1559, protocol, 2D, fresh-key and zero-nonce expiring 0x76,
#   two calls, keychain access-key and sponsored ones) and a seeded random
#   stream over those dimensions with random balances (DST-style);
#   and states whose per-head facts must stop the fast path: the expiring
#   nonce ring full (its slot's hash still live), the ring slot expired
#   (fast path on), pathUSD paused, a blacklist transfer policy holding
#   senders, the policy binding set to ALLOW_ALL (fast path on), the
#   beneficiary's validator token AlphaUSD, pathUSD's currency EUR.
# Each state also checks the fast path's count (on or off as stated).
# The front workers' share (adm_fast.tl af_wpre, af_wfin, af_take): each
# state runs again through the front workers' rings (COUNT 3: every
# transaction staged as rpc_workers.tl rfr_dispatch stages it, rpc_fw.tl
# fw_sender's sender and precompute, admitted by val_rpc.tl vr_fr_one),
# TL_ADM_PRE=1 and 0, and with stale heads (COUNT 4: five of every six
# staged against a published head that is not the validator's: timestamp
# +1 / -1, chain id, gp(GP_TX), gas limit); every transcript must be the
# slow path's, the precompute taken where the fast path is on (and never
# with TL_ADM_PRE=0) and found stale with stale heads.
# usage: tests/node/adm_fast/run.sh <tlc>   (from the repository root)
# env: FORK (the head's fork: T12, T13 (default), T14 or T15;
#      tests/node/adm_fast_diff runs the others), SEED (default 1), NRAND
#      (random transactions, default 1200),
#      ADMIT_BIN (the driver, built from this tree, instead of building it),
#      KEEP (a directory: each state's transcript as <state>.txt there)
set -eu
TLC=$1
SEED=${SEED:-1}; NRAND=${NRAND:-1200}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
fail() { echo "adm_fast: FAIL $*"; exit 1; }
src() { for x in "$@"; do printf ' src-tl/%s' "$x"; done; }
C0="rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl"
"$TLC" build0 $(src $C0 sys.tl crypto/ecrecover.tl drivers/node_keys.tl) -o "$OUT/keys" > /dev/null
"$TLC" build0 $(src $C0 drivers/node_load.tl) -o "$OUT/load" > /dev/null
if [ -n "${ADMIT_BIN:-}" ]; then
  cp "$ADMIT_BIN" "$OUT/admit"     # a driver built from this tree already
else
  DRIVER=src-tl/drivers/engine_admit.tl sh scripts/node-witness/build-valrpc.sh "$TLC" "$OUT/admit" > "$OUT/build.log" 2>&1 || { tail -5 "$OUT/build.log"; fail build; }
fi

TS=1700000000
gzip -dc tests/node/val_full/genesis.json.gz > "$OUT/genesis.json"
sh src-tl/node/genesis.sh "$OUT/genesis.json" - | awk -v ts=$TS '$1 == "E" { $3 = ts } { print }' > "$OUT/genesis.v"
# FORK: the head's fork, V lines after the genesis's (T13 from 0)
case ${FORK:-T13} in
  T12) printf 'V 17 n
' >> "$OUT/genesis.v" ;;
  T13) ;;
  T14) printf 'V 18 0
' >> "$OUT/genesis.v" ;;
  T15) printf 'V 18 0
V 19 0
' >> "$OUT/genesis.v" ;;
  *) fail "FORK ${FORK:-}: T12, T13, T14 or T15" ;;
esac
"$OUT/keys" 0 128 > "$OUT/keys.all"
ka() { sed -n "$1,$2p" "$OUT/keys.all"; }
addr() { sed -n "$1p" "$OUT/keys.all" | awk '{ print $3 }'; }
w64() { printf '%064x' "$1"; }
pad() { printf '%064s' "$1" | tr ' ' 0; }
PATH20=20c0000000000000000000000000000000000000
ALPHA=0x20c0000000000000000000000000000000000001
PATHX=0x$PATH20
NONCE=4e4f4e4345000000000000000000000000000000
REG=403c000000000000000000000000000000000000
FM=feec000000000000000000000000000000000000
BIG=0000000000000000000000000000001000000000000000000000000000000000
MF=100000000000      # max fee: max_fee = ceil(300000 * 1e11 / 1e12) = 30000
# senders 1..48 funded (F: 2^100 pathUSD and AlphaUSD), 49 exactly 30000,
# 50 29999, 51 nothing (no account), 52 code and 2^100, 53 2^100 but no
# account, 54..56 funded with access keys 57..59, 64..127 random balances
ka 1 48 > "$OUT/kf"
for i in $(seq 1 48) 54 55 56; do echo "F $(addr $i)"; done > "$OUT/fund"
{
  echo "M 0x$PATH20 $(pad $(addr 49)) 9 $(w64 30000)"
  echo "M 0x$PATH20 $(pad $(addr 50)) 9 $(w64 29999)"
  echo "A 0x$(addr 52) $(w64 0) 0 0x6001600055"
  echo "M 0x$PATH20 $(pad $(addr 52)) 9 $BIG"
  echo "M 0x$PATH20 $(pad $(addr 53)) 9 $BIG"
} >> "$OUT/fund"
# protocol-nonce kinds: the alloc's accounts are at nonce 1
ka 1 48 | awk '{ $4 = 1; print }' > "$OUT/kp"
for i in 54 55 56; do
  j=$((i + 3))
  sed -n "${i}p" "$OUT/keys.all" | awk -v k="$(sed -n "${j}p" "$OUT/keys.all" | awk '{ print $2, $3 }')" '{ $4 = 1; print $0, k, 2 }'
done > "$OUT/kk"

: > "$OUT/x"
NX=0
FIRST=0
# gen <keys file> <chain> <max fee> <gas> <now> <count> <valid secs> <kind> <token> <fee token> [<va> <prio+1> <value>]
gen() {
  kf=$1 chain=$2 mf=$3 gas=$4 now=$5 cnt=$6 vs=$7 kind=$8 tok=$9 ftok=${10}; shift 10
  va=${1:-0} pr=${2:-0} val=${3:-0}
  w=$(echo "0 0 0 0 0 0 0 0 0" | awk -v k="$kind" '{ $(k + 1) = 1; print }')
  set -- $w
  { echo "C $chain $mf $gas $now $cnt $FIRST $vs $1 $2 $3 $4 $5 $6 $tok $ftok $7 $8 $9 $va $pr $val"; cat "$kf"; } | "$OUT/load" | grep '^X ' >> "$OUT/x"
  FIRST=$((FIRST + cnt)); NX=$((NX + cnt))
}
# the valid stream (0..399), then a wrong chain id (400..419)
gen "$OUT/kf" 1337 $MF 300000 $TS 400 25 8 $ALPHA $PATHX
gen "$OUT/kf" 1338 $MF 300000 $TS 20 25 8 $ALPHA $PATHX
for vs in 0 3 4 5 299 300 301 1000; do gen "$OUT/kf" 1337 $MF 300000 $TS 6 $vs 8 $ALPHA $PATHX; done
gen "$OUT/kf" 1337 $MF 300000 $((TS - 10)) 6 9 8 $ALPHA $PATHX
gen "$OUT/kf" 1337 $MF 300000 $((TS - 10)) 6 11 8 $ALPHA $PATHX
g=33000; while [ $g -le 36000 ]; do gen "$OUT/kf" 1337 $MF $g $TS 3 25 8 $ALPHA $PATHX; g=$((g + 100)); done
# every gas limit over the intrinsic gas's range for these transfers
# (21000 + 13000 + 4 per calldata token: about 34,500-34,650), one each
g=34480; while [ $g -le 34680 ]; do gen "$OUT/kf" 1337 $MF $g $TS 1 25 8 $ALPHA $PATHX; g=$((g + 1)); done
for mf in 0 1 1000000000 19999999999 20000000000 1099511627776 18446744073709551615; do gen "$OUT/kf" 1337 $mf 300000 $TS 4 25 8 $ALPHA $PATHX; done
for p in 1 50000000001 100000000001 100000000002; do gen "$OUT/kf" 1337 $MF 300000 $TS 4 25 8 $ALPHA $PATHX 0 $p 0; done
for ft in $ALPHA 0x20c00000000000000000000000000000000000ff 0x1234567890123456789012345678901234567890 0x0000000000000000000000000000000000000000; do gen "$OUT/kf" 1337 $MF 300000 $TS 4 25 8 $ALPHA $ft; done
for tok in 0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef $PATHX; do gen "$OUT/kf" 1337 $MF 300000 $TS 4 25 8 $tok $PATHX; done
gen "$OUT/kf" 1337 $MF 300000 $TS 4 25 8 $ALPHA $PATHX 0 0 1
for va in $((TS - 100)) $TS $((TS + 1)) $((TS + 50)) 4000000000; do gen "$OUT/kf" 1337 $MF 300000 $TS 4 25 8 $ALPHA $PATHX $va 0 0; done
for i in 49 50 51 52 53; do { ka $i $i; ka $i $i; } > "$OUT/k1"; gen "$OUT/k1" 1337 $MF 300000 $TS 3 25 8 $ALPHA $PATHX; done
for kind in 0 1 2 3 4 5 7; do gen "$OUT/kp" 1337 $MF 300000 $TS 8 25 $kind $ALPHA $PATHX; done
gen "$OUT/kk" 1337 $MF 300000 $TS 6 25 6 $ALPHA $PATHX
# duplicates of the first ten
head -n 10 "$OUT/x" > "$OUT/dup"; cat "$OUT/dup" >> "$OUT/x"; NX=$((NX + 10))
# the random stream: random balances for senders 64..127, random fields
awk -v seed=$SEED 'function r(n) { s = (s * 1103515245 + 12345) % 2147483648; return int(s / 2147483648 * n) }
  BEGIN { s = seed * 7919 + 17; split("0 29999 30000 30001 9000000 big", b, " "); for (i = 64; i <= 127; i++) print i, b[1 + r(6)] }' > "$OUT/rbal"
while read -r i b; do
  if [ "$b" = big ]; then v=$BIG; else v=$(w64 "$b"); fi
  echo "M 0x$PATH20 $(pad $(addr "$i")) 9 $v" >> "$OUT/fund"
done < "$OUT/rbal"
R0=$NX
awk -v seed=$SEED -v ts=$TS -v n=$NRAND 'function r(m) { s = (s * 1103515245 + 12345) % 2147483648; return int(s / 2147483648 * m) }
  BEGIN { s = seed * 104729 + 3
    split("100000000000 100000000000 100000000000 1 19999999999 30000000000 0", mfs, " ")
    split("300000 300000 300000 34000 34500 35000 60000 30000001", gs, " ")
    split("25 25 25 300 301 4 3 120", vss, " ")
    for (t = 0; t < n / 4; t++) {
      ch = (r(20) == 0) ? 1338 : 1337; mf = mfs[1 + r(7)]; g = gs[1 + r(8)]; vs = vss[1 + r(8)]
      ft = (r(10) == 0) ? "0x20c0000000000000000000000000000000000001" : "0x20c0000000000000000000000000000000000000"
      va = (r(8) == 0) ? ts + r(5) - 2 : 0; p = (r(6) == 0) ? r(3) * 50000000000 + 1 : 0; val = (r(30) == 0) ? 1 : 0
      print ch, mf, g, ts, 4, vs, ft, va, p, val, 64 + r(63)
    } }' > "$OUT/rgen"
while read -r ch mf g now cnt vs ft va p val k; do
  ka "$k" $((k + 1)) > "$OUT/k1"
  gen "$OUT/k1" "$ch" "$mf" "$g" "$now" "$cnt" "$vs" 8 $ALPHA "$ft" "$va" "$p" "$val"
done < "$OUT/rgen"
# seen[replay hash] for the valid stream's 20..79: live (TS + 100), stale
# (TS), not a u64; and random ones in the random stream around TS
{
  i=20; while [ $i -lt 80 ]; do
    case $((i % 3)) in 0) v=$(w64 $((TS + 100))) ;; 1) v=$(w64 $TS) ;; *) v=0000000000000000000000000000000000000000000000010000000000000000 ;; esac
    echo "Q $i $v"; i=$((i + 1))
  done
  awk -v seed=$SEED -v ts=$TS -v lo=$R0 -v hi=$NX 'function r(m) { s = (s * 1103515245 + 12345) % 2147483648; return int(s / 2147483648 * m) }
    BEGIN { s = seed * 31 + 5; for (q = 0; q < 100; q++) printf "Q %d %064x\n", lo + r(hi - lo), ts + r(5) - 2 }'
} > "$OUT/q"

# run <name> <extra state lines> <fast: on|off>
run() {
  name=$1 extra=$2 want=$3
  { cat "$OUT/genesis.v" "$OUT/fund" "$extra" "$OUT/x" "$OUT/q"; } > "$OUT/in"
  TL_ADM_FAST=1 "$OUT/admit" "$NX" 1 2 < "$OUT/in" > "$OUT/on.log" 2>&1 || { tail -3 "$OUT/on.log"; fail "$name: fast run exited"; }
  TL_ADM_FAST=0 "$OUT/admit" "$NX" 1 2 < "$OUT/in" > "$OUT/off.log" 2>&1 || { tail -3 "$OUT/off.log"; fail "$name: slow run exited"; }
  # (valid_after's limit is the wall clock's, the one part that may differ)
  grep -a '^[DPR] ' "$OUT/on.log" | sed 's/(max allowed: [0-9]*)/(max allowed: now)/' > "$OUT/on" || :
  grep -a '^[DPR] ' "$OUT/off.log" | sed 's/(max allowed: [0-9]*)/(max allowed: now)/' > "$OUT/off" || :
  [ "$(grep -c '^D ' "$OUT/off")" = "$NX" ] || fail "$name: $(grep -c '^D ' "$OUT/off") of $NX verdicts"
  if ! cmp -s "$OUT/on" "$OUT/off"; then diff "$OUT/off" "$OUT/on" | head -20; fail "$name: the fast path changed admission"; fi
  nf=$(grep -a '^admit fast ' "$OUT/on.log" | awk '{ print $3 }')
  noff=$(grep -a '^admit fast ' "$OUT/off.log" | awk '{ print $3 }')
  acc=$(grep -c '^D [0-9]* 0 ' "$OUT/off" || :)
  [ "$noff" = 0 ] || fail "$name: TL_ADM_FAST=0 took $noff fast"
  case $want in
    on) [ "$nf" -gt 0 ] || fail "$name: no fast admissions" ;;
    off) [ "$nf" = 0 ] || fail "$name: $nf fast admissions where its facts fail" ;;
  esac
  # through the rings: the precompute used, unused, and against stale heads
  for m in pre:3:1 nopre:3:0 stale:4:1; do
    tag=${m%%:*}; c=${m#*:}; pv=${c#*:}; c=${c%%:*}
    TL_ADM_PRE=$pv "$OUT/admit" "$NX" 1 "$c" < "$OUT/in" > "$OUT/r_$tag.log" 2>&1 || { tail -3 "$OUT/r_$tag.log"; fail "$name: ring $tag run exited"; }
    grep -a '^[DPR] ' "$OUT/r_$tag.log" | sed 's/(max allowed: [0-9]*)/(max allowed: now)/' > "$OUT/r_$tag" || :
    if ! cmp -s "$OUT/r_$tag" "$OUT/off"; then diff "$OUT/off" "$OUT/r_$tag" | head -20; fail "$name: the rings ($tag) changed admission"; fi
  done
  np=$(grep -a '^admit pre ' "$OUT/r_pre.log" | awk '{ print $3 }')
  nn=$(grep -a '^admit pre ' "$OUT/r_nopre.log" | awk '{ print $3, $4 }')
  ns=$(grep -a '^admit pre ' "$OUT/r_stale.log" | awk '{ print $3, $4 }')
  [ "$nn" = "0 0" ] || fail "$name: TL_ADM_PRE=0 took precomputes: $nn"
  case $want in
    on) [ "$np" -gt 0 ] || fail "$name: no precompute taken"
        [ "${ns#* }" -gt 0 ] || fail "$name: no stale precompute seen" ;;
    off) [ "$np" = 0 ] || fail "$name: $np precomputes taken where its facts fail" ;;
  esac
  echo "adm_fast: $name ok: $NX txs, $acc admitted ($nf fast), $((NX - acc)) refused, $(grep -c '^P ' "$OUT/off" || :) pooled, identical; rings: $np precomputed, stale $ns"
  echo "$name" >> "$OUT/sum"
  [ -z "${KEEP:-}" ] || cp "$OUT/off" "$KEEP/$name.txt"
}
: > "$OUT/sum"
: > "$OUT/none"
run base "$OUT/none" on
cp "$OUT/off" "$OUT/base"
# the slow path's verdicts where they are known
[ "$(sed -n '1,400p' "$OUT/base" | grep -c '^D [0-9]* 0 ')" -ge 350 ] || fail "base: the valid stream was not admitted"
[ "$(sed -n '401,420p' "$OUT/base" | grep -c '^D [0-9]* 1 ')" = 20 ] || fail "base: a wrong chain id was admitted"
grep -q 'already known' "$OUT/base" || fail "base: no duplicate refused"
grep -q 'D 21 1 ' "$OUT/base" || fail "base: a live seen hash was admitted"
grep -q 'D 22 0 ' "$OUT/base" || fail "base: a stale seen hash was refused"
# ring slot 5 holds hash H: live (the ring is full) or expired
H=1111111111111111111111111111111111111111111111111111111111111111
{ echo "S 0x$NONCE $(w64 3) $(w64 5)"; echo "M 0x$NONCE $(w64 5) 2 $H"; echo "M 0x$NONCE $H 1 $(w64 $((TS + 1000)))"; } > "$OUT/ring_full"
run ring_full "$OUT/ring_full" off
[ "$(grep -c '^D [0-9]* 0 ' "$OUT/off" || :)" -lt 100 ] || fail "ring_full: expiring nonces admitted into a full ring"
{ echo "S 0x$NONCE $(w64 3) $(w64 5)"; echo "M 0x$NONCE $(w64 5) 2 $H"; echo "M 0x$NONCE $H 1 $(w64 $((TS - 1)))"; } > "$OUT/ring_old"
run ring_expired "$OUT/ring_old" on
echo "S 0x$PATH20 $(w64 12) $(w64 1)" > "$OUT/paused"
run paused "$OUT/paused" off
# TIP-403: pathUSD bound to policy 2, a blacklist (admin set) holding senders 1..8
{
  echo "S 0x$REG $(w64 0) $(w64 3)"
  echo "M 0x$REG $(pad "$PATH20") 4 $(printf '%046d01%016x' 0 2)"
  echo "M 0x$REG $(w64 2) 1 0000000000000000000000$(addr 1)01"
  for i in 1 2 3 4 5 6 7 8; do echo "N 0x$REG $(w64 2) 2 $(pad "$(addr $i)") $(w64 1)"; done
} > "$OUT/black"
run policy_blacklist "$OUT/black" off
echo "M 0x$REG $(pad "$PATH20") 4 $(printf '%046d01%016x' 0 1)" > "$OUT/allow"
run policy_allow_all "$OUT/allow" on
echo "M 0x$FM $(w64 0) 0 $(pad 20c0000000000000000000000000000000000001)" > "$OUT/vtok"
run validator_token "$OUT/vtok" off
echo "S 0x$PATH20 $(w64 4) 4555520000000000000000000000000000000000000000000000000000000006" > "$OUT/eur"
run currency_eur "$OUT/eur" off
echo "adm_fast: ok ($(wc -l < "$OUT/sum") states, $NX txs each, seed $SEED, ${FORK:-T13})"
