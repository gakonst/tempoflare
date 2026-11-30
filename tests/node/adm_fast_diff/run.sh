#!/bin/sh
# node/adm_fast.tl's af_admit against the full admission path, transaction by
# transaction, under T11 to T15 (the last fork exec/gas.tl's Fork knows):
# the forks the fast path serves (FAST below) and the ones it must refuse,
# with canaries.
#
# The transactions (gen.py, signed by drivers/adm_sign.tl): txgen's tip20
# 0x76 shape from every kind of sender (funded; registered: a nonzero TIP-1108
# config commitment, whose root key T14 retires; registered with the [0xef]
# code; with code; no account; pathUSD balances at max_fee - 1, max_fee,
# max_fee + 1 and 0; random balances), each of gen.py's MUTATIONS alone from
# several of them (chain ids; max and priority fees from 0 to 2^128; gas
# limits around the intrinsic gas and the EIP-7623 floor, the per-tx cap,
# 2^63, 2^64 - 1; no call, two calls, a create, 19- and 21-byte targets,
# call values 1, 2^256 - 1 and 33 bytes; calldata 0, 4 bytes, approve, 1000
# zero bytes, 65535, 65536 and 65537 bytes (the fast path's AF_MAXCD),
# 100,000 bytes and oversized (past PL_MAXIN); targets pathUSD, not a token,
# the nonce precompile, the sender; an access list; 31-, 33-byte and other
# nonce keys, protocol nonces right, low and with a gap, a 2D key; nonces
# 0, 2^64 - 1, 2^64; valid_before 0, past, now, now + 1, + 299, + 300,
# + 301, 2^64 - 1; valid_after past, now, next, far; fee tokens AlphaUSD,
# unknown, not a token, none, 19 / 21 bytes, zero; fee payers funded,
# without pathUSD, registered, signing the wrong payload, the sender itself;
# an authorization list; key authorizations valid, wrong chain, bad
# signature, expired, key type 3, the sender's own key, without their gas;
# signatures high-s, raw v, v 29, 64 and 66 bytes, r 0, junk, by another
# key, keychain V2 by an unauthorized key and by the sender, keychain V1,
# P-256; malformed lists: an extra field, one short, a non-canonical gas,
# a list for the fee token) and a seeded random stream of one to four at
# once (NRAND), plus seen[replay hash] live, stale, now, next and not a u64
# (Q lines).
#
# Per fork (T11..T15: the genesis's V lines) and state (base; pathUSD
# paused; a TIP-403 blacklist holding senders; the beneficiary's validator
# token AlphaUSD; pathUSD's currency EUR; the expiring-nonce ring full),
# drivers/engine_admit.tl (scripts/node-witness/build-valrpc.sh):
#   COUNT 5: every transaction alone on the head state: af_admit's verdict
#     next to the full path's (pl_exec's block, handler.tl hd_aa, validation
#     only) with af_admit off. A fast accept the full path refuses is a
#     difference; so is a seen slot the fast path noted (hd_seen_note) that
#     differs from the one the full path noted at its index (the full path
#     notes none for the shapes its handler_ft lane does not serve: the
#     note only routes a read the store answers alike, state_disk3_rds.tl).
#   COUNT 2: every transaction through pl_admit in order into one pool,
#     TL_ADM_FAST=1 and 0: verdicts, error codes and messages, and the pool
#     (each entry's hash, subpool, kind, nonce, fees, gas, valid_before,
#     length, sender; the ready ring) identical.
# 0 differences pass. The fast path must fire in the base state under the
# forks in FAST, and never under the others or where a state's facts fail
# (the other states). Then tests/node/adm_fast/run.sh (the front workers'
# rings and stale heads) under FAST's forks other than T13 (FORK), and the
# canaries: each perturbs node/adm_fast.tl one way (T14's and T15's
# root-key retirement check skipped, which the registered senders catch, an
# off-by-one on the fee, the gas, the expiry, the window, ...) and must be
# caught.
# usage: tests/node/adm_fast_diff/run.sh <tlc>   (from the repository root)
# env: SEED (default 1), NRAND (random transactions, default 1500),
#      CANARY (0: skip the canaries), RINGS (0: skip adm_fast's runs)
set -eu
FAST="T12 T13 T14 T15"    # the forks node/adm_fast.tl serves
CF=T14; CW=T15            # the canaries' forks: the newest it serves, another
TLC=$1
ROOT=$(pwd)
case $TLC in /*) TLCA=$TLC ;; *) TLCA=$ROOT/$TLC ;; esac
SEED=${SEED:-1}; NRAND=${NRAND:-1500}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
fail() { echo "adm_fast_diff: FAIL $*"; exit 1; }
S=src-tl
"$TLC" build0 $S/rt.tl $S/sys.tl $S/node/hex.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/crypto/sha256.tl $S/crypto/secp256k1.tl $S/crypto/secp256k1_sign.tl $S/crypto/ecrecover.tl $S/drivers/node_keys.tl -o "$OUT/keys" > /dev/null
"$TLC" build0 $S/rt.tl $S/node/hex.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/crypto/sha256.tl $S/crypto/secp256k1.tl $S/crypto/secp256k1_sign.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/vectors.tl $S/drivers/adm_sign.tl -o "$OUT/sign" > /dev/null
DRIVER=$S/drivers/engine_admit.tl sh scripts/node-witness/build-valrpc.sh "$TLC" "$OUT/admit" > "$OUT/build.log" 2>&1 || { tail -5 "$OUT/build.log"; fail build; }

TS=1700000000
"$OUT/keys" 0 128 > "$OUT/keys.all"
mkdir "$OUT/g"
python3 tests/node/adm_fast_diff/gen.py "$OUT/sign" "$OUT/keys.all" "$SEED" "$TS" "$NRAND" "$OUT/g" || fail "gen.py"
NX=$(wc -l < "$OUT/g/x")
gzip -dc tests/node/val_full/genesis.json.gz > "$OUT/genesis.json"
sh $S/node/genesis.sh "$OUT/genesis.json" - | awk -v ts=$TS '$1 == "E" { $3 = ts } { print }' > "$OUT/genesis.v"
addr() { sed -n "$(($1 + 1))p" "$OUT/keys.all" | awk '{ print $3 }'; }
w64() { printf '%064x' "$1"; }
pad() { printf '%064s' "$1" | tr ' ' 0; }
PATH20=20c0000000000000000000000000000000000000
NONCE=4e4f4e4345000000000000000000000000000000
REG=403c000000000000000000000000000000000000
FM=feec000000000000000000000000000000000000
# the forks: V lines after the genesis's (T13 at 0, T14 and T15 never)
fork_v() {
  case $1 in
    T11) printf 'V 16 n\nV 17 n\n' ;;
    T12) printf 'V 17 n\n' ;;
    T13) : ;;
    T14) printf 'V 18 0\n' ;;
    T15) printf 'V 18 0\nV 19 0\n' ;;
  esac
}
# the states
: > "$OUT/st_base"
echo "S 0x$PATH20 $(w64 12) $(w64 1)" > "$OUT/st_paused"
{
  echo "S 0x$REG $(w64 0) $(w64 3)"
  echo "M 0x$REG $(pad "$PATH20") 4 $(printf '%046d01%016x' 0 2)"
  echo "M 0x$REG $(w64 2) 1 0000000000000000000000$(addr 0)01"
  for i in 0 1 2 3 4 5 6 7 40 41; do echo "N 0x$REG $(w64 2) 2 $(pad "$(addr $i)") $(w64 1)"; done
} > "$OUT/st_blacklist"
echo "M 0x$FM $(w64 0) 0 $(pad 20c0000000000000000000000000000000000001)" > "$OUT/st_vtoken"
echo "S 0x$PATH20 $(w64 4) 4555520000000000000000000000000000000000000000000000000000000006" > "$OUT/st_eur"
H=1111111111111111111111111111111111111111111111111111111111111111
{ echo "S 0x$NONCE $(w64 3) $(w64 5)"; echo "M 0x$NONCE $(w64 5) 2 $H"; echo "M 0x$NONCE $H 1 $(w64 $((TS + 1000)))"; } > "$OUT/st_ringfull"

# check <driver> <fork> <state> <tag>: 0 when the fast path agrees with the
# full one (summary in $OUT/<tag>.sum), else 1 (the first differences in
# $OUT/<tag>.why).
check() {
  bin=$1 fk=$2 st=$3 tag=$4
  { cat "$OUT/genesis.v"; fork_v "$fk"; cat "$OUT/g/state" "$OUT/st_$st" "$OUT/g/x" "$OUT/g/q"; } > "$OUT/in"
  : > "$OUT/$tag.why"
  TL_ADM_FAST=1 "$bin" "$NX" 1 5 < "$OUT/in" > "$OUT/p.log" 2>&1 || { tail -3 "$OUT/p.log" > "$OUT/$tag.why"; return 1; }
  [ "$(grep -c '^F ' "$OUT/p.log")" = "$NX" ] || { echo "$(grep -c '^F ' "$OUT/p.log") of $NX pairs" > "$OUT/$tag.why"; return 1; }
  # fast accepts the full path refuses, seen slots noted differently
  awk '$1 == "F" && $3 != "skip" && $3 == 1 && ($4 != 0 || $7 == 0)' "$OUT/p.log" > "$OUT/pd"
  if [ -s "$OUT/pd" ]; then
    head -5 "$OUT/pd" | while read -r _ i _; do echo "pair: $(grep "^F $i " "$OUT/p.log") $(sed -n "$((i + 1))p" "$OUT/g/names")"; done > "$OUT/$tag.why"
    return 1
  fi
  TL_ADM_FAST=1 "$bin" "$NX" 1 2 < "$OUT/in" > "$OUT/on.log" 2>&1 || { echo "fast run exited" > "$OUT/$tag.why"; tail -3 "$OUT/on.log" >> "$OUT/$tag.why"; return 1; }
  TL_ADM_FAST=0 "$bin" "$NX" 1 2 < "$OUT/in" > "$OUT/off.log" 2>&1 || { echo "slow run exited" > "$OUT/$tag.why"; tail -3 "$OUT/off.log" >> "$OUT/$tag.why"; return 1; }
  grep -a '^[DPR] ' "$OUT/on.log" | sed 's/(max allowed: [0-9]*)/(max allowed: now)/' > "$OUT/on" || :
  grep -a '^[DPR] ' "$OUT/off.log" | sed 's/(max allowed: [0-9]*)/(max allowed: now)/' > "$OUT/off" || :
  [ "$(grep -c '^D ' "$OUT/off")" = "$NX" ] || { echo "$(grep -c '^D ' "$OUT/off") of $NX verdicts" > "$OUT/$tag.why"; return 1; }
  if ! cmp -s "$OUT/on" "$OUT/off"; then
    diff "$OUT/off" "$OUT/on" | head -6 > "$OUT/$tag.why"
    return 1
  fi
  pf=$(awk '$1 == "F" && $3 == 1' "$OUT/p.log" | wc -l)
  pfull=$(awk '$1 == "F" && $3 != "skip" && $4 == 0' "$OUT/p.log" | wc -l)
  pskip=$(awk '$1 == "F" && $3 == "skip"' "$OUT/p.log" | wc -l)
  pnote=$(awk '$1 == "F" && $3 == 1 && $7 == 1' "$OUT/p.log" | wc -l)
  nf=$(grep -a '^admit fast ' "$OUT/on.log" | awk '{ print $3 }')
  noff=$(grep -a '^admit fast ' "$OUT/off.log" | awk '{ print $3 }')
  acc=$(grep -c '^D [0-9]* 0 ' "$OUT/off" || :)
  [ "$noff" = 0 ] || { echo "TL_ADM_FAST=0 took $noff fast" > "$OUT/$tag.why"; return 1; }
  echo "$pf $pfull $pskip $pnote $nf $acc $(grep -c '^P ' "$OUT/off" || :)" > "$OUT/$tag.sum"
  return 0
}

NP=0
for fk in T11 T12 T13 T14 T15; do
  for st in base paused blacklist vtoken eur ringfull; do
    check "$OUT/admit" $fk $st run || fail "$fk $st: $(cat "$OUT/run.why")"
    read -r pf pfull pskip pnote nf acc pooled < "$OUT/run.sum"
    want=off
    case " $FAST " in *" $fk "*) [ $st = base ] && want=on ;; esac
    case $want in
      on) [ "$pf" -gt 0 ] && [ "$nf" -gt 0 ] || fail "$fk $st: the fast path never fired ($pf alone, $nf in order)" ;;
      off) [ "$pf" = 0 ] && [ "$nf" = 0 ] || fail "$fk $st: $pf / $nf fast accepts where the fork or the state's facts must stop it" ;;
    esac
    NP=$((NP + NX))
    echo "adm_fast_diff: $fk $st ok: $NX txs; alone: $pf fast, $pfull full accepts, $pskip undecodable, $pnote seen slots matched, 0 differences; in order: $acc admitted ($nf fast), $pooled pooled, identical"
  done
done

if [ "${RINGS:-1}" != 0 ]; then
  for fk in $FAST; do
    [ $fk = T13 ] && continue    # its own group (tests/node/adm_fast)
    FORK=$fk ADMIT_BIN="$OUT/admit" sh tests/node/adm_fast/run.sh "$TLC" > "$OUT/af.log" 2>&1 || { tail -3 "$OUT/af.log"; fail "adm_fast under $fk"; }
    echo "adm_fast_diff: adm_fast under $fk: $(tail -n 1 "$OUT/af.log")"
  done
fi

# canary <name> <fork> <state> <old> <new>: node/adm_fast.tl with old
# replaced by new (\n: a newline) must fail check.
CN=0
if [ "${CANARY:-1}" != 0 ]; then
  mkdir "$OUT/cn"
  cp -r src-tl "$OUT/cn/src-tl"
  cp src-tl/node/adm_fast.tl "$OUT/adm_fast.tl"
  canary() {
    name=$1 fk=$2 st=$3
    python3 - "$OUT/adm_fast.tl" "$OUT/cn/src-tl/node/adm_fast.tl" "$4" "$5" <<'EOF' || fail "canary $name: its text is not in node/adm_fast.tl once"
import sys
s = open(sys.argv[1]).read()
old, new = sys.argv[3].replace("\\n", "\n"), sys.argv[4].replace("\\n", "\n")
if s.count(old) != 1:
    sys.exit(1)
open(sys.argv[2], "w").write(s.replace(old, new))
EOF
    (cd "$OUT/cn" && DRIVER=$S/drivers/engine_admit.tl sh "$ROOT/scripts/node-witness/build-valrpc.sh" "$TLCA" "$OUT/cbin") > "$OUT/cb.log" 2>&1 || { tail -3 "$OUT/cb.log"; fail "canary $name: build"; }
    if check "$OUT/cbin" "$fk" "$st" cn; then fail "canary $name ($fk $st): not caught"; fi
    CN=$((CN + 1))
    echo "adm_fast_diff: canary $name caught ($fk $st): $(head -n 1 "$OUT/cn.why" | cut -c1-160)"
  }
  canary t14_root_key T14 base 'if af_t14 == 1 && (tp_if_cc(a20, v)' 'if af_t14 == 2 && (tp_if_cc(a20, v)'
  canary t15_root_key T15 base 'if af_t14 == 1 && (tp_if_cc(a20, v)' 'if af_t14 == 2 && (tp_if_cc(a20, v)'
  canary fee_plus_one $CF base '    w_from_be(bw, v, 0, 32);\n' '    w_from_be(bw, v, 0, 32);\n    w_set64(bufaddr(af_rk), 1);\n    w_add(bw, bw, bufaddr(af_rk));\n'
  canary gas_minus_one $CF base 'let need = gtx + tok * gzero + HD_EXP_GAS;' 'let need = gtx + tok * gzero + HD_EXP_GAS - 1;'
  canary floor_minus_one $CF base 'floor = gtx + gfloor * tok;' 'floor = wsub(gtx + gfloor * tok, 1);'
  canary expired_now $CF base '(va != 0 && now < va) || vb <= now ||' '(va != 0 && now < va) || vb < now ||'
  canary window_plus_one $CW base 'vb - now > AF_EXPIRY' 'vb - now > AF_EXPIRY + 1'
  canary valid_after $CF base '(va != 0 && now < va) || vb <= now ||' 'vb <= now ||'
  canary seen_live $CF base 'hd_iszero(v, 24) == 0 || hd_be64(v) > now {' 'hd_iszero(v, 24) == 0 || hd_be64(v) > wadd(now, 1000) {'
  canary chain_id $CF base 'if pool_v(fld(s, 0)) != chain || gl > glh' 'if gl > glh'
  canary gas_cap $CF base '(gcap != 0 && gl > gcap)' '(gcap != 0 && gl > wadd(gcap, 1))'
  canary sender_code $CF base 'hd_eq(bufaddr(af_ch), bufaddr(af_ke), 32) == 0' 'hd_eq(bufaddr(af_ch), bufaddr(af_ke), 32) == 2'
  canary prio_above_max $CF base 'if prio > maxf || maxf == 0 {' 'if maxf == 0 {'
  canary call_value $CF base 'if vl != 0 && hd_iszero(pool_span(vf, vl), vl) == 0 {' 'if vl > 32 {'
  canary fee_token $CF base 'af_is_path(pool_span(ft, 20)) == 0' 'af_is_path(pool_span(ft, 20)) == 2'
  canary nonce_key $CF base 'if load8(np + i) != 255 {' 'if load8(np + i) != 255 && i < 31 {'
  canary two_calls $CF base 'if pool_l(cs) != 1 {' 'if pool_l(cs) == 0 {'
  canary key_auth $CF base 'pool_p(fld(s, T_KEYAUTH)) != 0 || ' ''
  canary fee_payer $CF base 'pool_p(fld(s, T_FEE_PAYER)) != 0 || ' ''
  canary keychain_sig $CF base 'sg_type != SigType.Secp || sg_prim != SigType.Secp || sg_user != 0' 'sg_prim != SigType.Secp'
  canary fork_t11 T11 base 'fork_before(fk, Fork.T12)' 'fork_before(fk, Fork.T11)'
  canary paused $CF paused 'hd_u64_32(sl, 12);\n    if tp_if_sload(pa, sl, v) != IfRes.Ok || hd_iszero(v, 32) == 0 {' 'hd_u64_32(sl, 12);\n    if tp_if_sload(pa, sl, v) != IfRes.Ok {'
  canary policy $CF blacklist 'if np_be(v + 24, 8) != 1 {' 'if np_be(v + 24, 8) == 0 {'
  canary validator_token $CF vtoken 'if hd_iszero(v, 32) == 0 && af_is_path(v + 12) == 0 {' 'if hd_iszero(v, 32) == 0 && af_is_path(v + 12) == 2 {'
  canary currency $CF eur 'load8(v + 31) != 6 || load8(v) != 0x55 || load8(v + 1) != 0x53 || load8(v + 2) != 0x44' 'load8(v + 31) != 6'
  canary ring_full $CF ringfull 'hd_be64(v) > load64(env + BE_TIMESTAMP)' 'hd_be64(v) > wadd(load64(env + BE_TIMESTAMP), 100000)'
fi
echo "adm_fast_diff: ok ($NX txs x 5 forks x 6 states = $NP pairs, 0 differences; $CN canaries caught; seed $SEED)"
