#!/usr/bin/env bash
# EVM throughput in Mgas/s on compute-heavy contracts, through the state-test
# binary (tl-exec's whole tx path: JSON load, intrinsic gas, call frames).
#
#   scripts/bench-evm.sh [NAME ...]   default: every workload below
#
# Each workload is a contract that loops until it runs out of gas, so a tx of
# gas limit GAS uses exactly GAS; the generated state test also checks the
# post state (sender, coinbase), so a gas accounting slip shows as FAIL.
# Start-up (JSON load, state set-up) is the same tx at gas limit 100000,
# subtracted; best of RUNS.
#   arith   DUP/MUL/ADD/XOR/MULMOD/DIV/SHR chain on one stack word
#   kecc    KECCAK256 of 32 bytes, stored back (hash chain)
#   mem     MLOAD/MSTORE walking 4 KiB
#   sstore  SLOAD + SSTORE over 256 warm slots
#   ecrec   STATICCALL ecrecover (0x01) on a valid signature
#   sha256  STATICCALL sha256 (0x02) of 128 bytes
#   bnadd   STATICCALL bn254 add (0x06)
#   bnmul   STATICCALL bn254 scalar mul (0x07)
# Environment: GAS (default 30000000), RUNS (default 3), FORK (default Cancun),
# TL0C (default seed/tlc), PREBUILT=path (a statetest binary to use).
# Prints: name gas secs Mgas/s status.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
GAS=${GAS:-30000000}
RUNS=${RUNS:-3}
FORK=${FORK:-Cancun}
TL0C=${TL0C:-$root/seed/tlc}
export TL0C
tmp=$(mktemp -d /tmp/tl-bench-evm.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
BIN=$tmp/statetest
if [ -n "${PREBUILT:-}" ]; then
    cp "$PREBUILT" "$BIN"
else
    scripts/build0.sh -o "$BIN" $(tests/evm/files.sh src-tl/exec/drivers/statetest.tl) > /dev/null
fi

w() { printf '%064x' "$1"; }
P32() { printf '7f%s' "$1"; }
# PRE, then a JUMPDEST at offset len(PRE), BODY, PUSH2 that offset, JUMP.
loop() { printf '%s5b%s61%04x56' "$1" "$2" "$(( ${#1} / 2 ))"; }
# MSTORE(offset, word)
mst() { printf '%s60%02x52' "$(P32 "$2")" "$1"; }
# STATICCALL(GAS, addr, 0, alen, 0x100, rlen); POP
scall() { printf '60%02x61010060%02x600060%02x5afa50' "$3" "$2" "$1"; }
K=e5d6c7b8a9f0e1d2c3b4a5968778695a4b3c2d1e0ffedcba98765432100f1e2d
PR=30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47
# geth's ecrecover vector: hash, v = 28, r, s
EH=18c547e4f7b0f325ad1e56f57e26c745b09a3e503d86e00e5255ff7f715d3d1c
ER=73b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9aa6a5a75f
ES=eeb940b1d03b21e36b0e47e79769f095fe2ab855bd91e3a38756b7d75a9c4549

code() {
    case $1 in
    # [x] -> x + x*x, ^K, + mulmod(v, v, PR), ^ (v / 0x1234), >> 1
    arith) loop "$(P32 $K)" "80800201$(P32 $K)18$(P32 $PR)8182090161123481041860011c" ;;
    kecc) loop "" "6020600020600052" ;;
    # [i]: mstore(i, mload(i)); i = (i + 32) & 0xfff
    mem) loop "6000" "8051815260200161 0fff16" ;;
    # [i]: k = i & 0xff; sload(k); sstore(k, i); i + 1
    sstore) loop "6000" "8060ff1680545081905560 0101" ;;
    ecrec) loop "$(mst 0 $EH)$(mst 32 $(w 28))$(mst 64 $ER)$(mst 96 $ES)" "$(scall 1 128 32)" ;;
    sha256) loop "$(mst 0 $K)$(mst 96 $PR)" "$(scall 2 128 32)" ;;
    bnadd) loop "$(mst 0 $(w 1))$(mst 32 $(w 2))$(mst 64 $(w 1))$(mst 96 $(w 2))" "$(scall 6 128 64)" ;;
    bnmul) loop "$(mst 0 $(w 1))$(mst 32 $(w 2))$(mst 64 $K)" "$(scall 7 96 64)" ;;
    *) echo "unknown workload $1" >&2; exit 2 ;;
    esac | tr -d ' '
}

# The state test: the sender pays gas * 10 (base fee 7, tip 3 to the
# coinbase); the tx runs out of gas, so the contract's state is unchanged.
gen() {
    local name=$1 g=$2 c=$3 bal=1000000000000000000
    local s=0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b to=0xcccccccccccccccccccccccccccccccccccccccc cb=0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba
    cat <<EOF
{"bench_$name": {
 "env": {"currentCoinbase": "$cb", "currentGasLimit": "0x0fffffffff", "currentNumber": "0x01",
  "currentTimestamp": "0x03e8", "currentBaseFee": "0x07", "currentRandom": "0x$(w 0)",
  "currentDifficulty": "0x00", "currentExcessBlobGas": "0x00"},
 "pre": {
  "$s": {"balance": "$(printf '0x%x' $bal)", "nonce": "0x00", "code": "0x", "storage": {}},
  "$to": {"balance": "0x00", "nonce": "0x01", "code": "0x$c", "storage": {}}},
 "transaction": {"nonce": "0x00", "gasPrice": "0x0a", "gasLimit": ["$(printf '0x%x' $g)"],
  "to": "$to", "value": ["0x00"], "data": ["0x"], "sender": "$s",
  "secretKey": "0x45a915e4d060149eb4365960e6a7a45f334393093061116b197e3240065ff2d8"},
 "post": {"$FORK": [{"indexes": {"data": 0, "gas": 0, "value": 0}, "state": {
  "$s": {"balance": "$(printf '0x%x' $((bal - g * 10)))", "nonce": "0x01", "code": "0x", "storage": {}},
  "$to": {"balance": "0x00", "nonce": "0x01", "code": "0x$c", "storage": {}},
  "$cb": {"balance": "$(printf '0x%x' $((g * 3)))", "nonce": "0x00", "code": "0x", "storage": {}}}}]}
}}
EOF
}

best() {
    local b=0 s e t
    for _ in $(seq "$RUNS"); do
        s=$(date +%s%N); "$BIN" "$FORK" < "$1" > "$tmp/out" 2>&1 || true; e=$(date +%s%N)
        t=$((e - s)); if [ "$b" = 0 ] || [ "$t" -lt "$b" ]; then b=$t; fi
    done
    echo "$b"
}

[ $# -gt 0 ] || set -- arith kecc mem sstore ecrec sha256 bnadd bnmul
printf '%-8s %10s %7s %8s %s\n' name gas secs Mgas/s status
for n in "$@"; do
    c=$(code "$n")
    gen "$n" 100000 "$c" > "$tmp/$n.0.json"
    gen "$n" "$GAS" "$c" > "$tmp/$n.json"
    t0=$(best "$tmp/$n.0.json")
    t=$(best "$tmp/$n.json")
    st=$(grep -q '^PASS' "$tmp/out" && echo ok || grep -m1 -E '^(FAIL|SKIP)' "$tmp/out" | cut -c1-140 || true)
    awk -v n="$n" -v g="$GAS" -v t="$t" -v t0="$t0" -v st="${st:-crash}" 'BEGIN {
        d = t - t0; if (d < 1) d = 1
        printf "%-8s %10d %7.3f %8.1f %s\n", n, g, t / 1e9, (g - 100000) / (d / 1000), st }'
done
