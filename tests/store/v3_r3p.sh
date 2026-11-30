#!/bin/sh
# store/r3.tl's roots over store/v3_r3p.tl (disk3's r3 provider over
# datadir v2) against store/v2.tl's roots: store/drivers/v3_r3p_dst.tl grows a
# datadir v2 with random contents through the M2 path (WAL, delta layers,
# merges), starts r3 over it and checks every later block's root (random
# account puts, deletes, wipes and re-creations, slot writes and deletes)
# against v2_root_pending while v2 finalizes, merges and frees pages under
# the workers' pinned views. Inline (the provider reads the live view) over
# the simulated device and a file; 1, 2 and 4 forked workers over a file
# (each worker on its reader epoch), with and without restarts (r3 rebased
# on the store as it is); buckets 2, 4, 16 and 512 (tries with and without
# buckets: summaries above the bucket depth, leaves below). Then the
# canaries: a NODE answer's hash off by a bit (inline and forked), and
# workers without a reader epoch (the merger reuses the pages their view
# names), each of which must fail.
# Usage: sh tests/store/v3_r3p.sh [SEEDS] [BLOCKS]
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
SEEDS=${1:-3}
BLOCKS=${2:-40}
T=${TMPDIR:-/tmp}/tl-store-v3r3p.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
L="src-tl/rt.tl src-tl/lib/layout.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl src-tl/rlp.tl $S/mpt.tl $S/lines.tl $S/kv_rng.tl $S/simdisk.tl $S/mpt_mem.tl $S/pages.tl $S/v2_index.tl $S/v2.tl $S/v2_root.tl $S/v2_delta.tl $S/v2_wal.tl $S/v2_merge.tl"
# shellcheck disable=SC2086
"$TLC" build0 $L $S/v2_sim.tl $S/v2_wal_sim.tl $S/r3_sys.tl $S/r3.tl $S/v3_r3p.tl $S/drivers/v3_r3p_dst.tl -o "$T/sim" >/dev/null || { echo "v3_r3p build (simdisk) FAILED"; exit 1; }
# shellcheck disable=SC2086
"$TLC" build0 $L $S/v2_file.tl $S/v2_wal_file.tl $S/r3_sys.tl $S/r3.tl $S/v3_r3p.tl $S/drivers/v3_r3p_dst.tl -o "$T/file" >/dev/null || { echo "v3_r3p build (file) FAILED"; exit 1; }
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }
fail=0
runs=0
LAST=
one() { # name, then the driver and its arguments; the last line must say fail=0
    name=$1; shift
    rm -f "$T/state.v2" "$T/state.v2.wal" "$T/wal.v2"
    out=$(run timeout 600 "$@" 2>&1); rc=$?
    last=$(echo "$out" | tail -n 1)
    runs=$((runs + 1))
    case "$last" in
        *" fail=0") [ $rc -eq 0 ] || { echo "v3_r3p FAIL $name rc=$rc: $last"; fail=1; } ;;
        *) echo "v3_r3p FAIL $name rc=$rc: $last"; echo "$out" | head -3; fail=1 ;;
    esac
    LAST=$last
}
s=1
while [ "$s" -le "$SEEDS" ]; do
    for b in 2 4 16 512; do
        one "sim inline seed $s bucket $b" "$T/sim" $s 20 "$BLOCKS" $b 0 0 0
    done
    one "file inline seed $s" "$T/file" $s 20 "$BLOCKS" 4 0 "$T/state.v2" 0
    for r in 1 2 4; do
        b=$(( (s + r) % 2 * 2 + 2 ))
        one "file R=$r seed $s bucket $b" "$T/file" $s 20 "$BLOCKS" $b $r "$T/state.v2" 0
        one "file R=$r seed $s bucket $b restarts" "$T/file" $s 20 "$BLOCKS" $b $r "$T/state.v2" $(( s % 5 + 3 ))
    done
    s=$((s + 1))
done
echo "$LAST"
# canary 1 (a wrong NODE hash) inline and forked; canary 2 (no reader
# epoch) with forked workers over a file
for c in "1 sim 0 0" "1 file 2 F" "2 file 2 F"; do
    set -- $c
    caught=0
    s=1
    while [ $s -le 12 ] && [ $caught -eq 0 ]; do
        rm -f "$T/state.v2" "$T/state.v2.wal" "$T/wal.v2"
        p=0
        [ "$4" = F ] && p="$T/state.v2"
        out=$(run timeout 600 "$T/$2" $((s * 7)) 30 60 2 $3 "$p" 0 $1 2>&1)
        case "$(echo "$out" | tail -n 1)" in
            *" fail=0") ;;
            *) caught=$s ;;
        esac
        s=$((s + 1))
    done
    if [ $caught -eq 0 ]; then
        echo "v3_r3p FAIL canary $1 ($2, R=$3) never caught"
        fail=1
    else
        echo "v3_r3p canary $1 ($2, R=$3) caught at seed $caught"
    fi
done
echo "v3_r3p runs=$runs"
[ $fail -eq 0 ] && echo "v3_r3p: ok" || echo "v3_r3p: FAILED"
exit $fail
