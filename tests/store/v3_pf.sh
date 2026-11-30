#!/bin/sh
# store/v3_pf.tl, disk3's batched cold reads (docs/ENGINE.md 3 item 2),
# against store/v2.tl's own reads: store/drivers/v3_pf_dst.tl grows a
# datadir v2 with random contents through the M2 path (WAL, delta layers,
# merges, kept layers popped and finalized, reopens) and checks every key
# of random batches (known and unknown accounts and slots, duplicates,
# v2's page cache emptied, ignored or warmed) against v2_account and
# v2_slot at that moment. Over the simulated device (page by page) at
# SEEDS seeds, buckets 512, 4 and 2, with and without slot preimages; over
# a real file through the io_uring ring (ring=1 must show, unless the
# kernel refuses io_uring here) and with the ring off (pread, ring=2).
# Every batch also probes the side table (store/v3_pf.tl's cross-process
# prefetches) with entries earlier batches left at older views: every
# entry the rule takes must be v2's answer now (side_bad=0), across
# finalized and kept layers, pops, merges and reopens (new epochs). Mode T:
# a forked writer rewrites entries while this process probes them: no torn
# entry is taken. Then the canaries (v3p_pfcanary 1: the delta layers
# ignored; 2: a layer's wipe ignored; 3: pops not noted in the write
# horizon; 4: wipes not noted; 5: the rule not applied; 6: the seqlock not
# checked, mode T), each of which must fail at some seed of up to 30 (6:
# within 5 runs).
# Usage: sh tests/store/v3_pf.sh [SEEDS] [BLOCKS]
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
SEEDS=${1:-4}
BLOCKS=${2:-40}
T=${TMPDIR:-/tmp}/tl-store-v3pf.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
L="src-tl/rt.tl src-tl/lib/layout.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/lines.tl $S/kv_rng.tl $S/simdisk.tl $S/mpt_mem.tl $S/pages.tl $S/v2_index.tl $S/v2.tl $S/v2_root.tl $S/v2_delta.tl $S/v2_wal.tl $S/v2_merge.tl"
# shellcheck disable=SC2086
"$TLC" build0 $L $S/v2_sim.tl $S/v2_wal_sim.tl $S/uring.tl $S/v2_sim_batch.tl $S/v3_pf.tl $S/drivers/v3_pf_dst.tl -o "$T/sim" >/dev/null || { echo "v3_pf build (simdisk) FAILED"; exit 1; }
# shellcheck disable=SC2086
"$TLC" build0 $L $S/v2_file.tl $S/v2_wal_file.tl $S/uring.tl $S/v2_file_batch.tl $S/v3_pf.tl $S/drivers/v3_pf_dst.tl -o "$T/file" >/dev/null || { echo "v3_pf build (file) FAILED"; exit 1; }
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }
fail=0
runs=0
one() { # name, then the driver and its arguments; the last line must say fail=0
    name=$1; shift
    out=$(run "$@" 2>&1); rc=$?
    last=$(echo "$out" | tail -n 1)
    runs=$((runs + 1))
    case "$last" in
        *" fail=0") [ $rc -eq 0 ] || { echo "v3_pf FAIL $name rc=$rc: $last"; fail=1; } ;;
        *) echo "v3_pf FAIL $name rc=$rc: $last"; echo "$out" | head -3; fail=1 ;;
    esac
    LAST=$last
}
s=1
while [ $s -le "$SEEDS" ]; do
    for b in 0 4 2; do
        for p in 0 1; do
            one "sim seed $s bucket $b pre $p" "$T/sim" $s "$BLOCKS" $b $p 0 1 $((s % 2))
        done
    done
    s=$((s + 1))
done
echo "$LAST"
# a rotating seed past the fixed ones, different for every commit
base=${TL_V3PF_BASE:-$(git rev-parse --short=7 HEAD 2>/dev/null | tr -dc '0-9' | cut -c1-5)}
# (leading zeros dropped: sh reads 0953 as a bad octal number)
base=$(printf '%s' "${base:-0}" | sed 's/^0*//')
base=$(( ${base:-0} % 100000 + 100 ))
one "sim rotating seed $base" "$T/sim" $base "$BLOCKS" 2 1 0 1 1
echo "$LAST"
# a real file: the ring, then pread
for s in 1 2; do
    rm -f "$T/state.v2" "$T/wal.v2"
    one "file ring seed $s" "$T/file" $s "$BLOCKS" 2 $((s % 2)) "$T/state.v2" 1 1
    case "$LAST" in
        *" ring=1 "*) ;;
        *) echo "v3_pf note: io_uring is off on this kernel (the file runs read by pread): $LAST" ;;
    esac
    rm -f "$T/state.v2" "$T/wal.v2"
    one "file pread seed $s" "$T/file" $s "$BLOCKS" 2 $((s % 2)) "$T/state.v2" 0 1
    case "$LAST" in
        *" ring=2 "*) ;;
        *) echo "v3_pf FAIL file pread seed $s: the ring was not off: $LAST"; fail=1 ;;
    esac
done
rm -f "$T/state.v2" "$T/wal.v2"
echo "$LAST"
# the side table across processes
one "side table torn" "$T/sim" 1 2000000 2 1 0 1 1 0 1
echo "v3_pf side table torn: probes hits torn $(echo "$out" | head -n 1)"
# the canaries: each must be caught
for c in 1 2 3 4 5 6; do
    caught=0
    s=1
    while [ $s -le 30 ] && [ $caught -eq 0 ]; do
        if [ $c = 6 ]; then
            [ $s -le 5 ] || break
            out=$(run "$T/sim" $s 2000000 2 1 0 1 1 $c 1 2>&1)
        else
            out=$(run "$T/sim" $s 60 2 1 0 1 $((s % 2)) $c 2>&1)
        fi
        case "$(echo "$out" | tail -n 1)" in
            *" fail=0") ;;
            *) caught=$s ;;
        esac
        s=$((s + 1))
    done
    if [ $caught -eq 0 ]; then
        echo "v3_pf FAIL canary $c never caught"
        fail=1
    else
        echo "v3_pf canary $c caught at seed $caught"
    fi
done
echo "v3_pf runs=$runs"
[ $fail -eq 0 ] && echo "v3_pf: ok" || echo "v3_pf: FAILED"
exit $fail
