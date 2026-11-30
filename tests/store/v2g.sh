#!/bin/sh
# datadir v2 under given roots (store/v2_wal.tl v2_given_begin,
# v2_finalize_given, v2_keep_given; store/v2_merge.tl's export of the
# merge's summaries and their import at adoption): store/drivers/v2g_dst.tl
# against a model rooted from scratch by store/mpt_mem.tl. Given roots from
# the model (with storage roots left out now and then: the batch must be
# refused) over the simulated device (in-line merges) and a file (forked
# merges, drops without a close and reopens: the WAL replays with v2's
# roots), at buckets 2, 4 and 512; then given by r3 over store/v3_r3p.tl:
# inline (no pops, reopens or restarts: an inline r3 does not restart) and
# 1, 2, 4 forked workers on generation-only reader epochs, with kept chains
# popped and reopens (r3 restarted over the pages with the layers streamed,
# store/v3_r3p.tl v3p_catchup) and restarts every few blocks, and pinned
# (no bucket records and no restart at a depth change, so the workers'
# reader epochs outlive many merges and adoptions). Then the
# canary: the 20th finalization's given root off by a bit must be caught (a
# merge's root check or the reopen's).
# Usage: sh tests/store/v2g.sh [SEEDS] [BLOCKS]
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
SEEDS=${1:-3}
BLOCKS=${2:-60}
T=${TMPDIR:-/tmp}/tl-store-v2g.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
L="src-tl/rt.tl src-tl/lib/layout.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl src-tl/rlp.tl $S/mpt.tl $S/lines.tl $S/kv_rng.tl $S/simdisk.tl $S/mpt_mem.tl $S/pages.tl $S/v2_index.tl $S/v2.tl $S/v2_root.tl $S/v2_delta.tl $S/v2_wal.tl $S/v2_merge.tl"
# shellcheck disable=SC2086
"$TLC" build0 $L $S/v2_sim.tl $S/v2_wal_sim.tl $S/r3_sys.tl $S/r3.tl $S/v3_r3p.tl $S/drivers/v2g_dst.tl -o "$T/sim" >/dev/null || { echo "v2g build (simdisk) FAILED"; exit 1; }
# shellcheck disable=SC2086
"$TLC" build0 $L $S/v2_file.tl $S/v2_wal_file.tl $S/r3_sys.tl $S/r3.tl $S/v3_r3p.tl $S/drivers/v2g_dst.tl -o "$T/file" >/dev/null || { echo "v2g build (file) FAILED"; exit 1; }
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }
fail=0
LAST=
one() { # name, then the driver and its arguments; the last line must say fail=0
    name=$1; shift
    rm -f "$T/state.v2" "$T/state.v2.wal" "$T/wal.v2"
    out=$(run timeout 600 "$@" 2>&1); rc=$?
    last=$(echo "$out" | tail -n 1)
    case "$last" in
        *" fail=0") [ $rc -eq 0 ] || { echo "v2g FAIL $name rc=$rc: $last"; fail=1; } ;;
        *) echo "v2g FAIL $name rc=$rc: $last"; echo "$out" | head -3; fail=1 ;;
    esac
    LAST=$last
}
s=1
while [ "$s" -le "$SEEDS" ]; do
    for b in 2 4 512; do
        one "sim model seed $s bucket $b" "$T/sim" $s 8 "$BLOCKS" $b 0 0 0 0 0
        one "file model seed $s bucket $b" "$T/file" $s 8 "$BLOCKS" $b "$T/state.v2" 0 0 0 0
    done
    one "sim r3 inline seed $s" "$T/sim" $s 8 "$BLOCKS" 4 0 1 0 0 0
    one "file r3 inline seed $s" "$T/file" $s 8 "$BLOCKS" 2 "$T/state.v2" 1 0 0 0
    for r in 1 2 4; do
        b=$(( (s + r) % 2 * 2 + 2 ))
        one "file r3 R=$r seed $s bucket $b" "$T/file" $s 8 "$BLOCKS" $b "$T/state.v2" 1 $r 0 0
        one "file r3 R=$r seed $s bucket $b restarts" "$T/file" $s 8 "$BLOCKS" $b "$T/state.v2" 1 $r $(( s % 5 + 3 )) 0
        # pinned: no records, so no restart at a depth change either; the
        # workers' reader epochs then outlive many merges and adoptions
        # (tests/bugrev/v2_retired_reopen: a retired page freed under such a
        # pin fails its checksum)
        one "file r3 R=$r seed $s bucket $b pinned" "$T/file" $s 8 "$BLOCKS" $b "$T/state.v2" 1 $r 0 0 0 400 0 1
    done
    s=$((s + 1))
done
echo "$LAST"
# the canary: the 20th finalization's given root off by a bit, model roots over a file
caught=0
s=1
while [ $s -le 6 ] && [ $caught -eq 0 ]; do
    rm -f "$T/state.v2" "$T/state.v2.wal" "$T/wal.v2"
    out=$(run timeout 600 "$T/file" $s 8 60 4 "$T/state.v2" 0 0 0 20 2>&1)
    case "$(echo "$out" | tail -n 1)" in
        *" fail=0") ;;
        *) caught=$s ;;
    esac
    s=$((s + 1))
done
if [ $caught -eq 0 ]; then
    echo "v2g FAIL canary (a wrong given root) never caught"
    fail=1
else
    echo "v2g canary caught at seed $caught"
fi
# r3's bucket records (forked workers hand them; every merge here checks them
# against a rebuild): some handed and checked, and a record's leaf count off
# by one (canary 1000) caught (exit 119)
rm -f "$T/state.v2" "$T/state.v2.wal" "$T/wal.v2"
out=$(run timeout 600 "$T/file" 1 8 60 4 "$T/state.v2" 1 2 5 0 2>&1)
bk=$(echo "$out" | tail -n 1 | sed -n 's/.* bkcmp=\([0-9]*\).*/\1/p')
case "$(echo "$out" | tail -n 1)" in
    *" fail=0") if [ "${bk:-0}" -ge 1 ]; then echo "v2g bucket records: $bk checked"; else echo "v2g FAIL no bucket record checked"; fail=1; fi ;;
    *) echo "v2g FAIL bucket records run: $(echo "$out" | tail -n 1)"; fail=1 ;;
esac
caught=0
s=1
while [ $s -le 6 ] && [ $caught -eq 0 ]; do
    rm -f "$T/state.v2" "$T/state.v2.wal" "$T/wal.v2"
    rc=0
    run timeout 600 "$T/file" $s 8 60 4 "$T/state.v2" 1 2 0 1000 > /dev/null 2>&1 || rc=$?
    [ $rc -ne 0 ] && caught=$s
    s=$((s + 1))
done
if [ $caught -eq 0 ]; then
    echo "v2g FAIL canary (a wrong bucket record) never caught"
    fail=1
else
    echo "v2g bucket-record canary caught at seed $caught"
fi
# the node's default check (NODEF 1: every 16th merge rebuilds every dirty
# bucket, the merges between a sample of 1 in 16): the records run passes,
# and the record canary 1000 is still caught (exit 119)
rm -f "$T/state.v2" "$T/state.v2.wal" "$T/wal.v2"
out=$(run timeout 600 "$T/file" 1 8 60 4 "$T/state.v2" 1 2 5 0 0 400 0 0 1 2>&1)
case "$(echo "$out" | tail -n 1)" in
    *" fail=0") echo "v2g bucket records, the node's default check: passed" ;;
    *) echo "v2g FAIL bucket records with the node's default check: $(echo "$out" | tail -n 1)"; fail=1 ;;
esac
caught=0
s=1
while [ $s -le 6 ] && [ $caught -eq 0 ]; do
    rm -f "$T/state.v2" "$T/state.v2.wal" "$T/wal.v2"
    rc=0
    run timeout 600 "$T/file" $s 8 60 4 "$T/state.v2" 1 2 0 1000 0 400 0 0 1 > /dev/null 2>&1 || rc=$?
    [ $rc -eq 119 ] && caught=$s
    s=$((s + 1))
done
if [ $caught -eq 0 ]; then
    echo "v2g FAIL canary (a wrong bucket record) not caught by the node's default check"
    fail=1
else
    echo "v2g bucket-record canary caught by the node's default check at seed $caught"
fi
[ $fail -eq 0 ] && echo "v2g: all passed"
exit $fail
