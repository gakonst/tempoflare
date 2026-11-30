#!/bin/sh
# Datadir v2's roots (src-tl/store/v2_root.tl, docs/DISK_NODE.md 4, M3):
# the batched bucket rebuild and the root workers against the model, at
# worker counts 1..8.
#  - simdisk (store/drivers/v2_dst.tl over store/v2_sim.tl, workers forked
#    for each round): modes d (random blocks with deletions, wipes,
#    re-creations and promotions; every staged root against
#    store/mpt_mem.tl's root of the model from scratch), c (power loss) and
#    x (bit rot, misdirected writes), and D, C, X (the same over M2's
#    path: finalized blocks in delta layers until a merge, which the jobs
#    carry over their pages), at R = 1..8, buckets 0/4/2, slot
#    preimages on and off, and a chunk of 3 leaves at even R (most jobs
#    then go to v2.tl's v2_build: the scalar path inside the same round);
#  - a real file (v2_dst over store/v2_file.tl, workers forked once and
#    reading the file across commits and reopens), mode d at R = 1..8:
#    every staged root against mpt_mem, every committed root against
#    oracle/'s tl-trie (alloy-trie, the root Rust tempo computes) when it
#    is built or cargo builds it offline (ORACLE=off skips it);
#  - M2 on a real file (mode K, 4 persistent workers), then its reopen;
#  - root-ahead (store/v2_root.tl 4.3; v2_dst argument 15): d, D, C over
#    simdisk at every R (in-line), d over a file at odd R (the workers'
#    op 2, every committed root against tl-trie), mode K at 4 and 8
#    workers, a lost worker while ahead rounds are out, and mode A's
#    directed checks (a plan over a base that moved, a stale value, a plan
#    that holds), each of which a mutant of the reuse check fails, and
#    mode Y's (a kept layer replaced by one of the same size: an epoch
#    without the layers' ids fails it);
#  - a lost worker (worker 1 exits instead of answering): the parent runs
#    its share, roots still exact;
#  - v2.tl's serial roots (v2r_use_ref) on the same seeds, the reference.
# Usage: sh tests/store/v2_root.sh [SEEDS] [BLOCKS]
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
SEEDS=${1:-1}
BLOCKS=${2:-60}
T=${TMPDIR:-/tmp}/tl-store-v2root.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
L="src-tl/rt.tl src-tl/lib/layout.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/lines.tl $S/kv_rng.tl $S/simdisk.tl $S/mpt_mem.tl $S/pages.tl $S/v2_index.tl $S/v2.tl $S/v2_root.tl $S/v2_delta.tl $S/v2_wal.tl $S/v2_merge.tl"
# shellcheck disable=SC2086
"$TLC" build0 $L $S/v2_sim.tl $S/v2_wal_sim.tl $S/drivers/v2_dst.tl -o "$T/sim" >/dev/null || { echo "v2_root build (simdisk) FAILED"; exit 1; }
# shellcheck disable=SC2086
"$TLC" build0 $L $S/v2_file.tl $S/v2_wal_file.tl $S/drivers/v2_dst.tl -o "$T/file" >/dev/null || { echo "v2_root build (file) FAILED"; exit 1; }
ORACLE=${TL_TRIE:-${ORACLE:-oracle/target/release/tl-trie}}
if [ "$ORACLE" != off ] && [ ! -x "$ORACLE" ] && command -v cargo >/dev/null 2>&1; then
    cargo build -q --release --offline --manifest-path oracle/Cargo.toml --bin tl-trie >/dev/null 2>&1 || :
fi
[ -x "$ORACLE" ] || ORACLE=off
fail=0
runs=0
orc=0
# ahits NAME OUTPUT: root-ahead reused at least one bucket
ahits() {
    case "$(echo "$2" | grep '^v2_ahead ')" in
        *" hits=0 "*|"") echo "v2_root FAIL $1: nothing reused ahead: $(echo "$2" | grep '^v2_ahead ')"; fail=1 ;;
    esac
}
check() {
    # check NAME OUTPUT RC: the last line ends fail=0 and the run exited 0
    last=$(echo "$2" | tail -n 1)
    runs=$((runs + 1))
    case "$last" in
        *" fail=0") [ "$3" -eq 0 ] && return 0 ;;
    esac
    echo "v2_root FAIL $1 rc=$3: $last"; echo "$2" | grep -v '^v2_' | head -3
    fail=1
    return 1
}
r=1
while [ $r -le 8 ]; do
    s=1
    while [ $s -le $SEEDS ]; do
        set -- 0 4 2
        shift $(( (r + s) % 3 ))
        b=${1:-0}
        p=$(( (r + s) % 2 ))
        cap=0
        [ $((r % 2)) -eq 0 ] && cap=3
        for m in d c x D C X; do
            seed=$((r * 100 + s))
            out=$("$T/sim" $m $seed $BLOCKS $b $p 0 $r $cap 2>&1); rc=$?
            check "sim $m seed $seed bucket $b pre $p R $r cap $cap" "$out" $rc
        done
        # root-ahead (argument 15), built in-line over simdisk
        for m in d D C; do
            seed=$((r * 100 + s + 20))
            out=$("$T/sim" $m $seed $BLOCKS $b $p 0 $r $cap 0 0 0 0 0 0 1 2>&1); rc=$?
            check "sim ahead $m seed $seed bucket $b pre $p R $r cap $cap" "$out" $rc
            # (bucket 0 is 512 leaves: no owner gets buckets to plan)
            [ $b != 0 ] && ahits "sim ahead $m seed $seed" "$out"
        done
        seed=$((r * 100 + s + 50))
        rm -f "$T/d.v2"
        if [ "$ORACLE" != off ]; then
            ah=$((r % 2))
            out=$("$T/file" d $seed $BLOCKS $b $p 0 $r $cap 0 "$T/d.v2" 1 0 0 0 $ah 2>&1); rc=$?
            check "file seed $seed bucket $b pre $p R $r cap $cap ahead $ah" "$out" $rc
            [ $ah = 1 ] && [ $b != 0 ] && ahits "file ahead seed $seed R $r" "$out"
            o=$(echo "$out" | "$ORACLE" 2>&1 >/dev/null | tail -n 1)
            case "$o" in
                *" input_mismatch=0") orc=$((orc + $(echo "$o" | sed 's/^oracle roots=\([0-9]*\) .*/\1/'))) ;;
                *) echo "v2_root FAIL oracle seed $seed R $r: $o"; fail=1 ;;
            esac
        else
            out=$("$T/file" d $seed $BLOCKS $b $p 0 $r $cap 0 "$T/d.v2" 2>&1); rc=$?
            check "file seed $seed bucket $b pre $p R $r cap $cap" "$out" $rc
        fi
        s=$((s + 1))
    done
    r=$((r + 1))
done
# a lost worker: on simdisk worker 1 dies in every round (each round forks
# a fresh one), on a file at its third round (and the restarted one's)
out=$("$T/sim" d 7 $BLOCKS 2 0 0 4 0 0 "" 0 1 2>&1); rc=$?
check "lost worker (simdisk)" "$out" $rc
rm -f "$T/k.v2"
out2=$("$T/file" d 8 $BLOCKS 2 0 0 4 0 0 "$T/k.v2" 0 3 2>&1); rc2=$?
check "lost worker (file)" "$out2" $rc2
for o in "$out" "$out2"; do
    case "$(echo "$o" | grep '^v2_root ')" in
        *" lost=0 "*|"") echo "v2_root FAIL: no worker was lost: $(echo "$o" | grep '^v2_root ')"; fail=1 ;;
    esac
done
# the M2 path on a real file (mode K: finalized blocks in delta layers
# until a merge, the jobs carry the layers' leaves) with 4 persistent
# workers: a first run, then a reopen (WAL replay) that finishes
rm -rf "$T/k"; mkdir -p "$T/k"
for n in 40 120; do
    out=$("$T/file" K 5 $n 2 1 "$T/k/state.v2" 4 2>&1); rc=$?
    runs=$((runs + 1))
    case "$(echo "$out" | tail -n 1)" in
        done) [ $rc -eq 0 ] || { echo "v2_root FAIL K $n rc=$rc"; fail=1; } ;;
        *) echo "v2_root FAIL K $n rc=$rc: $(echo "$out" | grep -v '^ack' | head -3)"; fail=1 ;;
    esac
done
# root-ahead's directed checks (mode A: a plan over a base that moved, a
# stale value, a plan that holds), a lost worker while ahead rounds are out,
# and M2's path on a file with ahead rounds at 4 and 8 persistent workers
for s in 1 2 3; do
    out=$("$T/sim" A $s 0 2 0 2>&1); rc=$?
    check "ahead A seed $s" "$out" $rc
    # mode Y: a kept layer popped and one of the same size kept in its
    # place, no ahead pass between: the root must not reuse the plan made
    # over the popped one (an epoch by layer count and bytes alone fails)
    out=$("$T/sim" Y $s 0 2 0 2>&1); rc=$?
    check "ahead Y seed $s" "$out" $rc
done
rm -f "$T/k2.v2"
out=$("$T/file" d 9 $BLOCKS 2 0 0 4 0 0 "$T/k2.v2" 0 5 0 0 1 2>&1); rc=$?
check "lost worker with ahead (file)" "$out" $rc
for w in 4 8; do
    rm -rf "$T/ka"; mkdir -p "$T/ka"
    for n in 60 200; do
        out=$("$T/file" K 6 $n 2 1 "$T/ka/state.v2" $w 0 0 0 0 0 0 0 1 2>&1); rc=$?
        runs=$((runs + 1))
        case "$(echo "$out" | tail -n 1)" in
            done) [ $rc -eq 0 ] || { echo "v2_root FAIL K ahead R $w $n rc=$rc"; fail=1; } ;;
            *) echo "v2_root FAIL K ahead R $w $n rc=$rc: $(echo "$out" | grep -v '^ack' | head -3)"; fail=1 ;;
        esac
    done
done
# the serial reference
out=$("$T/sim" d 101 $BLOCKS 4 1 0 1 0 1 2>&1); rc=$?
check "serial reference" "$out" $rc
echo "v2_root runs=$runs oracle_roots=$orc oracle=$ORACLE"
[ $fail -eq 0 ] && echo "v2_root PASS"
exit $fail
