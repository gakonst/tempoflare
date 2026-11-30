#!/bin/sh
# The resident record table of STATE_FILES=disk3 (src-tl/store/v3_rt.tl,
# v3t_) against store/drivers/v3_rt_dst.tl's model: random blocks over 12
# addresses x 24 slots (puts, destroys, sstores, checkpoints and reverts,
# seals, aborts, forks by positioning at sealed blocks, drops, commits of
# the head's child, evictions with tiny budgets refilled from the committed
# state), every read and every overlay list compared with a full copy of
# the state per pending block. Fixed seeds 1..SEEDS at STEPS steps (even
# seeds with tiny indexes), two long runs, then a rotating block of 32
# seeds that differs for every commit (from HEAD's hash; TL_V3RT_BASE=n
# repeats a run), then the canaries (v3t_canary 1: a slot read ignores the
# wipe, 2: a revert keeps the versions it made, 3: eviction drops entries
# that still have versions): each must fail at some seed of up to 40.
# Forked readers (READER=1, the driver's 4th argument): seeds 1..SEEDS and
# a long run again with a reader process hammering v3t_rd_a / v3t_rd_s
# while the owner commits, evicts and reuses entries; every value it takes
# must be the committed state at the epoch it pinned. A lagging reader
# (READER=2: misses from a store view behind the table, as the split mempool
# process reads with TL_D3R_LAG=1) again, seeds 1..SEEDS and two long runs.
# Every reader run makes its first read before the owner goes on (a
# handshake), so "rd reads=" is at least 1 on any schedule. Directed reads
# (READER=3, the driver's 6th argument the case): the reader parks at a
# fixed point of its read (store/v3_rt.tl v3t_pt, tests only) while the
# owner changes the table there, so the race each reader canary breaks
# happens on every run: 0 a lagging probe parked after its key's home
# header while a fill moves its key to its other bucket, 1 an entry copy parked
# between its seqlock reads while a commit changes it, 2 a miss parked
# before its store read while the store and the table commit the next
# block, 3 a lagging miss below eviction's limit, 4 a lagging slot miss
# behind a committed wipe, 5 a lagging probe while the owner's fill is
# parked inside its move chain (the move sequence odd). Seeds 1..SEEDS
# of each must pass with the reader's exact counts, and each canary must
# fail at every one of seeds 1..4 with the reader's value check: 4 (the
# reader ignores the seqlock) in case 1, 5 (it trusts a miss the store
# answered from a view past its epoch) in 2, 7 (a lagging reader ignores
# eviction's limit) in 3, 8 (the index's move sequence) in 0 and 5, 9 (the last
# committed wipe) in 4, 14 (it probes while the sequence is odd) in 5. Batched probes
# (v3t_afind_many / v3t_sfind_many) of every key and some absent ones equal
# the single probes at every full check; canary 6 (a group's first key
# lost) must fail. The fill's use of the last miss (store/v3_rt.tl
# v3t_sm_*): a fill sometimes follows another key's probe after its own
# miss; canary 10 (a fill trusts a stale miss) must fail. The cuckoo index
# (store/v3_rt.tl v3t_ix_*): every full check of the tiny indexes checks
# its structure (kind 31: each cell in its key's home or other bucket, the
# headers' fingerprints and spill counts); seeds 1..SEEDS with fills
# limited to 6 lanes a bucket (the driver's 7th argument), alone and with
# each reader, must pass, and their even seeds move cells; canary 15 (a
# move keeps its cell's bucket flag and spill count, at 6 lanes) must make
# a probe answer wrong (a mismatch). The overflow (store/v3_rt.tl
# v3t_st_*): at a limit of 2 lanes, fills both of whose buckets are refused
# take overflow cells (counted, "ovf="), alone, with a reader and with a
# lagging reader, every answer right and every overflow cell within 64 of
# its home (kind 32); canary 16 (probes skip the overflow) must fail. A
# crowded window (store/drivers/v3_rt_bench.tl mode 11): 2,048 slot keys
# picked with the process's hash so their homes share 64 buckets; every
# key reads back its value.
# Found-slot handles (store/v3_rt.tl v3t_h*): every slot check keeps a
# handle (v3t_hs) of the entry it read; after every step each one v3t_hs_at
# still takes names the entry a probe finds, and after every eviction pass
# v3t_hs_at refuses each one made before it: the long run of tiny indexes
# must see handles whose entry the pass evicted and that it left alone
# ("hd" line), the lanes 6 runs a handle taken after a move moved its
# index cell (moved_taken), and
# canary 17 (v3t_hok ignores the stamp) must fail by a stale handle taken.
# One writer (store/drivers/v3_rt_fork.tl, docs/engine/disk3.md "Fork
# safety"): seeds 1..SEEDS of each mode: a forked reader holding the reader
# slot reads only committed values (resident and missed) while the owner
# fills and evicts; a forked child on the owner's miss path, or filling an
# account, a slot or a slot with its hash, evicting, or writing an account
# with its own token, halts in v3t_own (exit 92) with the owner's index
# unchanged; a reader's own child holds no reader slot and halts at its
# first read.
# xe-owned entries (XE=1, the driver's 5th argument; store/v3_rt.tl
# v3t_xo_*, node/state_disk3_xe.tl): keys marked xe-owned between blocks,
# written by xe at every commit in the model only (the entries stay stale),
# handed back with the committed value and compared; seeds 1..SEEDS and a
# long run alone, with a reader and with a lagging reader: every marked key
# survives every eviction, readers take marked keys from the store at their
# pinned epoch. Canaries 11 (eviction drops a marked entry), 12 (a reader
# trusts a marked entry) and 13 (a lagging reader answers a marked key from
# a view behind its epoch) must fail.
# The keyed index hash: slot keys differing only in their words' high bits
# (the bench driver's mode 10) placed like random ones with a drawn seed.
# Usage: sh tests/store/v3_rt.sh [SEEDS] [STEPS]
# ONE="SEED STEPS [CANARY]": that run alone.
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
SEEDS=${1:-8}
STEPS=${2:-3000}
T=${TMPDIR:-/tmp}/tl-store-v3rt.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
"$TLC" build0 src-tl/rt.tl src-tl/sys.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/pages.tl $S/seed.tl $S/v3_rt.tl $S/drivers/v3_rt_dst.tl -o "$T/v3_rt_dst" >/dev/null || { echo "v3_rt: build FAILED"; exit 1; }
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }
if [ -n "${ONE:-}" ]; then
    # shellcheck disable=SC2086
    out=$(run "$T/v3_rt_dst" $ONE 2>&1); rc=$?
    echo "$out" | tail -n 9
    case "$out" in *" fail=0") [ $rc -eq 0 ] && exit 0 ;; esac
    exit 1
fi
fail=0
runs=0
last=
# one SEED STEPS [NOTE]: a run that must pass
one() {
    out=$(run "$T/v3_rt_dst" "$1" "$2" 2>&1); rc=$?
    last=$(echo "$out" | tail -n 1)
    runs=$((runs + 1))
    case "$last" in
        *" fail=0") [ $rc -eq 0 ] && return 0 ;;
    esac
    echo "v3_rt FAIL seed $1 steps $2 rc=$rc: $last${3:-}"
    echo "$out" | head -n 3
    fail=1
    return 1
}
s=1
while [ $s -le $SEEDS ]; do
    one $s $STEPS
    s=$((s + 1))
done
echo "v3_rt: $last"
one 101 $((STEPS * 20))
one 102 $((STEPS * 20))
echo "v3_rt: $last"
# the found-slot handles of the long run of tiny indexes: refused after a
# pass whose entry it evicted and that left it alone (cells moved under a
# handle: the lanes 6 runs below)
hl=$(echo "$out" | grep '^hd made=' | tail -n 1)
case "$hl" in
    *" evicted=0 "*|*" untouched=0 "*|"") echo "v3_rt FAIL handles: a pass reason never met: $hl"; fail=1 ;;
    *) echo "v3_rt: handles: $hl" ;;
esac
base=${TL_V3RT_BASE:-$(( ( $(printf '%d' 0x$(git rev-parse --short=7 HEAD 2>/dev/null || date +%j)) % 900000 ) + 1000 ))}
i=0
while [ $i -lt 32 ]; do
    one $((base + i)) $STEPS " (TL_V3RT_BASE=$base)"
    i=$((i + 1))
done
echo "v3_rt: rotating seeds from $base"
# forked readers: one SEED STEPS NOTE with READER 1
rone() {
    out=$(run "$T/v3_rt_dst" "$1" "$2" 0 1 2>&1); rc=$?
    last=$(echo "$out" | tail -n 1)
    rl=$(echo "$out" | grep '^rd reads=' | tail -n 1)
    runs=$((runs + 1))
    case "$last" in
        *" fail=0") [ $rc -eq 0 ] && case "$rl" in "rd reads="[1-9]*) return 0 ;; esac ;;
    esac
    echo "v3_rt FAIL reader seed $1 steps $2 rc=$rc: $last / $rl"
    echo "$out" | grep '^rd fail' | head -n 3
    fail=1
    return 1
}
s=1
while [ $s -le $SEEDS ]; do
    rone $s $STEPS
    s=$((s + 1))
done
rone 103 $((STEPS * 20))
rone $base $STEPS
echo "v3_rt: reader: $rl"
# the lagging reader (READER 2): misses from a store view behind the table
lone() {
    out=$(run "$T/v3_rt_dst" "$1" "$2" 0 "${3:-2}" 0 "${4:-0}" 2>&1); rc=$?
    last=$(echo "$out" | tail -n 1)
    rl=$(echo "$out" | grep '^rd reads=' | tail -n 1)
    runs=$((runs + 1))
    case "$last" in
        *" fail=0") [ $rc -eq 0 ] && case "$rl" in "rd reads="[1-9]*) return 0 ;; esac ;;
    esac
    echo "v3_rt FAIL reader ${3:-2} case ${4:-0} seed $1 steps $2 rc=$rc: $last / $rl"
    echo "$out" | grep '^rd fail' | head -n 3
    echo "$out" | grep '^mismatch' | head -n 3
    fail=1
    return 1
}
s=1
while [ $s -le $SEEDS ]; do
    lone $s $STEPS
    s=$((s + 1))
done
lone 104 $((STEPS * 20))
lone 105 $((STEPS * 20))
lone $base $STEPS
echo "v3_rt: lagging reader: $rl"
# READER 3: the directed reads, every case
for dc in 0 1 2 3 4 5; do
    s=1
    while [ $s -le $SEEDS ]; do
        lone $s 0 3 $dc
        s=$((s + 1))
    done
done
echo "v3_rt: directed reads: 6 cases x $SEEDS seeds, last: $rl"
# fills limited to 6 lanes a bucket: cells move (the even seeds' tiny
# indexes), alone and under each reader; some run takes a found-slot handle
# whose index cell a move moved (moved_taken: moves free no entry)
mv=0; hmv=0
for rd in 0 1 2; do
    s=1
    while [ $s -le $SEEDS ]; do
        out=$(run "$T/v3_rt_dst" $s $STEPS 0 $rd 0 0 6 2>&1); rc=$?
        last=$(echo "$out" | tail -n 1)
        runs=$((runs + 1))
        case "$last" in
            *" fail=0") [ $rc -eq 0 ] || { echo "v3_rt FAIL lanes 6 reader $rd seed $s rc=$rc: $last"; fail=1; } ;;
            *) echo "v3_rt FAIL lanes 6 reader $rd seed $s rc=$rc: $last"; echo "$out" | grep '^mismatch\|^rd fail' | head -n 3; fail=1 ;;
        esac
        case "$last" in *" moved=0 "*) ;; *" moved="*) mv=$((mv + 1)) ;; esac
        ht=$(echo "$out" | sed -n 's/^hd .* moved_taken=\([0-9]*\).*/\1/p' | tail -n 1)
        [ -n "$ht" ] && [ "$ht" -gt 0 ] && hmv=$((hmv + 1))
        s=$((s + 1))
    done
done
if [ $mv -eq 0 ]; then echo "v3_rt: lanes 6: no run moved a cell"; fail=1; else echo "v3_rt: lanes 6: $mv of $((SEEDS * 3)) runs moved cells, last: $last"; fi
if [ $hmv -eq 0 ]; then echo "v3_rt FAIL lanes 6: no run took a handle whose cell moved"; fail=1; else echo "v3_rt: lanes 6: $hmv runs took handles whose cell moved"; fi
# xe-owned entries: one SEED STEPS READER with XE 1
xone() {
    out=$(run "$T/v3_rt_dst" "$1" "$2" 0 "$3" 1 2>&1); rc=$?
    last=$(echo "$out" | tail -n 1)
    xl=$(echo "$out" | grep '^xe marks=' | tail -n 1)
    runs=$((runs + 1))
    case "$last" in
        *" fail=0") [ $rc -eq 0 ] && case "$xl" in "xe marks="[1-9]*) return 0 ;; esac ;;
    esac
    echo "v3_rt FAIL xe seed $1 steps $2 reader $3 rc=$rc: $last / $xl"
    echo "$out" | grep '^mismatch\|^rd fail' | head -n 3
    fail=1
    return 1
}
for rd in 0 1 2; do
    s=1
    while [ $s -le $SEEDS ]; do
        xone $s $STEPS $rd
        s=$((s + 1))
    done
    xone $((106 + rd)) $((STEPS * 20)) $rd
done
xone $base $STEPS 1
echo "v3_rt: xe-owned: $xl"
[ $fail -eq 0 ] && echo "v3_rt: runs=$runs ok"
"$TLC" build0 $(sed 's|^|src-tl/|' src-tl/tests/v3_rt_fork.files) -o "$T/v3_rt_fork" >/dev/null || { echo "v3_rt: fork build FAILED"; exit 1; }
fk=0
for m in 0 1 2 3 4 5 6 7 8; do
    s=1
    while [ $s -le $SEEDS ]; do
        out=$(timeout 300 "$T/v3_rt_fork" $s $m 2>&1); rc=$?
        fk=$((fk + 1))
        case "$out" in *" ok=1") [ $rc -eq 0 ] || { echo "v3_rt FAIL fork seed $s mode $m rc=$rc: $(echo "$out" | tail -n 1)"; fail=1; } ;; *) echo "v3_rt FAIL fork seed $s mode $m rc=$rc: $(echo "$out" | tail -n 2 | tr '\n' ' ')"; fail=1 ;; esac
        s=$((s + 1))
    done
done
echo "v3_rt: one writer: $fk runs, last: $(echo "$out" | tail -n 1)"
# dcanary CANARY CASE KIND: caught by READER 3's case at every one of
# seeds 1..4, by the reader's value check (rd fail kind=KIND: an account's
# nonce 2, from the store 102, a lagging miss 202, a lagging slot miss 207)
dcanary() {
    n=0; s=1
    while [ $s -le 4 ]; do
        out=$(run "$T/v3_rt_dst" $s 0 "$1" 3 0 "$2" 2>&1)
        case "$out" in *"rd fail kind=$3 "*) n=$((n + 1)) ;; esac
        s=$((s + 1))
    done
    if [ $n -eq 4 ]; then echo "v3_rt: canary $1 caught (directed case $2, 4 of 4 seeds)"; else echo "v3_rt: canary $1 NOT caught (directed case $2, $n of 4 seeds)"; fail=1; fi
}
for c in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do
    case $c in
        4) dcanary 4 1 2; continue ;;
        5) dcanary 5 2 102; continue ;;
        7) dcanary 7 3 202; continue ;;
        8) dcanary 8 0 202; dcanary 8 5 202; continue ;;
        9) dcanary 9 4 207; continue ;;
        14) dcanary 14 5 202; continue ;;
    esac
    s=1; caught=0
    rd=0; st=$STEPS; xe=0
    [ $c -eq 6 ] && rd=1
    # 11-13: xe-owned entries (12 with a reader, 13 a lagging one)
    [ $c -ge 11 ] && xe=1
    [ $c -eq 12 ] && rd=1
    [ $c -eq 13 ] && rd=2
    while [ $s -le 40 ] && [ $caught = 0 ]; do
        out=$(run "$T/v3_rt_dst" $s $st $c $rd $xe 2>&1); rc=$?
        if [ $c -eq 15 ]; then
            # caught by a probe's answer, not by the run stopping
            case "$out" in *mismatch*) caught=$s ;; esac
        else
            case "$out" in *" fail=0") [ $rc -eq 0 ] || caught=$s ;; *) caught=$s ;; esac
        fi
        s=$((s + 1))
    done
    if [ $caught = 0 ]; then echo "v3_rt: canary $c NOT caught in 40 seeds"; fail=1; else echo "v3_rt: canary $c caught (seed $caught)"; fi
done
# Fills limited to 2 lanes a bucket (v3t_slim / v3t_alim, the driver's 7th
# argument): a fill whose buckets are both refused (no free lane, no path
# to one, or both hold its tag) takes an overflow cell; every run passes
# (alone, READER 1 and READER 2), and the tiny indexes of even seeds
# overflow.
nl=0; nov=0; s=1
while [ $s -le $SEEDS ]; do
    for rd in 0 1 2; do
        out=$(run "$T/v3_rt_dst" $s $STEPS 0 $rd 0 0 2 2>&1); rc=$?
        case "$out" in *" fail=0") [ $rc -eq 0 ] || { echo "v3_rt FAIL lane limit seed $s reader $rd rc=$rc"; fail=1; } ;; *) echo "v3_rt FAIL lane limit seed $s reader $rd rc=$rc: $(echo "$out" | head -n 2 | tr '\n' ' ')"; fail=1 ;; esac
        ov=$(echo "$out" | sed -n 's/.* ovf=\([0-9]*\).*/\1/p' | tail -n 1)
        [ -n "$ov" ] && [ "$ov" -gt 0 ] && nov=$((nov + 1))
        nl=$((nl + 1))
    done
    s=$((s + 1))
done
if [ $nov -eq 0 ]; then echo "v3_rt: lane limit 2: no fill took an overflow cell in $nl runs"; fail=1; else echo "v3_rt: lane limit 2: $nl runs pass, $nov of them with overflow cells"; fi
# The keyed index hash (store/v3_rt.tl v3t_ahash / v3t_shash, v3t_keys):
# 65,536 slot keys that differ only in the top 4 bits of each slot word
# (store/drivers/v3_rt_bench.tl mode 10) spread like random keys with a
# drawn seed (unpinned): every fill placed (rc 0), three times.
"$TLC" build0 src-tl/rt.tl src-tl/sys.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/pages.tl $S/seed.tl $S/v3_rt.tl $S/drivers/v3_rt_bench.tl -o "$T/v3_rt_bench" >/dev/null || { echo "v3_rt: bench build FAILED"; exit 1; }
for r in 1 2 3; do
    out=$("$T/v3_rt_bench" 1024 65536 1 64 10 64 2>&1); rc=$?
    if [ $rc -ne 0 ]; then echo "v3_rt FAIL keyed hash run $r rc=$rc: $(echo "$out" | head -n 2 | tr '\n' ' ')"; fail=1; else echo "v3_rt: keyed hash: high-bit keys placed (run $r: $(echo "$out" | head -n 1))"; fi
done
# the crowded window (mode 11): every key found with its value, three times
for r in 1 2 3; do
    out=$("$T/v3_rt_bench" 1024 2048 1 64 11 64 2>&1); rc=$?
    case "$out" in *" lost 0"*) ;; *) rc=1 ;; esac
    if [ $rc -ne 0 ]; then echo "v3_rt FAIL crowded window run $r rc=$rc: $out"; fail=1; else echo "v3_rt: crowded window: $out"; fi
done
[ $fail -eq 0 ] && echo "v3_rt: PASS"
exit $fail
