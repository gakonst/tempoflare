#!/bin/sh
# The r3 root engine (src-tl/store/r3.tl, docs/engine/r3.md):
#  - DST (store/drivers/r3_dst.tl): random base states with keys random or
#    clustered under long shared prefixes (deep branches, extensions,
#    inline nodes), served by a provider over a frozen copy (summaries or
#    leaves); blocks of slot writes, same-value writes, deletes, new slots,
#    account updates, new, deleted and re-created accounts; every root
#    against store/mpt_mem.tl's root of the model from scratch, at R = 0
#    (inline) .. 16 workers, hashing at the close or every few writes
#    (hash-ahead depth cutoffs 0, 2, 5),
#    roots read at once or one block behind (pipelined closes);
#  - one-block runs of ~100k writes;
#  - v2 bucket records (BKD: the provider gives every trie that bucket
#    depth): each block's records checked against the model and every
#    bucket it touched covered; canaries 12-14 (none made, counts that never
#    change, records dropped) must fail;
#  - canaries 1..3 and 8 (a missed dirty bit, a stale extension reference,
#    a dropped export, the close skipping its walk of the hot leaves) must
#    fail, and 20 and 21 (a lazy child's stub on the wrong path, a repack
#    that drops a branch's packed references);
#  - churn: blocks of only writes, new slots and deletes (MASK 19) at 1 and
#    4 workers, so freed leaf units are made again at once with values of
#    other lengths (a leaf's bytes past its value are never hashed);
#  - the generated branch encoder (store/r3.tl r3_bmj) against its loop
#    byte for byte (store/drivers/r3_bmj_dst.tl: random branches of 0, 1,
#    2, 16 and 3..15 children, hashed and inline references of every
#    length, empty children in every position, the node at a page's end
#    before a PROT_NONE page, guard bytes around the message slot);
#    canaries 15 (a wrong word move) and 16 (a wrong long-header
#    threshold) must fail; and the generated leaf encoder (r3_lmj) against
#    r3_leaf_loop (random keys, depths 1..64, values of 1..176 bytes over
#    garbage tails, the leaf's 96 bytes before a PROT_NONE page, guard
#    bytes outside [49, 169)): canaries 17 (a wrong hex-prefix nibble) and
#    18 (the value a byte off) must fail; and r3_bown through the
#    generated batch loop (r3_bbj) against its own loop over copies of the
#    same branch jobs: canary 19 (a node left dirty) must fail;
#  - a close's exports read across close bn + 2 (r3_fork mode 11): the
#    readers' tag check (r3_tag_is) halts instead of returning another
#    block's record; canary 23 (the old writer) gives one
#  - the close number's wrap (WRAP 1): leaves hot in one close (written
#    twice) and written again 255, 256, 257, 511 and 512 closes later, 640
#    blocks with random operations around them, every root against the
#    model's, at R = 0 .. 16, hash-ahead on and off; canary 22 (a leaf's
#    count goes on from its 8-bit close number alone) must fail at close
#    259;
#  - long runs (RESTART, HOT): 2000 closes with restarts every 97 or 250
#    blocks over a base frozen afresh and 60-80% of picks from a hot set,
#    at 1, 4 and 16 workers; canary 90 (a restart over the old base) must
#    fail;
#  - eviction (EVICT): storage tries untouched since a lagging view's close
#    freed and loaded again, at 1, 4 and 16 workers, up to 2000 closes;
#    canaries 91 (the view kept) and 24 (the close ignored) must fail;
#  - the pinned genesis roots (tests/store/vectors/state_roots.txt:
#    mainnet, sepolia, holesky, tempo presto, moderato, dev) through
#    store/drivers/r3_lines.tl, inline and with 4 workers.
#  - one producer (store/drivers/r3_fork.tl; docs/engine/r3.md "One
#    producer"): a child forked after r3 started calls each publish entry
#    with a token it makes itself (r3_slot, r3_acct, r3_delacct, r3_close,
#    r3_stop, r3_kill_all, r3_wsr), inline and at 1, 4 and 16 workers: it
#    halts in r3_prod before writing anything, and the parent's later root
#    is the one a run without the child makes (r3_wsr: the parent's slots
#    through a write set, the run without the child through r3_slot).
#    Re-fork (modes 8, 9; docs/engine/r3_bound.md): after a stop and
#    r3_rings_reset, a second forked process forks the workers
#    (r3_fork_workers) and they root both blocks again to the same root;
#    canary 9 (their r3 map made read-only, so they die) must fail
#    without hanging.
#  - write-set ranges (WS 1..3, docs/engine/r3.md "Write-set ranges"): the
#    same operations with every slot write in an attached write set posted
#    as WSR records (short ranges, ranges mixed with SLOT records, one
#    range a block applied in pieces between hash-ahead passes), inline and
#    at 1, 4 and 16 workers: every root, storage-root and bucket record
#    equals the model's, so the r3_slot runs' too, and each block's ranges
#    are done (r3_ws_done) once its root is; entries of other kinds mixed
#    into the ranges are skipped, each worker's count (r3_wstat 16) equal
#    to the driver's; about half the slot entries carry their trie nibble
#    in word 0 (bits 40..44) over a kid of random low nibble, the rest
#    none (routed by kid & 15); canary 15 (a worker drops its last entry of
#    each range) must fail, and WS 4 (one carried nibble wrong) must stop
#    with R3Err.Ws.
# Usage: sh tests/store/r3_dst.sh [SEEDS] [BLOCKS]
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
SEEDS=${1:-12}
BLOCKS=${2:-20}
T=${TMPDIR:-/tmp}/tl-store-r3.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
C="src-tl/rt.tl src-tl/lib/layout.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/jit_map.tl src-tl/crypto/x86_jit.tl src-tl/crypto/keccak_jit.tl src-tl/x86dec.tl src-tl/crypto/jit_bound.tl src-tl/rlp.tl $S/mpt.tl $S/pages.tl"
# shellcheck disable=SC2086
"$TLC" build0 $C $S/mpt_mem.tl $S/r3_sys.tl $S/r3.tl $S/drivers/r3_dst.tl -o "$T/dst" >/dev/null || { echo "r3 build (dst) FAILED"; exit 1; }
# shellcheck disable=SC2086
"$TLC" build0 $C $S/r3_sys.tl $S/r3.tl $S/r3_nostore.tl $S/drivers/r3_lines.tl -o "$T/lines" >/dev/null || { echo "r3 build (lines) FAILED"; exit 1; }
# shellcheck disable=SC2086
"$TLC" build0 $(sed 's|^|src-tl/|' src-tl/tests/r3_fork.files) -o "$T/fork" >/dev/null || { echo "r3 build (fork) FAILED"; exit 1; }

"$TLC" build0 src-tl/rt.tl src-tl/exec/span.tl src-tl/lib/json.tl $S/drivers/genesis_vec.tl -o "$T/gv" >/dev/null || { echo "r3 build (genesis_vec) FAILED"; exit 1; }
# shellcheck disable=SC2086
"$TLC" build0 $C $S/r3_sys.tl $S/r3.tl $S/r3_nostore.tl $S/drivers/r3_bmj_dst.tl -o "$T/bmj" >/dev/null || { echo "r3 build (bmj) FAILED"; exit 1; }
fail=0
runs=0
s=1
while [ $s -le "$SEEDS" ]; do
    for r in 0 1 2 3 4 5 8 16; do
        f=$(( (s + r) % 3 * 5 ))
        lv=$(( (s + r) % 3 ))
        lag=$(( (s + r / 2) % 2 ))
        set -- 0 2 5
        shift $(( (s * 2 + r) % 3 ))
        ahk=$1
        bkd=$(( (s + r) % 4 ))
        out=$(timeout 300 "$T/dst" $s "$BLOCKS" $r $f 0 1500 $lv $lag 0 $ahk $bkd 2>&1); rc=$?
        runs=$((runs + 1))
        case "$out" in *" bad=0 "*" bkbad=0 bkmiss=0"*) [ $rc -eq 0 ] || { echo "r3 FAIL rc=$rc seed=$s R=$r: $out"; fail=1; } ;; *) echo "r3 FAIL rc=$rc seed=$s R=$r flush=$f leaves=$lv lag=$lag ahk=$ahk bkd=$bkd: $out"; fail=1 ;; esac
    done
    s=$((s + 1))
done
# the warm-up (store/r3.tl r3_warm): 8 owners revealed and hashed in the
# workers' idle time while the blocks run, every root still the model's
for s in 1 2 3; do
    for r in 1 4 16; do
        out=$(timeout 300 "$T/dst" $s "$BLOCKS" $r 5 0 1500 $(( s % 3 )) 0 0 5 2 1 2>&1); rc=$?
        runs=$((runs + 1))
        case "$out" in *" bad=0 "*" bkbad=0 bkmiss=0"*) [ $rc -eq 0 ] || { echo "r3 FAIL warm rc=$rc seed=$s R=$r: $out"; fail=1; } ;; *) echo "r3 FAIL warm rc=$rc seed=$s R=$r: $out"; fail=1 ;; esac
    done
done
for a in "101 3 4 0" "102 3 0 0" "103 3 8 50000"; do
    set -- $a
    out=$(timeout 300 "$T/dst" $1 $2 $3 $4 0 100000 1 1 2>&1); rc=$?
    runs=$((runs + 1))
    case "$out" in *" bad=0 "*) [ $rc -eq 0 ] || { echo "r3 FAIL big rc=$rc: $out"; fail=1; } ;; *) echo "r3 FAIL big rc=$rc ($a): $out"; fail=1 ;; esac
done
# write-set ranges: WS 1 (short ranges), 2 (mixed with SLOT records),
# 3 (long ranges, applied in pieces)
nws=0
for s in 1 2 3 4; do
    for r in 0 1 4 16; do
        f=$(( (s + r) % 3 * 5 ))
        lag=$(( (s + r / 2) % 2 ))
        ws=$(( (s + r) % 3 + 1 ))
        out=$(timeout 300 "$T/dst" $s "$BLOCKS" $r $f 0 1500 $(( (s + r) % 3 )) $lag 0 2 $(( (s + r) % 4 )) 0 $ws 2>&1); rc=$?
        runs=$((runs + 1)); nws=$((nws + 1))
        case "$out" in *" bad=0 "*" bkbad=0 bkmiss=0 wsr="*" wsbad=0"*) [ $rc -eq 0 ] || { echo "r3 FAIL ws rc=$rc seed=$s R=$r: $out"; fail=1; } ;; *) echo "r3 FAIL ws rc=$rc seed=$s R=$r ws=$ws flush=$f lag=$lag: $out"; fail=1 ;; esac
    done
done
for r in 0 4 16; do
    out=$(timeout 300 "$T/dst" 106 3 $r 7 0 100000 1 0 15 5 0 0 3 2>&1); rc=$?
    runs=$((runs + 1)); nws=$((nws + 1))
    case "$out" in *" bad=0 "*" wsbad=0"*) [ $rc -eq 0 ] || { echo "r3 FAIL ws big rc=$rc R=$r: $out"; fail=1; } ;; *) echo "r3 FAIL ws big rc=$rc R=$r: $out"; fail=1 ;; esac
done
for r in 0 4; do
    timeout 120 "$T/dst" 1 12 $r 3 15 800 1 0 0 2 0 0 3 >/dev/null 2>&1; rc=$?
    if [ $rc -eq 0 ]; then echo "r3 FAIL canary 15 at R=$r was not caught"; fail=1; fi
done
# WS 4: a wrong carried nibble stops with R3Err.Ws (r3_root returns 14: the
# driver exits 3 and prints the error in place of w0_hashes)
for r in 0 4 16; do
    out=$(timeout 120 "$T/dst" 2 12 $r 3 0 800 1 0 0 2 0 0 4 2>&1); rc=$?
    case "$out" in *" w0_hashes=14 "*) [ $rc -eq 3 ] || { echo "r3 FAIL WS 4 rc=$rc R=$r: $out"; fail=1; } ;; *) echo "r3 FAIL WS 4 (wrong carried nibble) not R3Err.Ws rc=$rc R=$r: $out"; fail=1 ;; esac
done
# 12-14: v2 bucket records (BKD 2): none made, counts that never change,
# each area's first record dropped
for c in 12 13 14; do
    for r in 0 4; do
        timeout 120 "$T/dst" 1 12 $r 0 $c 800 1 0 0 2 2 >/dev/null 2>&1; rc=$?
        if [ $rc -eq 0 ]; then echo "r3 FAIL canary $c at R=$r was not caught"; fail=1; fi
    done
done
for c in 1 2 3 8; do
    for r in 0 4; do
        # canary 8 (the close skips its walk of the hot leaves) needs
        # hash-ahead passes between a hot leaf's writes: FLUSH 3
        f=0
        [ $c -eq 8 ] && f=3
        timeout 120 "$T/dst" 1 12 $r $f $c 400 1 0 >/dev/null 2>&1; rc=$?
        if [ $rc -eq 0 ]; then echo "r3 FAIL canary $c at R=$r was not caught"; fail=1; fi
    done
done
# 20: a lazy child made a stub with the walk's nibble at its last depth (a
# collapse next to it then extends the wrong path; summaries only, LEAVES
# 0, so reveals make lazy children); 21: a repack of a branch's packed
# references drops the ones it should move to their new slots
for c in 20 21; do
    for r in 0 4; do
        timeout 120 "$T/dst" 1 12 $r 0 $c 400 0 0 >/dev/null 2>&1; rc=$?
        if [ $rc -eq 0 ]; then echo "r3 FAIL canary $c at R=$r was not caught"; fail=1; fi
    done
done
# churn: writes, new slots and deletes only (MASK 19), freed leaf units
# made again at once
for s in 1 2 3; do
    for r in 1 4; do
        for f in 0 3; do
            out=$(timeout 300 "$T/dst" $s 30 $r $f 0 3000 1 0 19 2>&1); rc=$?
            runs=$((runs + 1))
            case "$out" in *" bad=0 "*) [ $rc -eq 0 ] || { echo "r3 FAIL churn rc=$rc seed=$s R=$r flush=$f: $out"; fail=1; } ;; *) echo "r3 FAIL churn rc=$rc seed=$s R=$r flush=$f: $out"; fail=1 ;; esac
        done
    done
done
# the generated branch encoder against the loop; canaries 15 and 16
for s in 1 2 3; do
    out=$(timeout 120 "$T/bmj" $s 20000 0 2>&1); rc=$?
    case "$out" in *" bad=0 "*" lbad=0 bbad=0"*) [ $rc -eq 0 ] || { echo "r3 FAIL bmj rc=$rc seed=$s: $out"; fail=1; } ;; *) echo "r3 FAIL bmj rc=$rc seed=$s: $out"; fail=1 ;; esac
done
for c in 15 16 17 18 19; do
    timeout 120 "$T/bmj" 1 20000 $c >/dev/null 2>&1; rc=$?
    if [ $rc -eq 0 ]; then echo "r3 FAIL canary $c (bmj) was not caught"; fail=1; fi
done
nfork=0
for r in 0 1 4 16; do
    for m in 0 1 2 3 4 5 6 7; do
        out=$(timeout 120 "$T/fork" $r $m 2>&1); rc=$?
        nfork=$((nfork + 1))
        case "$out" in *" ok=1"*) [ $rc -eq 0 ] || { echo "r3 FAIL fork R=$r mode=$m rc=$rc: $out"; fail=1; } ;; *) echo "r3 FAIL fork R=$r mode=$m rc=$rc: $out"; fail=1 ;; esac
    done
done
# a hot leaf written again exactly 256 and 512 closes later, when its 8-bit
# close number has come round (store/drivers/r3_fork.tl mode 10): the root a fresh
# engine makes of the final state, inline and at 1 and 4 workers; canary 22
# (the count goes on from the close number alone) must fail
for r in 0 1 4; do
    for g in 255 256 512; do
        out=$(timeout 120 "$T/fork" $r 10 $g 2>&1); rc=$?
        nfork=$((nfork + 1))
        case "$out" in *" same=1"*) [ $rc -eq 0 ] || { echo "r3 FAIL wrap R=$r gap=$g rc=$rc: $out"; fail=1; } ;; *) echo "r3 FAIL wrap R=$r gap=$g rc=$rc: $out"; fail=1 ;; esac
    done
done
timeout 120 "$T/fork" 1 10 256 22 > /dev/null 2>&1; rc=$?
if [ $rc -eq 0 ] || [ $rc -eq 124 ]; then echo "r3 FAIL canary 22 (wrap) was not caught"; fail=1; fi
# close bn's exports read across close bn + 2 (store/drivers/r3_fork.tl mode
# 11): a forked reader keeps reading block bn's storage-root and bucket
# records while bn + 1 and bn + 2 close; each read gives bn's record, finds
# them gone or halts (the area's tag changed during the read, R3_HALT + 58),
# never another block's record; canary 23 (the areas rewritten under the
# old tag) must give a bad read
for r in 1 2 4; do
    out=$(timeout 120 "$T/fork" $r 11 2>&1); rc=$?
    nfork=$((nfork + 1))
    case "$out" in *" bad=0"*) [ $rc -eq 0 ] || { echo "r3 FAIL window R=$r rc=$rc: $out"; fail=1; } ;; *) echo "r3 FAIL window R=$r rc=$rc: $out"; fail=1 ;; esac
done
out=$(timeout 120 "$T/fork" 2 11 23 2>&1); rc=$?
case "$out" in *" bad=0"*) echo "r3 FAIL canary 23 (export window) was not caught: $out"; fail=1 ;; esac
# the same wrap in the DST (WRAP 1): groups of slot and account leaves hot
# in one close and written again 255, 256, 257, 511 and 512 closes later,
# random operations around them, 640 blocks, every root against the
# model's from scratch: inline and at 1, 4 and 16 workers, hashing at the
# close or every 3 writes (hash-ahead), roots read at once or one block
# behind, some with bucket records (BKD) and write sets (WS 2); canary 22
# (the count goes on from the close number alone) must fail, from close
# 259 (the first group written again 256 closes after its hot close)
nwrap=0
for s in 1 2; do
    for r in 0 1 4 16; do
        for f in 0 3; do
            lag=$(( (s + r + f) % 2 ))
            bkd=$(( (s + r) % 3 ))
            ws=0
            [ $s -eq 2 ] && [ $f -eq 3 ] && ws=2
            out=$(timeout 300 "$T/dst" $s 640 $r $f 0 30 $(( (s + r) % 3 )) $lag 0 $(( 2 + f )) $bkd 0 $ws 1 2>&1); rc=$?
            runs=$((runs + 1)); nwrap=$((nwrap + 1))
            case "$out" in *" bad=0 "*" bkbad=0 bkmiss=0"*" wgap=16"*) [ $rc -eq 0 ] || { echo "r3 FAIL wrap DST rc=$rc seed=$s R=$r flush=$f: $out"; fail=1; } ;; *) echo "r3 FAIL wrap DST rc=$rc seed=$s R=$r flush=$f lag=$lag bkd=$bkd ws=$ws: $out"; fail=1 ;; esac
        done
    done
done
for a in "0 0" "1 0" "4 3" "16 3"; do
    set -- $a
    out=$(timeout 300 "$T/dst" 1 640 $1 $2 22 30 1 0 0 5 0 0 0 1 2>&1); rc=$?
    case "$out" in *" first_bad=259 "*) [ $rc -eq 1 ] || { echo "r3 FAIL canary 22 (wrap DST) R=$1 flush=$2 rc=$rc: $out"; fail=1; } ;; *) echo "r3 FAIL canary 22 (wrap DST) R=$1 flush=$2 was not caught at close 259 (rc=$rc): $out"; fail=1 ;; esac
done
# long runs with restarts and a hot set (RESTART, HOT): 2000 closes, r3
# stopped and started again every 97 or 250 blocks over a base frozen afresh
# from the model (the workers re-reveal what they held), 60-80% of picks
# from 8 hot accounts and 256 hot entries, every root against the model's,
# at 1, 4 and 16 workers, hashing at the close or every 64 writes, some with
# bucket records and one with WRAP's hot leaves; canary 90 (a restart keeps
# the old base, as eviction over a view pinned at the fork would) must fail
nlong=0
for a in "1 1 64 0 0 97 60" "2 4 0 2 0 250 80" "3 16 64 0 1 97 50" "4 4 64 1 0 97 70"; do
    set -- $a
    out=$(timeout 600 "$T/dst" $1 2000 $2 $3 0 40 1 0 0 5 $4 0 0 $5 $6 $7 2>&1); rc=$?
    runs=$((runs + 1)); nlong=$((nlong + 1))
    case "$out" in *" bad=0 "*" bkbad=0 bkmiss=0"*" restarts="*) [ $rc -eq 0 ] || { echo "r3 FAIL long DST rc=$rc ($a): $out"; fail=1; } ;; *) echo "r3 FAIL long DST rc=$rc ($a): $out"; fail=1 ;; esac
done
for r in 1 4; do
    timeout 300 "$T/dst" 1 400 $r 64 90 40 1 0 0 5 0 0 0 0 97 60 >/dev/null 2>&1; rc=$?
    if [ $rc -eq 0 ]; then echo "r3 FAIL canary 90 (restart over the old base) at R=$r was not caught"; fail=1; fi
done
# eviction (EVICT; store/r3.tl r3_evict): every P blocks the base frozen
# afresh into one of two shared slots and r3 told to evict the storage
# tries untouched since the previous point's close, its slot as the view
# (so the view lags the newest close by P blocks), at 1, 4 and 16 workers,
# with bucket records, a hot set, churn and WRAP's hot leaves, up to 2000
# closes; canaries 91 (the workers keep their view) and 24 (eviction ignores
# the close) must fail
nev=0
for a in "1 300 1 0 0 300 1 0 0 5 0 0 0 0 0 0 5 1" "2 300 4 64 0 300 2 0 0 5 2 0 0 0 0 60 4 1" "3 300 16 0 0 300 0 0 0 2 1 0 0 0 0 0 5 2" "4 2000 4 64 0 40 1 0 0 5 0 0 0 0 0 60 7 2" "5 640 4 3 0 30 1 0 0 5 1 0 0 1 0 0 5 1" "6 1000 16 0 0 300 0 0 0 2 2 0 0 0 0 0 9 3" "7 1500 1 64 0 100 2 0 19 5 0 0 0 0 0 70 4 1"; do
    out=$(timeout 600 "$T/dst" $a 2>&1); rc=$?
    runs=$((runs + 1)); nev=$((nev + 1))
    case "$out" in *" bad=0 "*" bkbad=0 bkmiss=0"*" evicted="[1-9]*) [ $rc -eq 0 ] || { echo "r3 FAIL evict DST rc=$rc ($a): $out"; fail=1; } ;; *) echo "r3 FAIL evict DST rc=$rc ($a): $out"; fail=1 ;; esac
done
for c in 91 24; do
    for r in 1 4; do
        timeout 300 "$T/dst" 1 200 $r 0 $c 300 1 0 0 5 0 0 0 0 0 0 5 1 >/dev/null 2>&1; rc=$?
        if [ $rc -eq 0 ]; then echo "r3 FAIL canary $c (eviction) at R=$r was not caught"; fail=1; fi
    done
done
# workers forked by another process (mode 8), and its canary (mode 9: the
# workers' r3 map read-only, so they die; the parent must fail, not hang)
for r in 1 4 16; do
    out=$(timeout 120 "$T/fork" $r 8 2>&1); rc=$?
    nfork=$((nfork + 1))
    case "$out" in *" ok=1"*) [ $rc -eq 0 ] || { echo "r3 FAIL refork R=$r rc=$rc: $out"; fail=1; } ;; *) echo "r3 FAIL refork R=$r rc=$rc: $out"; fail=1 ;; esac
    timeout 120 "$T/fork" $r 9 >/dev/null 2>&1; rc=$?
    if [ $rc -eq 0 ] || [ $rc -eq 124 ]; then echo "r3 FAIL canary refork-ro R=$r (rc=$rc) was not caught"; fail=1; fi
done
while read -r name root; do
    [ -f tests/store/vectors/$name.json ] || continue
    "$T/gv" - < tests/store/vectors/$name.json > "$T/$name.lines" || { echo "r3 FAIL genesis $name: convert"; fail=1; continue; }
    for r in 0 4; do
        out=$("$T/lines" "$root" $r < "$T/$name.lines"); rc=$?
        [ $rc -eq 0 ] || { echo "r3 FAIL genesis $name R=$r: $out (want $root)"; fail=1; }
    done
done < tests/store/vectors/state_roots.txt
[ $fail -eq 0 ] && echo "r3_dst: ok ($runs DST runs ($nws through write-set ranges, $nwrap of 640 blocks with leaves written again 255..512 closes after a hot close, $nlong of 2000 blocks with restarts and a hot set, $nev with evictions), 33 canaries caught (22: the close number wraps, in r3_fork and the DST; 23: a close's exports rewritten under the old tag), branch, leaf and batch encoders vs their loops, genesis roots, $nfork forked-child runs)" || echo "r3_dst: FAILED"
exit $fail
