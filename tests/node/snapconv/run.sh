#!/bin/sh
# State dump to snapshot (drivers/node_snapconv.tl) over the pinned
# presto_genesis vector, no network: the genesis alloc as "a" / S lines and
# block 0's R line make a TLSNAP02 snapshot of block 0 whose state root
# matches block 0's; the follower resumes from it ("U") and imports blocks
# 1..39 (tests/node/vectors/presto_1_39.rlp, "Y") all ok. The same state
# as tempo's storage v2 datadir holds it (tempo init --chain mainnet):
# HashedAccounts, HashedStorages and Bytecodes as "tempo db list --json"
# prints them (*.json.gz, through scripts/node-replay/state-lines.sh -j)
# and the account / storage changeset static files with their row offsets
# (sf/: the preimages) make a snapshot the follower resumes from as well
# (accounts in hashed order, so not byte for byte the same); without the storage
# changesets a hashed slot has no preimage (exit 14). Canaries: a
# flipped balance byte (root_ok=bad, exit 9, nothing written), a slot of an
# account never given (exit 7), an account slab too small (M, exit 8) and W
# before R (exit 12).
# usage: tests/node/snapconv/run.sh <tlc>   (from the repository root)
# Exits 1 on any failure.
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$OUT/nf" > /dev/null
STATE_FILES=full DRIVER=src-tl/drivers/node_snapconv.tl sh scripts/node-follow/build.sh "$TLC" "$OUT/sc" > /dev/null
gzip -dc tests/node/vectors/presto_genesis.txt.gz > "$OUT/g.txt"
fail=0; n=0
ok() { n=$((n + 1)); if [ "$1" = 1 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi; }
# the state of block 0: its alloc (A lines become "a", S lines as they are)
# and its R line
awk '/^B 1 /{exit} /^A /{sub(/^A /, "a "); print} /^S / || /^R /{print}' "$OUT/g.txt" > "$OUT/state.txt"
run() { if "$OUT/sc" < "$1" > "$2" 2>&1; then echo 0; else echo $?; fi; }
{ echo "C 4217"; cat "$OUT/state.txt"; echo "W $OUT/g0.snap"; } > "$OUT/a.in"
st=$(run "$OUT/a.in" "$OUT/a.log")
cat "$OUT/a.log" | sed "s|$OUT/||"
ok "$( [ "$st" = 0 ] && grep -q '^snapconv 0 accounts=14 slots=42 .* root_ok=ok$' "$OUT/a.log" && grep -q '^snapshot 0 ' "$OUT/a.log" && [ -s "$OUT/g0.snap" ] && echo 1)" "genesis alloc to a snapshot of block 0, root matches"
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "U $OUT/g0.snap"; echo "Y $PWD/tests/node/vectors/presto_1_39.rlp"; } | "$OUT/nf" > "$OUT/b.log" 2>&1 || true
grep '^snapshot_load\|^summary' "$OUT/b.log" | cut -c1-160
ok "$(grep -q '^snapshot_load 0 .*snapshot_root=ok$' "$OUT/b.log" && grep -q '^summary .* all_ok=39 ' "$OUT/b.log" && echo 1)" "follower resumes from it: blocks 1..39 all ok"
# hashed state and the changeset preimages, as from a tempo datadir
V=tests/node/snapconv
for t in accounts storages codes; do gzip -dc "$V/$t.json.gz" | sh scripts/node-replay/state-lines.sh -j "$t"; done > "$OUT/hashed.txt"
{ echo "C 4217"; grep '^R ' "$OUT/state.txt"; echo "X $V/sf/static_file_account-change-sets_0_499999"; echo "Z $V/sf/static_file_storage-change-sets_0_499999"; cat "$OUT/hashed.txt"; echo "W $OUT/h.snap"; } > "$OUT/h.in"
st=$(run "$OUT/h.in" "$OUT/h.log")
sed "s|$OUT/||" "$OUT/h.log"
ok "$( [ "$st" = 0 ] && grep -q '^preimages files=2 rows=61 distinct=54$' "$OUT/h.log" && grep -q '^snapconv 0 accounts=14 slots=42 codes=5 .* root_ok=ok$' "$OUT/h.log" && echo 1)" "hashed state + changeset preimages: block 0's root"
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "U $OUT/h.snap"; echo "Y $PWD/tests/node/vectors/presto_1_39.rlp"; } | "$OUT/nf" > "$OUT/hb.log" 2>&1 || true
ok "$(grep -q '^snapshot_load 0 .*snapshot_root=ok$' "$OUT/hb.log" && grep -q '^summary .* all_ok=39 ' "$OUT/hb.log" && echo 1)" "follower resumes from that one too: blocks 1..39 all ok"
grep -v '^Z ' "$OUT/h.in" > "$OUT/i.in"
ok "$( [ "$(run "$OUT/i.in" "$OUT/i.log")" = 14 ] && grep -q '^no_preimage root=0x' "$OUT/i.log" && echo 1)" "no storage changesets: a slot without preimage, exit 14"
# the same tables read straight from tempo's MDBX file ("T", the file cut
# after its last used page): byte for byte the snapshot of the text lines,
# in one process and with two workers
M=tests/node/snapconv/mdbx
gzip -dc "$M/genesis.dat.gz" > "$OUT/g.dat"
for w in 1 2; do
  { echo "C 4217"; grep '^R ' "$OUT/state.txt"; echo "T $OUT/g.dat $w"; grep '^[XZ] ' "$OUT/h.in"; echo "W $OUT/t$w.snap"; } > "$OUT/t$w.in"
  st=$(run "$OUT/t$w.in" "$OUT/t$w.log")
  ok "$( [ "$st" = 0 ] && grep -q '^mdbx accounts=14 slots=42 codes=5 keys=50 ' "$OUT/t$w.log" && grep -q 'root_ok=ok$' "$OUT/t$w.log" && cmp -s "$OUT/h.snap" "$OUT/t$w.snap" && echo 1)" "MDBX direct ($w worker(s)): the same snapshot bytes as the text lines"
done
# a state with branch pages, nested duplicate trees, sub-pages and code on
# overflow pages (a genesis of 314 accounts, 1,483 slots, 8 codes): text
# lines ("tempo db list --json" through state-lines.sh -j) against T
gzip -dc "$M/mdbx.dat.gz" > "$OUT/m.dat"
R0=83408974323f63ab969b23f0fe1dba30d7ee5dc5c524a975bae38187eaa2c7f6
R2=2cd85fd0f2b9c9a55c6ab6a311aa5d4563e073ba759728f31c8b19dd110c9b3c
grep '^R ' "$OUT/state.txt" | sed "s/$R0/$R2/" > "$OUT/r2.txt"
XZ="X $M/sf/static_file_account-change-sets_0_499999
Z $M/sf/static_file_storage-change-sets_0_499999"
{ echo "C 4217"; cat "$OUT/r2.txt"; echo "$XZ"; gzip -dc "$M/hashed.txt.gz"; echo "W $OUT/m0.snap"; } > "$OUT/m0.in"
{ echo "C 4217"; cat "$OUT/r2.txt"; echo "T $OUT/m.dat 2"; echo "$XZ"; echo "W $OUT/m2.snap"; } > "$OUT/m2.in"
s0=$(run "$OUT/m0.in" "$OUT/m0.log"); s2=$(run "$OUT/m2.in" "$OUT/m2.log")
grep '^mdbx\|^preimages\|^snapconv' "$OUT/m2.log" | cut -c1-120
ok "$( [ "$s0" = 0 ] && [ "$s2" = 0 ] && grep -q '^snapconv 0 accounts=314 slots=1483 codes=8 .* root_ok=ok$' "$OUT/m2.log" && cmp -s "$OUT/m0.snap" "$OUT/m2.snap" && echo 1)" "MDBX direct, nested trees and large values: the same bytes as the text lines, root ok"
{ echo "C 4217"; cat "$OUT/r2.txt"; echo "T $OUT/m.dat 2"; echo "$XZ" | grep '^X'; echo "W $OUT/m3.snap"; } > "$OUT/m3.in"
ok "$( [ "$(run "$OUT/m3.in" "$OUT/m3.log")" = 14 ] && grep -q '^no_preimage root=0x' "$OUT/m3.log" && [ ! -e "$OUT/m3.snap" ] && echo 1)" "MDBX direct without storage changesets: exit 14"
head -c 122880 "$OUT/m.dat" > "$OUT/cut.dat"
{ echo "C 4217"; cat "$OUT/r2.txt"; echo "T $OUT/cut.dat 1"; echo "W $OUT/m4.snap"; } > "$OUT/m4.in"
ok "$( [ "$(run "$OUT/m4.in" "$OUT/m4.log")" = 15 ] && echo 1)" "MDBX file cut short: exit 15"
# canaries
{ echo "C 4217"; awk 'BEGIN { d = 0 } /^a / && d == 0 { $3 = "1" substr($3, 2); d = 1 } { print }' "$OUT/state.txt"; echo "W $OUT/c.snap"; } > "$OUT/c.in"
st=$(run "$OUT/c.in" "$OUT/c.log")
ok "$( [ "$st" = 9 ] && grep -q 'root_ok=bad$' "$OUT/c.log" && [ ! -e "$OUT/c.snap" ] && echo 1)" "flipped balance: root_ok=bad, exit 9, no file"
{ echo "C 4217"; grep '^R ' "$OUT/state.txt"; echo "S 0x00000000000000000000000000000000000000ff 0000000000000000000000000000000000000000000000000000000000000001 0000000000000000000000000000000000000000000000000000000000000001"; echo "W $OUT/d.snap"; } > "$OUT/d.in"
ok "$( [ "$(run "$OUT/d.in" "$OUT/d.log")" = 7 ] && echo 1)" "slot of an unknown account: exit 7"
{ echo "C 4217"; echo "M 4 0 0 0"; cat "$OUT/state.txt"; echo "W $OUT/e.snap"; } > "$OUT/e.in"
ok "$( [ "$(run "$OUT/e.in" "$OUT/e.log")" = 8 ] && echo 1)" "account slab too small: exit 8"
{ echo "C 4217"; grep '^a ' "$OUT/state.txt"; echo "W $OUT/f.snap"; } > "$OUT/f.in"
ok "$( [ "$(run "$OUT/f.in" "$OUT/f.log")" = 12 ] && echo 1)" "W before R: exit 12"
[ "$fail" = 0 ] || exit 1
echo "snapconv: $n checks ok"
