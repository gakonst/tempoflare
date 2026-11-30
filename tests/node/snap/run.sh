#!/bin/sh
# Follower snapshots (src-tl/node/snap.tl, drivers/node_follow.tl P / U
# lines) over the pinned presto_genesis vector (blocks 0..39), no network.
# usage: tests/node/snap/run.sh <tlc>   (from the repository root)
#  1. blocks 0..20 with "P 0" (a snapshot at EOF: block 20); resume from it
#     ("U") for 21..39; the full run 0..39. Both runs all ok, and the
#     resumed run's end snapshot has the full run's state root.
#  2. A snapshot written every 7 blocks (7, 14 and 20 at EOF).
#  3. Stop: block 30 with a flipped state root byte (replay mode stops on
#     it; it commits nothing) leaves a snapshot of block 29; resuming from
#     it with the real block 30 imports 30..39 all ok.
#  4. Canaries: a flipped byte in an account's balance, its config
#     commitment (zero in this chain: a flip makes one), a slot value and a
#     code byte each make the load fail (snapshot_root=bad, exit 9); a
#     truncated file too.
#  5. Deferred state roots ("Q 100 1 10": the root checked only at blocks
#     10, 20, 30 and at EOF): 0..39 all ok with state_ok counting only the
#     checked blocks and an EOF "deferred_root 39 ok", the end snapshot root
#     the full run's; a flipped root on deferred block 25 is not checked
#     (state=na; the block fails on its hash), on block 30 stops there
#     (state=bad, exit 7), on the last block 39 (its B line dropped, so no
#     hash to fail) reads "deferred_root 39 bad", writes no end snapshot,
#     leaves block 39 out of all_ok (39 of 40) and exits 44, with the stop
#     on or off ("Q 100 0 10"); main counted it all ok and exited 0.
#  6. "Y <file>": blocks 1..39 from tests/node/vectors/presto_1_39.rlp (their
#     RLPs back to back, what tempo import reads) give the same lines as the
#     R lines alone; a truncated file and a missing one exit 42.
#  7. Chunks (scripts/node-replay/bench-par.sh): "P 13 <path> 1" over the
#     file keeps snapshots 13, 26 and 39, each with its yoff=; blocks
#     1..13 from the genesis ("Y <file> 0 13"), 14..26 and 27..39 from
#     snapshots 13 and 26 ("Y <file> <yoff> 13") are all ok and end on the
#     full run's roots; a count past the end of the file exits 42.
#  8. Forked chunks over mainnet blocks 3841..4260 from the snapshot of
#     3840 (tests/node/vectors/mainnet_3840.snap.gz, mainnet_3841_4260.rlp.gz):
#     "P 5 <path> 2" writes a delta (what changed since the load) every 5
#     blocks, the last with the full run's root; one load forks three
#     chunks ("X" lines), 3981..4255 and 4256..4260 after applying deltas
#     3980 and 4255 (the latter with the contract created in 4251..4255;
#     snapshot_root=ok), all ok; a flipped balance byte in a delta fails
#     its chunk (exit 9) and the parent (exit 44).
#  9. The load's tries built in forked workers ("U <path> <workers>
#     [split]"): the same states and roots.
# 10. Pipelined verification ("O <every> <prefix> [jobs]"): verifiers
#     forked every <every> blocks check every block once.
# 11. Asynchronous state roots ("D [canary]", store/trie_async.tl): a
#     verifier forked after the load checks every block's root from the
#     records each block wrote while the executor runs ahead; "D <canary>
#     <workers> [<members>]" splits each root between that many processes
#     (with the storage tries whose root has 2+ members split too).
# 12. Senders recovered across blocks in re-executed workers ("Y <file> 0 0 2",
#     and "0 0 3 5": three workers at most 5 blocks ahead): 3841..4260 all
#     ok with the same summary counts as "Y <file> 0 0 0" and every tx's
#     sender from a worker (ysenders ... fallback=0 ... exec=<workers>);
#     TL_YSFORK=1 (plain forked workers, exec=0) the same.
# 13. A growing Y file ("Y <file> 0 420 2 0 20": tail mode): the file starts
#     with a third of 3841..4260 and the rest is appended in pieces that cut
#     blocks in two while it imports; the same summary counts as the whole
#     file, every sender from a worker; a file that stops growing short of
#     its count ends after the tail (exit 42, "Y <file> 0 421 0 0 1").
# 14. Memory images ("I <path>", node/snap.tl): the state after a load and
#     after blocks written as images; a U of one, read or mapped ("U <img>
#     1 1"), imports the blocks after it all ok with the same roots; an
#     image of another layout or with another header root is refused.
# Exits 1 on any failure.
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$OUT/nf" > /dev/null
gzip -dc tests/node/vectors/presto_genesis.txt.gz > "$OUT/g.txt"
fail=0
ok() { if [ "$1" = 1 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi; }
# 1: snapshot at 20, resume 21..39, and the full run
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "P 7 $OUT/a.snap"; awk '/^B 21 /{exit} {print}' "$OUT/g.txt"; } | "$OUT/nf" > "$OUT/a.log"
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "P 0 $OUT/b.snap"; echo "U $OUT/a.snap"; awk '/^B 21 /{p=1} p' "$OUT/g.txt"; } | "$OUT/nf" > "$OUT/b.log"
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "P 0 $OUT/f.snap"; tail -n +2 "$OUT/g.txt"; } | "$OUT/nf" > "$OUT/f.log"
grep -v '^summary' "$OUT/a.log" "$OUT/b.log" "$OUT/f.log" | sed "s|$OUT/||" | cut -c1-200
root() { sed -n "s/^snapshot $2 .* root=\(0x[0-9a-f]*\).*/\1/p" "$1"; }
allok() { tail -1 "$1" | awk -v n="$2" '{ for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] } } END { exit !(v["blocks"] == n && v["all_ok"] == n) }'; }
allok "$OUT/a.log" 21 && ok 1 "blocks 0..20 all ok" || ok 0 "blocks 0..20 all ok"
allok "$OUT/b.log" 19 && ok 1 "resumed 21..39 all ok" || ok 0 "resumed 21..39 all ok"
allok "$OUT/f.log" 40 && ok 1 "full 0..39 all ok" || ok 0 "full 0..39 all ok"
grep -q '^snapshot_load 20 .* snapshot_root=ok' "$OUT/b.log" && ok 1 "snapshot 20 loads, root ok" || ok 0 "snapshot 20 loads, root ok"
RB=$(root "$OUT/b.log" 39); RF=$(root "$OUT/f.log" 39)
[ -n "$RB" ] && [ "$RB" = "$RF" ] && ok 1 "resumed and full end roots equal ($RF)" || ok 0 "resumed and full end roots equal ($RB / $RF)"
# 2: periodic
[ "$(grep -c '^snapshot \(7\|14\|20\) ' "$OUT/a.log")" = 3 ] && ok 1 "snapshots at 7, 14, 20" || ok 0 "snapshots at 7, 14, 20"
# 3: stop snapshot (the inner header is "f90260": parent, ommers hash,
#    beneficiary, then the state root)
awk '/^B 30 /{b=1} b && /^R / { i = index($0, "f90260a0"); p = i + 182; c = substr($0, p, 1); $0 = substr($0, 1, p - 1) ((c == "0") ? "1" : "0") substr($0, p + 1); b = 0 } { print }' "$OUT/g.txt" > "$OUT/gbad.txt"
if { head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "P 1000 $OUT/s.snap"; tail -n +2 "$OUT/gbad.txt"; } | "$OUT/nf" > "$OUT/s.log"; then st=0; else st=$?; fi
[ "$st" = 7 ] && grep -q '^blk 30 .*state=bad' "$OUT/s.log" && grep -q '^snapshot 29 ' "$OUT/s.log" && ok 1 "stop at bad block 30 leaves snapshot 29" || ok 0 "stop at bad block 30 leaves snapshot 29 (exit $st)"
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "U $OUT/s.snap"; awk '/^B 30 /{p=1} p' "$OUT/g.txt"; } | "$OUT/nf" > "$OUT/s2.log" || true
allok "$OUT/s2.log" 10 && ok 1 "resumed from 29: 30..39 all ok" || ok 0 "resumed from 29: 30..39 all ok"
# 4: canaries (offsets: header 1096; first account: balance at +40, config
#    commitment at +104, its first slot's value at +144+32; the trailer is
#    16 bytes, the last code byte padding aside)
flip() {
  cp "$OUT/a.snap" "$OUT/c.snap"
  b=$(od -An -tu1 -j"$1" -N1 "$OUT/c.snap" | tr -d ' ')
  printf "$(printf '\\%03o' $(( (b + 1) % 256 )))" | dd of="$OUT/c.snap" bs=1 seek="$1" conv=notrunc 2> /dev/null
}
canary() {
  if { head -1 "$OUT/g.txt"; echo "U $OUT/c.snap"; awk '/^B 21 /{p=1} p' "$OUT/g.txt"; } | "$OUT/nf" > "$OUT/c.log"; then st=0; else st=$?; fi
  [ "$st" = 9 ] && grep -q 'snapshot_root=bad' "$OUT/c.log" && ok 1 "canary $1: snapshot_root=bad" || ok 0 "canary $1: snapshot_root=bad (exit $st)"
}
flip 1136; canary balance
flip 1200; canary commitment
flip 1272; canary slot
# a code byte: the last code entry ends just before the trailer; find the
# first nonzero byte in the 64 bytes before it
SZ=$(wc -c < "$OUT/a.snap")
o=$(( SZ - 80 )); while [ "$(od -An -tu1 -j$o -N1 "$OUT/a.snap" | tr -d ' ')" = 0 ]; do o=$((o - 1)); done
flip $o; canary code
head -c $(( SZ - 8 )) "$OUT/a.snap" > "$OUT/c.snap"; canary truncated
# 5: deferred roots
flipb() { awk -v n="$1" '$0 ~ "^B " n " " {b=1} b && /^R / { i = index($0, "f90260a0"); p = i + 182; c = substr($0, p, 1); $0 = substr($0, 1, p - 1) ((c == "0") ? "1" : "0") substr($0, p + 1); b = 0 } { print }' "$OUT/g.txt"; }
{ head -1 "$OUT/g.txt"; echo "Q 100 1 10"; echo "P 0 $OUT/d.snap"; tail -n +2 "$OUT/g.txt"; } | "$OUT/nf" > "$OUT/d.log"
allok "$OUT/d.log" 40 && tail -1 "$OUT/d.log" | grep -q ' state_ok=3 .* state_deferred=36 root_every=10' && grep -q '^deferred_root 39 ok$' "$OUT/d.log" \
  && ok 1 "deferred roots: 0..39 all ok, 3 checked, 36 deferred, EOF root ok" || ok 0 "deferred roots: 0..39 all ok, 3 checked, 36 deferred, EOF root ok"
RD=$(root "$OUT/d.log" 39)
[ -n "$RD" ] && [ "$RD" = "$RF" ] && ok 1 "deferred roots: end snapshot root is the full run's" || ok 0 "deferred roots: end snapshot root ($RD / $RF)"
flipb 25 > "$OUT/g25.txt"
if { head -1 "$OUT/g.txt"; echo "Q 100 1 10"; tail -n +2 "$OUT/g25.txt"; } | "$OUT/nf" > "$OUT/d25.log"; then st=0; else st=$?; fi
[ "$st" = 7 ] && grep -q '^blk 25 .*state=na' "$OUT/d25.log" && ok 1 "deferred roots: block 25's root is not checked (state=na; its hash fails)" || ok 0 "deferred roots: block 25's root is not checked (exit $st)"
flipb 30 > "$OUT/g30.txt"
if { head -1 "$OUT/g.txt"; echo "Q 100 1 10"; tail -n +2 "$OUT/g30.txt"; } | "$OUT/nf" > "$OUT/d30.log"; then st=0; else st=$?; fi
[ "$st" = 7 ] && grep -q '^blk 30 .*state=bad' "$OUT/d30.log" && ok 1 "deferred roots: a bad root on checked block 30 stops" || ok 0 "deferred roots: a bad root on checked block 30 stops (exit $st)"
# without block 39's B and T lines its hash is the sealed header's, so only
# the EOF root check sees the flip
flipb 39 | awk '/^B 39 /{k=1; next} k && /^T /{next} {k=0; print}' > "$OUT/g39.txt"
for q in 1 0; do
  rm -f "$OUT/d39.snap"
  if { head -1 "$OUT/g.txt"; echo "Q 100 $q 10"; echo "P 0 $OUT/d39.snap"; tail -n +2 "$OUT/g39.txt"; } | "$OUT/nf" > "$OUT/d39.log"; then st=0; else st=$?; fi
  [ "$st" = 44 ] && grep -q '^deferred_root 39 bad$' "$OUT/d39.log" && [ ! -f "$OUT/d39.snap" ] && tail -1 "$OUT/d39.log" | grep -q ' blocks=40 .* all_ok=39 ' \
    && ok 1 "deferred roots (stop $q): a bad root on the last block fails at EOF: not all ok (39 of 40), no snapshot, exit 44" \
    || ok 0 "deferred roots (stop $q): a bad root on the last block fails at EOF (exit $st, $(tail -1 "$OUT/d39.log" | grep -o ' all_ok=[0-9]*'))"
done
# 6: blocks from an RLP chain file
nob() { awk '/^B [1-9]/{k=1} k && /^[BT] /{next} {print}' "$OUT/g.txt"; }
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; nob | tail -n +2; } | "$OUT/nf" | sed -E 's/ (wall_ms|blocks_per_s_x100|mgas_per_s_x100|import_us_avg|lag_ms_avg)=[0-9]+//g' > "$OUT/yr.log"
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; awk '/^B [1-9]/{exit} {print}' "$OUT/g.txt" | tail -n +2; echo "Y tests/node/vectors/presto_1_39.rlp"; } | "$OUT/nf" | sed -E 's/ (wall_ms|blocks_per_s_x100|mgas_per_s_x100|import_us_avg|lag_ms_avg)=[0-9]+//g' > "$OUT/yy.log"
allok "$OUT/yy.log" 40 && cmp -s "$OUT/yr.log" "$OUT/yy.log" && ok 1 "Y file: blocks 1..39 as the R lines" || ok 0 "Y file: blocks 1..39 as the R lines"
head -c 30000 tests/node/vectors/presto_1_39.rlp > "$OUT/trunc.rlp"
for y in "$OUT/trunc.rlp" "$OUT/missing.rlp"; do
  if { head -1 "$OUT/g.txt"; awk '/^B [1-9]/{exit} {print}' "$OUT/g.txt" | tail -n +2; echo "Y $y"; } | "$OUT/nf" > "$OUT/yb.log" 2>&1; then st=0; else st=$?; fi
  [ "$st" = 42 ] && ok 1 "Y file: $(basename "$y") exits 42" || ok 0 "Y file: $(basename "$y") exits 42 (exit $st)"
done
# 7: chunks
YF=tests/node/vectors/presto_1_39.rlp
gen() { head -1 "$OUT/g.txt"; awk '/^B [1-9]/{exit} {print}' "$OUT/g.txt" | tail -n +2; }
{ gen; echo "Q 100 1"; echo "P 13 $OUT/k 1"; echo "Y $YF"; } | "$OUT/nf" > "$OUT/k.log"
yoff() { sed -n "s/^snapshot $1 .* yoff=\([0-9]*\).*/\1/p" "$OUT/k.log"; }
[ -f "$OUT/k.13" ] && [ -f "$OUT/k.26" ] && [ -f "$OUT/k.39" ] && [ ! -f "$OUT/k" ] && [ "$(yoff 39)" = "$(wc -c < $YF)" ] \
  && ok 1 "chunks: kept snapshots 13, 26, 39, yoff 39 at the end of the file" || ok 0 "chunks: kept snapshots 13, 26, 39"
{ gen; echo "Q 100 1"; echo "P 0 $OUT/k0.snap"; echo "Y $YF 0 13"; } | "$OUT/nf" > "$OUT/k0.log" || true
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "P 0 $OUT/k1.snap"; echo "U $OUT/k.13"; echo "Y $YF $(yoff 13) 13"; } | "$OUT/nf" > "$OUT/k1.log" || true
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "P 0 $OUT/k2.snap"; echo "U $OUT/k.26"; echo "Y $YF $(yoff 26) 13"; } | "$OUT/nf" > "$OUT/k2.log" || true
allok "$OUT/k0.log" 14 && allok "$OUT/k1.log" 13 && allok "$OUT/k2.log" 13 && ok 1 "chunks: 1..13, 14..26, 27..39 all ok" || ok 0 "chunks: 1..13, 14..26, 27..39 all ok"
[ "$(root "$OUT/k0.log" 13)" = "$(root "$OUT/k.log" 13)" ] && [ "$(root "$OUT/k1.log" 26)" = "$(root "$OUT/k.log" 26)" ] && [ "$(root "$OUT/k2.log" 39)" = "$RF" ] \
  && ok 1 "chunks: end roots are the full run's" || ok 0 "chunks: end roots are the full run's"
if { head -1 "$OUT/g.txt"; echo "U $OUT/k.26"; echo "Y $YF $(yoff 26) 14"; } | "$OUT/nf" > "$OUT/k3.log" 2>&1; then st=0; else st=$?; fi
[ "$st" = 42 ] && ok 1 "chunks: a count past the end exits 42" || ok 0 "chunks: a count past the end exits 42 (exit $st)"
# 8: chunks forked over one loaded state ("P 5 <path> 2" deltas, X lines):
# mainnet blocks 3841..4260 (accounts, slots and a contract created) over
# the follower's snapshot of block 3840
MS=$OUT/m.3840; gzip -dc tests/node/vectors/mainnet_3840.snap.gz > "$MS"
MF=$OUT/m.rlp; gzip -dc tests/node/vectors/mainnet_3841_4260.rlp.gz > "$MF"
mb() { head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "U $MS"; }
{ mb; echo "P 0 $OUT/mfull.snap"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/mfull.log"
{ mb; echo "P 5 $OUT/d 2"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/d.log"
dk() { sed -n "s/^snapshot $1 .* $2=\([0-9]*\).*/\1/p" "$OUT/d.log"; }
allok "$OUT/mfull.log" 420 && allok "$OUT/d.log" 420 && [ -f "$OUT/d.3845" ] && [ -f "$OUT/d.3980" ] && [ -f "$OUT/d.4255" ] \
  && [ "$(dk 3980 accounts)" -gt 0 ] && [ "$(dk 4255 codes)" = 1 ] && [ "$(root "$OUT/d.log" 4260)" = "$(root "$OUT/mfull.log" 4260)" ] \
  && ok 1 "deltas: every 5 blocks ($(dk 4255 accounts) accounts, $(dk 4255 slots) slots, $(dk 4255 codes) code at 4255)" || ok 0 "deltas: every 5 blocks"
{ mb; echo "X $OUT/x0.log - $MF 0 140"; echo "X $OUT/x1.log $OUT/d.3980 $MF $(dk 3980 yoff) 275"; echo "X $OUT/x2.log $OUT/d.4255 $MF $(dk 4255 yoff) 5"; } | "$OUT/nf" > "$OUT/x.log" 2>&1 || true
grep -q '^par jobs=3 failed=0 ' "$OUT/x.log" && allok "$OUT/x0.log" 140 && allok "$OUT/x1.log" 275 && allok "$OUT/x2.log" 5 \
  && grep -q '^snapshot_load 3980 .* snapshot_root=ok' "$OUT/x1.log" && grep -q '^snapshot_load 4255 .* codes=1 .* snapshot_root=ok' "$OUT/x2.log" \
  && ok 1 "forked chunks: 3841..3980, 3981..4255, 4256..4260 all ok over one load" || ok 0 "forked chunks: 3841..3980, 3981..4255, 4256..4260 all ok over one load"
# a flipped balance byte in delta 3980's first account: that chunk fails
# its root (exit 9), the parent reports it and exits 44
cp "$OUT/d.3980" "$OUT/dbad"
printf '\001' | dd of="$OUT/dbad" bs=1 seek=$((1096 + 40 + 31)) conv=notrunc 2> /dev/null
if { mb; echo "X $OUT/z0.log - $MF 0 140"; echo "X $OUT/z1.log $OUT/dbad $MF $(dk 3980 yoff) 275"; } | "$OUT/nf" > "$OUT/z.log" 2>&1; then st=0; else st=$?; fi
[ "$st" = 44 ] && grep -q '^par exit=9 1$' "$OUT/z.log" && grep -q 'snapshot_root=bad' "$OUT/z1.log" && allok "$OUT/z0.log" 140 \
  && ok 1 "forked chunks: a flipped delta byte fails its chunk (exit 9, parent 44)" || ok 0 "forked chunks: a flipped delta byte fails its chunk (exit $st)"
# 9. The load's tries built in forked workers ("U <path> 3", and "2 1":
#    every account with a slot split into 16 subtries, most falling back
#    to one trie when a nibble has no slot): snapshot_root=ok, 3841..4260
#    all ok, the full run's root at 4260.
for wk in "3" "2 1"; do
  { head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "U $MS $wk"; echo "P 0 $OUT/w.snap"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/w.log" 2>&1
  grep -q "^snapshot_load 3840 .* workers=${wk%% *} .*snapshot_root=ok" "$OUT/w.log" && allok "$OUT/w.log" 420 \
    && [ "$(root "$OUT/w.log" 4260)" = "$(root "$OUT/mfull.log" 4260)" ] \
    && ok 1 "load in workers ($wk): 3841..4260 all ok, the full run's root" || ok 0 "load in workers ($wk)"
done
# 10. Pipelined verification ("O 50 <prefix> 2"): the executor defers the
#     root to every 50th block and forks a verifier there for the next 50
#     (and one from the load to 3850): 10 verifiers, every block all ok
#     once; block 4260's header state root flipped (the last block, so no
#     link breaks) fails only its verifier (state=bad), the run exits 44.
rm -rf "$OUT/pv"; mkdir -p "$OUT/pv"
if { mb; echo "O 50 $OUT/pv/v 2"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/p.log" 2>&1; then st=0; else st=$?; fi
pn=$(cat "$OUT"/pv/v.* | awk '/^summary/ { for (i = 1; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "blocks") b += kv[2]; if (kv[1] == "all_ok") a += kv[2] } } END { print b + 0, a + 0 }')
[ "$st" = 0 ] && grep -q '^pipe verifiers=10 failed=0 ' "$OUT/p.log" && [ "$pn" = "420 420" ]   && ok 1 "pipelined verification: 10 verifiers, 3841..4260 all ok once" || ok 0 "pipelined verification ($st, $pn)"
h=$(root "$OUT/mfull.log" 4260 | cut -c3-)
o=$(od -An -tx1 -v "$MF" | tr -d ' \n' | grep -ob "$h" | tail -1 | cut -d: -f1)
cp "$MF" "$OUT/pbad.rlp"
printf '' | dd of="$OUT/pbad.rlp" bs=1 seek=$((o / 2 + 31)) conv=notrunc 2> /dev/null
rm -rf "$OUT/pv"; mkdir -p "$OUT/pv"
if { mb; echo "O 50 $OUT/pv/v 2"; echo "Y $OUT/pbad.rlp"; } | "$OUT/nf" > "$OUT/p.log" 2>&1; then st=0; else st=$?; fi
[ "$st" = 44 ] && grep -q '^pipe verifiers=10 failed=1 ' "$OUT/p.log" && grep -q '^blk 4260 .* state=bad' "$OUT/pv/v.4250"   && ok 1 "pipelined verification: a flipped root fails its verifier (exit 44)" || ok 0 "pipelined verification: a flipped root (exit $st)"
# 10b. The same flipped root with the stop off ("Q 100 0"): block 4260's
#     state root, compared with its header's and not matching, is not all
#     ok, so its verifier's summary says all_ok=9 of 10 and it fails (exit
#     45), the run exits 44. Counting that block all ok (its other checks
#     passed) let the run pass with failed=0 while the verifier printed
#     state=bad.
rm -rf "$OUT/pv"; mkdir -p "$OUT/pv"
if { head -1 "$OUT/g.txt"; echo "Q 100 0"; echo "U $MS"; echo "O 50 $OUT/pv/v 2"; echo "Y $OUT/pbad.rlp"; } | "$OUT/nf" > "$OUT/p.log" 2>&1; then st=0; else st=$?; fi
pv=$(awk '/^summary/ { for (i = 1; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "blocks") b = kv[2]; if (kv[1] == "all_ok") a = kv[2] } } END { print b + 0, a + 0 }' "$OUT/pv/v.4250")
[ "$st" = 44 ] && grep -q '^pipe verifiers=10 failed=1 ' "$OUT/p.log" && [ "$pv" = "10 9" ] && grep -q '^blk 4260 .* state=bad' "$OUT/pv/v.4250" \
  && ok 1 "pipelined verification, stop off: a flipped root is not all ok and fails its verifier (exit 44)" || ok 0 "pipelined verification, stop off: a flipped root (exit $st, verifier blocks and all_ok $pv)"
# 11. Asynchronous state roots ("D"): 3841..4260 from the load with every
#     root checked by the verifier (async_root checked=420 bad=0,
#     state_ok=420, all_ok); the last block's flipped header root
#     (pbad.rlp above) is first_bad=4260, exit 44; canary 1 flips a bit
#     of a written record in the message, canary 2 a header root, both
#     caught (exit 44, all_ok short of 420); the verifier checks the
#     receipts too (rcpt_ok=420 bloom_ok=420 from it): canary 3 flips the
#     5th block's receipts root (bad=2), canary 4 its bloom (bad=3).
#     The executor's tries are stale after the verifier (it ships their
#     dirty marks away), so EOF takes the verifier's verdict on the last
#     block: a clean run prints no deferred_root line and writes its end
#     snapshot (the full run's root), also with the verifier TL_PARX
#     starts itself (given 3 cores); the flipped last root prints
#     "deferred_root 4260 bad" and writes none.
if { mb; echo "P 0 $OUT/ad.snap"; echo "D"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
[ "$st" = 0 ] && grep -q '^async_root checked=420 bad=0 first_bad=0 ' "$OUT/a.log" && allok "$OUT/a.log" 420 \
  && tail -1 "$OUT/a.log" | grep -q ' rcpt_ok=420 bloom_ok=420 state_ok=420 ' \
  && ok 1 "async roots: 3841..4260 every root checked by the verifier" || ok 0 "async roots ($st)"
! grep -q '^deferred_root' "$OUT/a.log" && [ "$(root "$OUT/a.log" 4260)" = "$(root "$OUT/mfull.log" 4260)" ] \
  && ok 1 "async roots: no deferred_root line at EOF, end snapshot the full run's root" || ok 0 "async roots: EOF ($(grep '^deferred_root' "$OUT/a.log"))"
if [ "$(nproc)" -ge 3 ]; then
  if { mb; echo "Y $MF"; } | TL_PARX=1 TL_PARX_PIN=0 "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
  [ "$st" = 0 ] && grep -q '^async_root checked=420 bad=0 first_bad=0 ' "$OUT/a.log" && allok "$OUT/a.log" 420 && ! grep -q '^deferred_root' "$OUT/a.log" \
    && ok 1 "async roots under TL_PARX: every root checked, no deferred_root line" || ok 0 "async roots under TL_PARX ($st)"
fi
if { mb; echo "P 0 $OUT/abad.snap"; echo "D"; echo "Y $OUT/pbad.rlp"; } | "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
[ "$st" = 44 ] && grep -q '^async_root checked=419 bad=1 first_bad=4260 ' "$OUT/a.log" \
  && grep -q '^deferred_root 4260 bad$' "$OUT/a.log" && [ ! -f "$OUT/abad.snap" ] \
  && ok 1 "async roots: a flipped last root is first_bad=4260, deferred_root 4260 bad, no snapshot (exit 44)" || ok 0 "async roots: a flipped root (exit $st)"
for cb in 1:1 2:1 3:2 4:3; do
  c=${cb%:*}; b=${cb#*:}
  if { mb; echo "D $c"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
  [ "$st" = 44 ] && grep -q "^async_root checked=[0-9]* bad=$b " "$OUT/a.log" && ! allok "$OUT/a.log" 420 \
    && ok 1 "async roots: canary $c caught (bad=$b, exit 44)" || ok 0 "async roots: canary $c NOT caught (exit $st)"
done
#     Split roots: 2 and 3 processes, and 3 with the four storage tries of
#     2+ members split by their first nibble (big=4), every root checked;
#     the flipped root and both canaries are caught the same way. Then the
#     same at 4, 8 and 16 processes (each split storage trie's children and
#     the account root's spread over all of them; at 16 every process owns
#     one nibble of the account trie): every root checked, the flipped root
#     first_bad=4260 and the four canaries caught.
for dw in "2" "3 2" "4 2" "8 2" "16 2"; do
  if { mb; echo "D 0 $dw"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
  [ "$st" = 0 ] && grep -q '^async_root checked=420 bad=0 first_bad=0 ' "$OUT/a.log" && allok "$OUT/a.log" 420 \
    && tail -1 "$OUT/a.log" | grep -q ' state_ok=420 ' && grep -q "^root_par workers=${dw%% *} " "$OUT/a.log" \
    && { [ "$dw" = 2 ] || grep -q "^root_par workers=${dw%% *} big=4 " "$OUT/a.log"; } \
    && ok 1 "split roots ($dw): every root checked by the verifier and its helpers" || ok 0 "split roots ($dw) ($st)"
done
if { mb; echo "D 0 3 2"; echo "Y $OUT/pbad.rlp"; } | "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
[ "$st" = 44 ] && grep -q '^async_root checked=419 bad=1 first_bad=4260 ' "$OUT/a.log" \
  && ok 1 "split roots: a flipped root is first_bad=4260 (exit 44)" || ok 0 "split roots: a flipped root (exit $st)"
for c in 1 2 3 4; do
  b=1; [ $c = 3 ] && b=2; [ $c = 4 ] && b=3
  if { mb; echo "D $c 3 2"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
  [ "$st" = 44 ] && grep -q "^async_root checked=[0-9]* bad=$b " "$OUT/a.log" && ! allok "$OUT/a.log" 420 \
    && ok 1 "split roots: canary $c caught (exit 44)" || ok 0 "split roots: canary $c NOT caught (exit $st)"
done
for k in 4 8 16; do
  if { mb; echo "D 0 $k 2"; echo "Y $OUT/pbad.rlp"; } | "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
  [ "$st" = 44 ] && grep -q '^async_root checked=419 bad=1 first_bad=4260 ' "$OUT/a.log" \
    && ok 1 "split roots ($k): a flipped root is first_bad=4260 (exit 44)" || ok 0 "split roots ($k): a flipped root (exit $st)"
  for c in 1 2 3 4; do
    b=1; [ $c = 3 ] && b=2; [ $c = 4 ] && b=3
    if { mb; echo "D $c $k 2"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/a.log" 2>&1; then st=0; else st=$?; fi
    [ "$st" = 44 ] && grep -q "^async_root checked=[0-9]* bad=$b " "$OUT/a.log" && ! allok "$OUT/a.log" 420 \
      && ok 1 "split roots ($k): canary $c caught (exit 44)" || ok 0 "split roots ($k): canary $c NOT caught (exit $st)"
  done
done
# 12: sender workers
sumc() { grep '^summary' "$1" | tail -1 | sed -E 's/ (wall_ms|blocks_per_s_x100|mgas_per_s_x100|import_us_avg|lag_ms_avg)=[0-9]+//g'; }
{ mb; echo "Y $MF 0 0 0"; } | "$OUT/nf" > "$OUT/s0.log"
for sw in "2" "3 5"; do
  { mb; echo "Y $MF 0 0 $sw"; } | "$OUT/nf" > "$OUT/s1.log"
  allok "$OUT/s0.log" 420 && [ -n "$(sumc "$OUT/s0.log")" ] && [ "$(sumc "$OUT/s0.log")" = "$(sumc "$OUT/s1.log")" ] \
    && grep -q "^ysenders workers=${sw%% *} blocks=420 txs=486 fallback=0 wait_ms=[0-9]* exec=${sw%% *}$" "$OUT/s1.log" && ! grep -q '^ysenders' "$OUT/s0.log" \
    && ok 1 "sender workers ($sw): 3841..4260 the inline counts, 486 senders from re-executed workers" || ok 0 "sender workers ($sw)"
done
# forked workers that keep the parent's mappings (TL_YSFORK=1): the same
{ mb; echo "Y $MF 0 0 2"; } | TL_YSFORK=1 "$OUT/nf" > "$OUT/s1.log"
[ "$(sumc "$OUT/s0.log")" = "$(sumc "$OUT/s1.log")" ] && grep -q "^ysenders workers=2 blocks=420 txs=486 fallback=0 wait_ms=[0-9]* exec=0$" "$OUT/s1.log" \
  && ok 1 "sender workers forked (TL_YSFORK=1): the inline counts" || ok 0 "sender workers forked (TL_YSFORK=1)"
# 13: a growing Y file
sz=$(wc -c < "$MF"); third=$((sz / 3)); : > "$OUT/g.rlp"; head -c "$third" "$MF" > "$OUT/g.rlp"
( p=$third; while [ "$p" -lt "$sz" ]; do sleep 0.1; tail -c +$((p + 1)) "$MF" | head -c 17777 >> "$OUT/g.rlp"; p=$((p + 17777)); done ) &
gp=$!
{ mb; echo "Y $OUT/g.rlp 0 420 2 0 20"; } | "$OUT/nf" > "$OUT/s2.log"
wait "$gp"
allok "$OUT/s0.log" 420 && [ "$(sumc "$OUT/s0.log")" = "$(sumc "$OUT/s2.log")" ] && grep -q "^ysenders workers=2 blocks=420 txs=486 fallback=0 " "$OUT/s2.log" \
  && ok 1 "growing Y file: 3841..4260 the whole file's counts, 486 senders from workers" || ok 0 "growing Y file"
if { mb; echo "Y $MF 0 421 0 0 1"; } | "$OUT/nf" > "$OUT/s3.log" 2>&1; then st=0; else st=$?; fi
[ "$st" = 42 ] && ok 1 "growing Y file: short of its count after the tail (exit 42)" || ok 0 "growing Y file: short of its count (exit $st)"
# 14: memory images ("I <path>"): the state right after the load of
#     snapshot 3840, and after 3841..4260, written as images; a U of the
#     first (read, and "1 1": mapped copy on write) imports 3841..4260 all
#     ok with the snapshot run's end root; the second loads with root 4260;
#     an image of another layout (its version word) or whose header root
#     differs is refused (snapshot_root=bad, exit 9)
{ mb; echo "I $OUT/m.img"; echo "Y $MF"; echo "I $OUT/m2.img"; } | "$OUT/nf" > "$OUT/i0.log"
grep -q '^image 3840 ' "$OUT/i0.log" && grep -q '^image 4260 ' "$OUT/i0.log" && allok "$OUT/i0.log" 420 && ok 1 "images: written at 3840 and 4260" || ok 0 "images: written at 3840 and 4260"
for m in "" " 1 1"; do
  { head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "U $OUT/m.img$m"; echo "P 0 $OUT/mi.snap"; echo "Y $MF"; } | "$OUT/nf" > "$OUT/i1.log" || true
  grep -q '^snapshot_load 3840 .* image=1 .* snapshot_root=ok' "$OUT/i1.log" && allok "$OUT/i1.log" 420 && [ "$(root "$OUT/i1.log" 4260)" = "$(root "$OUT/mfull.log" 4260)" ] \
    && ok 1 "images: U of image 3840$m, 3841..4260 all ok, end root the snapshot run's" || ok 0 "images: U of image 3840$m, 3841..4260 all ok"
done
{ head -1 "$OUT/g.txt"; echo "Q 100 1"; echo "U $OUT/m2.img"; } | "$OUT/nf" > "$OUT/i2.log" || true
grep -q "^snapshot_load 4260 .* image=1 root=$(root "$OUT/mfull.log" 4260) snapshot_root=ok" "$OUT/i2.log" && ok 1 "images: image 4260 loads with root 4260" || ok 0 "images: image 4260 loads with root 4260"
ican() {
  cp "$OUT/m.img" "$OUT/ib.img"
  printf '\001' | dd of="$OUT/ib.img" bs=1 seek="$1" conv=notrunc 2> /dev/null
  if { head -1 "$OUT/g.txt"; echo "U $OUT/ib.img"; } | "$OUT/nf" > "$OUT/ib.log" 2>&1; then st=0; else st=$?; fi
  [ "$st" = 9 ] && grep -q 'snapshot_root=bad' "$OUT/ib.log" && ok 1 "images: $2 refused (exit 9)" || ok 0 "images: $2 refused (exit $st)"
}
ican 15 "another layout version"
ican $((2048 + 296 + 31)) "a header root that differs"
[ "$fail" = 0 ] && echo "snap: all ok" || { echo "snap: FAILED"; exit 1; }
