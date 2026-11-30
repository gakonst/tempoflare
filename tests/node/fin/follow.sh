#!/bin/sh
# Finality through a descendant's certificate in the live follower
# (drivers/node_follow.tl over node/fin.tl), offline, over pinned data:
#   devnet_desc.txt.gz      scripts/node-follow/fetch-live.sh output (FIN=1,
#                           PRE=1) for blocks 700..824 of the mixed devnet
#                           (scripts/mixnet: tempo, zempo and tempolang
#                           validators, chain 1337, epoch 302400): 30 of the
#                           heights have no certificate of their own (no Z
#                           line; tempo finalized them only through a later
#                           block's), in runs of up to 10 (739..748)
#   presto_boundary.txt.gz  the same for presto blocks 48729592..48729605,
#                           around the epoch 2255 / 2256 boundary (block
#                           48729599), every block with its certificate
# Cases (each a check below, beside the comparison):
#   devnet        95 blocks fin=ok, the 30 others fin=desc, none na
#   bad_desc      749's certificate (the first after 739..748) with one bit
#                 flipped: 749 fin=bad and 739..748 stay held
#                 (result=bad_cert), then 750's certificate finalizes them
#   bad_desc_eof  the same, cut after 749: 739..748 are never finalized
#                 (fin=na, result=eof)
#   broken_link   741's parent hash changed: 739..741 fin=na (unlinked),
#                 742..748 finalized by 749
#   gap           744 missing: 739..743 fin=na (unlinked), 745..748 by 749
#   reorg         746..748 sent again after 748: the held 746..748 are
#                 dropped (result=reorg), the re-sent ones held, and 749
#                 finalizes 739..748
#   boundary      presto 48729594..48729600 without their certificates:
#                 48729601's (epoch 2256) finalizes them over the boundary
#                 block, whose outcome (a reshare) is learned while held
#   boundary_gap  the same without the boundary block: 48729594..48729598
#                 are not finalized by an epoch 2256 certificate (unlinked)
#   boundary_newid  boundary, with the K line's epoch 2255 identity replaced
#                 by another (the presto genesis outcome re-labelled): the
#                 held boundary block's identity is not the current one, so
#                 it is not learned while held (deferred); 48729601's
#                 certificate verifies under the presto network identity and
#                 finalizes it, and then it is learned (kind=full)
# usage: tests/node/fin/follow.sh <tlc>     (from the repository root;
#        FOLLOW_BIN= a node_follow built by scripts/node-follow/build.sh to reuse)
# Compares the blk (without us= / lag_ms=), fin_proof, fin_identity and
# summary (without its timings) lines with tests/node/fin/follow_expected.txt
# (UPDATE=1 rewrites it). Exits 1 on any difference or failed check.
set -eu
TLC=$1
D=tests/node/fin
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
BIN=${FOLLOW_BIN:-}
if [ -z "$BIN" ]; then BIN=$OUT/nf; sh scripts/node-follow/build.sh "$TLC" "$BIN" > /dev/null; fi
gzip -dc $D/devnet_desc.txt.gz > "$OUT/d.txt"
gzip -dc $D/presto_boundary.txt.gz > "$OUT/p.txt"
: > "$OUT/actual"
fail=0
run() { name=$1; file=$2
  "$BIN" < "$file" > "$OUT/$name.log" || echo "exited $?" >> "$OUT/$name.log"
  grep -E '^(blk|fin_proof|fin_identity|summary|exited) ' "$OUT/$name.log" \
    | sed -E -e 's/ us=[0-9]+ lag_ms=[0-9]+//' -e 's/ (wall_ms|blocks_per_s_x100|mgas_per_s_x100|import_us_avg|lag_ms_avg|fin_us_avg|fin_us_max)=[0-9]+//g' \
    | sed "s|^|$name: |" >> "$OUT/actual"
}
# check <name> <description> <grep -E pattern that must match> [pattern that must not]
check() {
  if grep -Eq "$3" "$OUT/$1.log" && { [ -z "${4:-}" ] || ! grep -Eq "$4" "$OUT/$1.log"; }; then
    echo "ok   $1: $2"
  else
    echo "FAIL $1: $2"; fail=1
  fi
}
run devnet "$OUT/d.txt"
# flip one bit of the certificate of block 749 (its Z line follows B 749)
awk '$1 == "B" { b = $2 } $1 == "Z" && b == 749 { c = substr($2, 100, 1); $2 = substr($2, 1, 99) ((c == "0") ? "1" : "0") substr($2, 101) } { print }' "$OUT/d.txt" > "$OUT/bad.txt"
run bad_desc "$OUT/bad.txt"
awk '$1 == "B" && $2 == 750 { exit } { print }' "$OUT/bad.txt" > "$OUT/x.txt"
run bad_desc_eof "$OUT/x.txt"
# 741's parent hash (740's hash inside its header) with one hex digit changed
awk '$1 == "B" { b = $2; h[b] = substr($3, 3) } $1 == "R" && b == 741 { i = index($2, h[740]); c = substr($2, i, 1); $2 = substr($2, 1, i - 1) ((c == "0") ? "1" : "0") substr($2, i + 1) } { print }' "$OUT/d.txt" > "$OUT/x.txt"
run broken_link "$OUT/x.txt"
awk '$1 == "B" { s = ($2 == 744) } !s' "$OUT/d.txt" > "$OUT/x.txt"
run gap "$OUT/x.txt"
awk '$1 == "B" { b = $2 } b >= 746 && b <= 748 { r = r $0 "\n" } { print } $1 == "R" && b == 748 { printf "%s", r }' "$OUT/d.txt" > "$OUT/x.txt"
run reorg "$OUT/x.txt"
awk '$1 == "B" { b = $2 } $1 == "Z" && b >= 48729594 && b <= 48729600 { next } { print }' "$OUT/p.txt" > "$OUT/pb.txt"
run boundary "$OUT/pb.txt"
awk '$1 == "B" { s = ($2 == 48729599) } !s' "$OUT/pb.txt" > "$OUT/x.txt"
run boundary_gap "$OUT/x.txt"
GX=$(gzip -dc tests/node/vectors/presto_genesis.txt.gz | awk '$1 == "G" { sub(/^0x/, "", $6); print $6 }')
G55="cf11$(printf '%s' "$GX" | cut -c3-)"
awk -v g="$G55" '$1 == "K" { $2 = g } { print }' "$OUT/pb.txt" > "$OUT/x.txt"
run boundary_newid "$OUT/x.txt"

check devnet "95 own certificates, 30 heights finalized by a descendant" ' fin_ok=95 .* fin_bad=0 fin_na=0 .*fin_desc=30 fin_pend=0'
check devnet "the run 739..748 finalized by 749" '^fin_proof first=739 last=748 n=10 by=749 result=ok'
check bad_desc "a bad certificate finalizes nothing" '^fin_proof first=739 last=748 n=10 by=749 result=bad_cert' 'by=749 result=ok'
check bad_desc "749 fin=bad, the run finalized by 750" '^fin_proof first=739 last=748 n=10 by=750 result=ok' '^blk 749 .* fin=(ok|desc)'
check bad_desc_eof "no later certificate: the run stays unfinalized" '^fin_proof first=739 last=748 n=10 by=749 result=eof' '^blk 74[0-8] .* fin=desc'
check broken_link "a broken parent link finalizes nothing before it" '^fin_proof first=739 last=740 n=2 by=741 result=unlinked' '^blk (739|740|741) .* fin=desc'
check broken_link "the blocks after the break finalized by 749" '^fin_proof first=742 last=748 n=7 by=749 result=ok'
check gap "a missing block breaks the run" '^fin_proof first=739 last=743 n=5 by=745 result=unlinked' '^blk 74[0-3] .* fin=desc'
check gap "the blocks after the gap finalized by 749" '^fin_proof first=745 last=748 n=4 by=749 result=ok'
check reorg "re-sent blocks replace the held ones" '^fin_proof first=746 last=748 n=3 by=746 result=reorg'
check reorg "then 749 finalizes the chain" '^fin_proof first=739 last=748 n=10 by=749 result=ok'
check boundary "an epoch 2256 certificate finalizes epoch 2255 blocks over the boundary block" '^fin_proof first=48729594 last=48729600 n=7 by=48729601 result=ok'
check boundary "the held boundary block's reshare learned" '^fin_identity 48729599 epoch=2256 kind=reshare'
check boundary_gap "without the boundary block the epoch 2255 blocks stay unfinalized" '^fin_proof first=48729594 last=48729598 n=5 by=48729600 result=unlinked' '^blk 4872959[4-8] .* fin=desc'
check boundary_newid "a held boundary block's new identity is not learned before its proof" '^fin_identity 48729599 deferred' '^fin_identity 48729599 epoch=2256 kind=reshare'
check boundary_newid "and is learned once an epoch 2256 certificate finalized it" '^fin_identity 48729599 epoch=2256 kind=full'

if [ "${UPDATE:-0}" = 1 ]; then
  cp "$OUT/actual" $D/follow_expected.txt
  echo "updated $D/follow_expected.txt ($(wc -l < $D/follow_expected.txt) lines)"
elif diff -u $D/follow_expected.txt "$OUT/actual" > "$OUT/diff"; then
  echo "node fin follow: $(wc -l < $D/follow_expected.txt) lines match"
else
  cat "$OUT/diff"; echo "node fin follow: MISMATCH"; fail=1
fi
[ "$fail" = 0 ] && echo "node fin follow: ok" || { echo "node fin follow: FAIL"; exit 1; }
