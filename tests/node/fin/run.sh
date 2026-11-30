#!/bin/sh
# Offline finalization-certificate checks (node/fin.tl, drivers/node_fin.tl)
# over pinned mainnet (presto) data:
#   boundary.txt.gz  scripts/node-follow/fetch-fin.sh output for 200 blocks
#                    around an epoch boundary: the previous boundary's DKG
#                    outcome (K), each block's hash and certificate (Z), and
#                    the boundary block's outcome (X) for the next epoch
#   genesis          the outcome in the presto genesis extra data
#                    (tests/node/vectors/presto_genesis.txt.gz, G line)
# plus derived negative cases: one bit flipped in a vote signature and in a
# seed signature, a certificate checked against another block's hash, a
# truncated certificate, and a wrong identity (the genesis outcome
# re-labelled as the epoch's, with the presto fallback off; and as the next
# epoch's outcome at the boundary).
# usage: tests/node/fin/run.sh <tlc>        (from the repository root)
# Compares every output line except fin_time with tests/node/fin/expected.txt
# (UPDATE=1 rewrites it); prints the fin_time of the clean run. Exits 1 on
# any difference. CRYPTO_DIR seam as src-tl/node/sources.sh. The live
# follower's finality through a descendant's certificate is
# tests/node/fin/follow.sh.
set -eu
TLC=$1
S=src-tl
D=tests/node/fin
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
FIN=0 . "$S/node/sources.sh" > /dev/null
F="$C/sha256.tl"; for b in $FIN_BLS; do F="$F $C/$b.tl"; done
"$TLC" build0 $S/rt.tl $S/world/os.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/vectors.tl $F $S/consensus/vote.tl $S/consensus/codec.tl \
  $S/consensus/verify.tl $S/node/fin.tl $S/drivers/node_fin.tl -o "$OUT/fin" > /dev/null
gzip -dc $D/boundary.txt.gz > "$OUT/b.txt"
GX=$(gzip -dc tests/node/vectors/presto_genesis.txt.gz | awk '$1 == "G" { sub(/^0x/, "", $6); print $6 }')
: > "$OUT/actual"
run() { name=$1; file=$2
  "$OUT/fin" < "$file" > "$OUT/log" || echo "exited $?" >> "$OUT/log"
  grep -v '^fin_time' "$OUT/log" | sed "s|^|$name: |" >> "$OUT/actual"
  grep '^fin_time' "$OUT/log" | sed "s|^|$name: |" > "$OUT/time.$name"
}
# flip(<number>, <hex chars from the end>): one bit of that Z line's certificate
flip() { awk -v n="$1" -v k="$2" 'BEGIN { a = "0123456789abcdef"; b = "1032547698badcfe" }
  $1 == "Z" && $2 == n { p = length($4) - k; c = substr($4, p, 1); $4 = substr($4, 1, p - 1) substr(b, index(a, c), 1) substr($4, p + 1) } { print }' "$OUT/b.txt"; }
run boundary "$OUT/b.txt"
printf 'C 4217\nK %s\n' "$GX" > "$OUT/g.txt"
run genesis "$OUT/g.txt"
flip 48729550 140 > "$OUT/x.txt"; run vote_bit "$OUT/x.txt"
flip 48729650 40 > "$OUT/x.txt"; run seed_bit "$OUT/x.txt"
awk '$1 == "Z" && $2 == 48729560 { $3 = h } $1 == "Z" { h = $3 } { print }' "$OUT/b.txt" > "$OUT/x.txt"; run other_hash "$OUT/x.txt"
awk '$1 == "Z" && $2 == 48729570 { $4 = substr($4, 1, length($4) - 2) } { print }' "$OUT/b.txt" > "$OUT/x.txt"; run truncated "$OUT/x.txt"
# genesis outcome (epoch 0) re-labelled: epoch UInt 00 -> 2255 (cf11) as K,
# with no presto fallback (C 0); and -> 2256 (d011) as the boundary's X
G55="cf11$(printf '%s' "$GX" | cut -c3-)"; G56="d011$(printf '%s' "$GX" | cut -c3-)"
awk -v g="$G55" '$1 == "C" { $2 = 0 } $1 == "K" { $2 = g } { print }' "$OUT/b.txt" > "$OUT/x.txt"; run wrong_identity "$OUT/x.txt"
awk -v g="$G56" '$1 == "X" { $3 = g } { print }' "$OUT/b.txt" > "$OUT/x.txt"; run wrong_next_identity "$OUT/x.txt"
if [ "${UPDATE:-0}" = 1 ]; then
  cp "$OUT/actual" $D/expected.txt
  echo "updated $D/expected.txt ($(wc -l < $D/expected.txt) lines)"
  exit 0
fi
cat "$OUT/time.boundary"
if diff -u $D/expected.txt "$OUT/actual" > "$OUT/diff"; then
  echo "node fin: ok ($(wc -l < $D/expected.txt) lines match)"
else
  cat "$OUT/diff"
  echo "node fin: FAIL"
  exit 1
fi
