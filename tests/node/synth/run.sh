#!/bin/sh
# The synthetic replay chain (scripts/node-replay/synth.sh) at a small size:
# 6 blocks of 1,000 transactions from 2,048 senders in synth.sh's payments
# mix, the builder reading its input 700 transactions at a time. The
# follower must replay it from synth.sh's snapshot of block 0 with every
# block's state root, receipts root, bloom and gas matching (check
# all_ok=1), every signed transaction must be in a block (left=0, txs equal
# to the 7,000 signed: block 1 takes two feeds), and the chain built again
# reading the input at once must be the same bytes (sha256).
# usage: tests/node/synth/run.sh <tlc>   (a stdin build0 like seed/tlc)
set -eu
TL0C=$1
export TL0C
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
set -- SEED=7 BLOCKS=6 TXS=1000 ACCOUNTS=2048 MERCHANTS=64 SEG=2 SIGNERS=${SIGNERS:-4}
o=$(env "$@" HOLD=700 sh scripts/node-replay/synth.sh "$W/s" 2>&1) || { echo "$o"; echo "synth: FAIL (windowed)"; exit 1; }
echo "$o"
fail=0
echo "$o" | grep -q '^RESULT synth seed=7 blocks=6 txs=7000 .* left=0 .* senders=[1-9][0-9]* ' || { echo "synth stats: FAIL"; fail=1; }
echo "$o" | grep -q '^RESULT check all_ok=1 all_ok_n=6 blocks=6 .* txs=7000 ' || { echo "synth check: FAIL"; fail=1; }
h1=$(sed -n 's/.* sha256=\([0-9a-f]*\).*/\1/p' "$W/s/stats.txt")
rm -f "$W/s/key"
o=$(env "$@" CHECK=0 sh scripts/node-replay/synth.sh "$W/s" 2>&1) || { echo "$o"; echo "synth: FAIL (at once)"; exit 1; }
echo "$o"
h2=$(sed -n 's/.* sha256=\([0-9a-f]*\).*/\1/p' "$W/s/stats.txt")
[ -n "$h1" ] && [ "$h1" = "$h2" ] || { echo "synth determinism: FAIL ($h1 vs $h2)"; fail=1; }
[ $fail = 0 ] && echo "synth: ok"
exit $fail
