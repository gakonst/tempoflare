#!/bin/sh
# The handler's fast lanes (node/handler_ft.tl) against the generic path
# they stand in for: blocks the lanes build (or import) must be the blocks
# the generic handler builds and verifies.
#  1. the offline builder bench (scripts/node-build/bench.sh, lanes on) over
#     txgen's tip20 shape (0x76 transfers on expiring nonces) and a mix of
#     every bench kind and txgen's tip20 shape as the scoreboard signs it
#     (TXG=1: the fee token named), its chain then imported from genesis by a validator
#     built with HD_FT=0 (the generic path only), which executes every block
#     and checks its state root: "RESULT check all_ok=1";
#  2. tests/node/difffuzz/run.sh (random streams: transfers, fee tokens,
#     expiring and 2D nonces, reverts, out of gas) with an HD_FT=0 follower
#     in EXTRA, which must agree with the lanes' builder and follower at
#     every block.
# usage: tests/node/ft/run.sh <tlc>   (from the repository root; tlc a
#        stdin build0 like seed/tlc, used as TL0C when TL0C is unset)
# Env: ACCOUNTS (default 2000), DF (0 skips step 2), SEEDS (difffuzz's, 6).
set -eu
TLC=$1
TL0C=${TL0C:-$TLC}
export TL0C
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
W=$T/bb; mkdir -p "$W"
SRC=$(cat src-tl/drivers/node_build.tl src-tl/drivers/node_keys.tl src-tl/drivers/node_load.tl src-tl/node/*.tl src-tl/exec/*.tl src-tl/store/*.tl | sha256sum | cut -c1-12)
B=$W/bin-$SRC; mkdir -p "$B"
HD_FT=0 sh scripts/node-devnet/build-validator.sh "$TL0C" "$B/val" > /dev/null
fail=0
for mix in "0 0 0 0 1" "1 1 1 1 4 1" txg; do
  txg=0; [ "$mix" = txg ] && txg=1
  out=$(W=$W ACCOUNTS=${ACCOUNTS:-2000} PER=4 FEED=1500 VALID=25 MIX="$mix" TXG=$txg CHECK=1 TLC=tests/crypto/tlc.sh sh scripts/node-build/bench.sh 2>&1) || { echo "ft: bench failed (MIX $mix): $out" >&2; fail=1; continue; }
  echo "$out" | grep '^RESULT check' | sed "s/^/ft: MIX $mix: /"
  echo "$out" | grep -q '^RESULT check all_ok=1' || fail=1
done
if [ "${DF:-1}" != 0 ]; then
  HD_FT=0 STATE_FILES=full sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$T/nf0" > /dev/null
  EXTRA="$T/nf0" sh tests/node/difffuzz/run.sh "$TLC" || fail=1
fi
[ $fail = 0 ] && echo "ft: ok" || { echo "ft: FAILED"; exit 1; }
