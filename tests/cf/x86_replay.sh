#!/bin/sh
# tests/cf/x86_replay.sh [CORE.wasm]: the follower core against tempolang's
# x86 follower, offline (tests/cf/fixtures/README.md). Per recorded window
# (tests/cf/fixtures/mainnet-*/): its x86 vector lines through the wasm
# follower, then the core as the Chain DO runs it with its FETCHes answered
# from the recording, plain and under every host adversity (tests/cf/replay.mjs
# --dst): every committed blk line must equal the x86 follower's and
# tf_status must agree. SEEDS (16) random runs of all adversities at once.
set -eu
core=${1:-target/cf/follow.wasm}
d=$(dirname "$0")
n=0
for f in "$d"/fixtures/mainnet-*/; do
  node "$d/replay.mjs" "$core" "$f" --lines
  node "$d/replay.mjs" "$core" "$f" --dst --seeds "${SEEDS:-16}"
  n=$((n + 1))
done
test "$n" -gt 0
echo "x86_replay: $n window(s), wasm core equal to the x86 follower under every adversity"
