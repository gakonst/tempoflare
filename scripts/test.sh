#!/bin/sh
# scripts/test.sh: tempoflare's gates, in the tree over pinned tempolang.
#   sh scripts/test.sh          host DST, store DST, follower replays, ABI,
#                               the follower core against the x86 follower (offline)
#   E2E=1 sh scripts/test.sh    also the workerd end-to-end (npx wrangler)
#   LIVE=1 sh scripts/test.sh   also the follower core over 200 live mainnet blocks
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
# the follower core, built before the tree is laid (scripts/cf-follow-core.sh
# lays it again itself, and from inside the tree its own path has no tree.sh)
mkdir -p "$R/target/cf"
FC=$R/target/cf/follow.wasm
if sh "$R/scripts/cf-follow-core.sh" "$FC" > "$R/target/cf-follow-core.log" 2>&1; then fc=ok; else fc="FAIL: $(tail -n 3 "$R/target/cf-follow-core.log" | tr '\n' ' ')"; rm -f "$FC"; fi
T=$(sh "$R/scripts/tree.sh")
cd "$T"
fail=0
g() { n=$1; shift; if "$@" > "$T/target/$n.log" 2>&1; then echo "PASS $n: $(tail -n 1 "$T/target/$n.log")"; else echo "FAIL $n: $(tail -n 3 "$T/target/$n.log" | tr '\n' ' ')"; fail=1; fi; }
mkdir -p target
g bootstrap sh scripts/bootstrap.sh
g cf sh tests/cf/run.sh
g cf_store bash tests/cf_store/run.sh
g cf_replay sh tests/cf_store/replay.sh
g host_split node tests/cf/split.mjs
g tf_abi sh -c 'seed/tlc build0 wasm-tf < tests/wasm/tf_abi.tl > target/abi.wasm && node tests/wasm/tf_abi.mjs target/abi.wasm'
g cf_core sh -c 'TL0C=$PWD/seed/tlc sh scripts/cf-core.sh target/cf/toy-tl.wasm'
g cf_follow_core sh -c "echo 'cf-follow-core: $fc'; test '$fc' = ok"
g cf_follow sh tests/cf/follow_replay.sh "$FC"
g cf_x86 sh tests/cf/x86_replay.sh "$FC"
if [ "${E2E:-0}" = 1 ]; then g e2e sh -c 'TF_CORE=$PWD/target/cf/toy-tl.wasm node tests/cf/e2e.mjs'; fi
exit $fail
