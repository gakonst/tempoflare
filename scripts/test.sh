#!/bin/sh
# scripts/test.sh: tempoflare's gates, in the tree over pinned tempolang.
#   sh scripts/test.sh          host DST, store DST, follower replays (stateless,
#                               with the node store, and the full-state core over a
#                               snapshot), ABI, the follower core against the x86
#                               follower, the block ingest, the JSON-RPC (wasm and
#                               x86, and in the deployed full-state core) against
#                               rpc.tempo.xyz's recorded answers (offline), the Peer
#                               DO's module and the ingest's "#p2p" feed over recorded
#                               p2p blocks
#   E2E=1 sh scripts/test.sh    also the workerd end-to-end (npx wrangler)
#   LIVE=1 sh scripts/test.sh   also the follower core over 200 live mainnet blocks
#   VALNET=1 sh scripts/test.sh also the Validator DO core in a localnet of native
#                               tempolang validators (tests/cf/valnet/gate.sh)
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
# the follower and state cores, built before the tree is laid (scripts/cf-follow-core.sh
# and scripts/cf-state-core.sh lay it again themselves, and from inside the tree their
# own path has no tree.sh)
mkdir -p "$R/target/cf"
FC=$R/target/cf/follow.wasm
if sh "$R/scripts/cf-follow-core.sh" "$FC" > "$R/target/cf-follow-core.log" 2>&1; then fc=ok; else fc="FAIL: $(tail -n 3 "$R/target/cf-follow-core.log" | tr '\n' ' ')"; rm -f "$FC"; fi
SC=$R/target/cf/state.wasm
if sh "$R/scripts/cf-state-core.sh" "$SC" > "$R/target/cf-state-core.log" 2>&1; then sc=ok; else sc="FAIL: $(tail -n 3 "$R/target/cf-state-core.log" | tr '\n' ' ')"; rm -f "$SC"; fi
FU=$R/target/cf/full.wasm
if sh "$R/scripts/cf-full-core.sh" "$FU" > "$R/target/cf-full-core.log" 2>&1; then fu=ok; else fu="FAIL: $(tail -n 3 "$R/target/cf-full-core.log" | tr '\n' ' ')"; rm -f "$FU"; fi
IC=$R/target/cf/ingest.wasm
if sh "$R/scripts/cf-ingest-core.sh" "$IC" > "$R/target/cf-ingest-core.log" 2>&1; then ic=ok; else ic="FAIL: $(tail -n 3 "$R/target/cf-ingest-core.log" | tr '\n' ' ')"; rm -f "$IC"; fi
FR=$R/target/cf/full-rpc.wasm
if sh "$R/scripts/cf-full-rpc-core.sh" "$FR" > "$R/target/cf-full-rpc-core.log" 2>&1; then fr=ok; else fr="FAIL: $(tail -n 3 "$R/target/cf-full-rpc-core.log" | tr '\n' ' ')"; rm -f "$FR"; fi
RC=$R/target/cf/rpc.wasm
if sh "$R/scripts/cf-rpc-core.sh" "$RC" > "$R/target/cf-rpc-core.log" 2>&1; then rc=ok; else rc="FAIL: $(tail -n 3 "$R/target/cf-rpc-core.log" | tr '\n' ' ')"; rm -f "$RC"; fi
VC=$R/target/cf/val.wasm
if sh "$R/scripts/cf-val-core.sh" "$VC" > "$R/target/cf-val-core.log" 2>&1; then vc=ok; else vc="FAIL: $(tail -n 3 "$R/target/cf-val-core.log" | tr '\n' ' ')"; rm -f "$VC"; fi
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
g host_e2e node tests/cf/e2e_timing.mjs
g host_hedge node tests/cf/hedge.mjs
g tf_abi sh -c 'seed/tlc build0 wasm-tf < tests/wasm/tf_abi.tl > target/abi.wasm && node tests/wasm/tf_abi.mjs target/abi.wasm'
g cf_core sh -c 'TL0C=$PWD/seed/tlc sh scripts/cf-core.sh target/cf/toy-tl.wasm'
g cf_follow_core sh -c "echo 'cf-follow-core: $fc'; test '$fc' = ok"
g cf_follow sh tests/cf/follow_replay.sh "$FC"
g cf_x86 sh tests/cf/x86_replay.sh "$FC"
g cf_state_core sh -c "echo 'cf-state-core: $sc'; test '$sc' = ok"
g cf_state sh tests/cf/state_replay.sh "$SC"
g cf_full_core sh -c "echo 'cf-full-core: $fu'; test '$fu' = ok"
g cf_full sh tests/cf/full_replay.sh "$FU"
g cf_bad sh tests/cf/bad_ring.sh "$SC"
g cf_ingest_core sh -c "echo 'cf-ingest-core: $ic'; test '$ic' = ok"
g cf_ingest sh tests/cf/ingest_replay.sh "$IC"
g cf_rpc_core sh -c "echo 'cf-rpc-core: $rc'; test '$rc' = ok"
g cf_rpc sh tests/cf/rpc_replay.sh "$RC"
g cf_full_rpc_core sh -c "echo 'cf-full-rpc-core: $fr'; test '$fr' = ok"
g cf_full_rpc sh tests/cf/full_rpc_replay.sh "$FR"
g cf_ingest_id sh tests/cf/ingest_id.sh "$IC"
g cf_val_core sh -c "echo 'cf-val-core: $vc'; test '$vc' = ok"
g cf_val sh tests/cf/val_smoke.sh "$VC"
if [ "${VALNET:-0}" = 1 ]; then g valnet sh tests/cf/valnet/gate.sh "$VC"; fi
g cf_p2p_core sh scripts/cf-p2p-core.sh target/cf/p2p.wasm
g cf_p2p node tests/cf/p2p_feed.mjs "$IC" tests/cf/fixtures/p2p_52089302_59.txt.gz tests/cf/fixtures/ingest_ids_2042_2406.bin.gz,tests/cf/fixtures/ingest_ids_2406_2411.bin.gz
g cf_hist sh tests/cf/hist_replay.sh "$FR"
if [ "${E2E:-0}" = 1 ]; then g e2e sh -c 'TF_CORE=$PWD/target/cf/toy-tl.wasm node tests/cf/e2e.mjs'; fi
exit $fail
