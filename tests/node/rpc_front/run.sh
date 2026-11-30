#!/bin/sh
# Real one-worker HTTP regression: successful fresh hash, forced full shed,
# batches, malformed/mixed calls, no-id requests, keepalive/pipeline, unhold.
# The fixture's Rust answers supply independent expected transaction hashes.
# Then mix.py: a mix of 0x76 (direct, keychain, P256, WebAuthn, bad
# signatures) and EIP-1559 transactions admitted with the front worker's
# sender answers exactly as when admission recovers every sender itself.
# Then conc.py: 128 keep-alive connections at once on two workers, each
# writing 24 pipelined single-call requests in random pieces: every answer
# right and in order on its own connection (some hand their connection to
# the validator mid-pipeline and get it back). check.py and conc.py again
# with the workers' socket batches through io_uring.
# Last, the RPC intake decode bench (scripts/engine/decode_bench.sh, its
# driver drivers/engine_decode.tl over rpc_fw.tl) builds and decodes tx 0
# in txgen's tip20 shape, over 512 transactions once.
# usage: tests/node/rpc_front/run.sh <tlc>
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
DRIVER=src-tl/drivers/rpc_front_check.tl sh scripts/node-witness/build-valrpc.sh "$TLC" "$OUT/front"
python3 tests/node/rpc_front/check.py "$OUT/front"
python3 tests/node/rpc_front/mix.py "$OUT/front"
python3 tests/node/rpc_front/conc.py "$OUT/front"
# the same with the front workers' reads and sends batched through
# io_uring (store/uring.tl ur_sk_*, as a disk build links it), where the
# kernel allows a ring (else the workers fall back, as above)
RPC_UR=src-tl/store/uring.tl DRIVER=src-tl/drivers/rpc_front_check.tl sh scripts/node-witness/build-valrpc.sh "$TLC" "$OUT/front_ur"
python3 tests/node/rpc_front/check.py "$OUT/front_ur"
python3 tests/node/rpc_front/conc.py "$OUT/front_ur"
# the decode bench builds and runs (a few transactions, one pass)
N=512 RUNS=1 W="$OUT/decode" TLC="$TLC" sh scripts/engine/decode_bench.sh > "$OUT/decode.out" 2>&1 || { tail -n 5 "$OUT/decode.out"; echo "rpc_front: FAIL decode bench"; exit 1; }
tail -n 1 "$OUT/decode.out"
