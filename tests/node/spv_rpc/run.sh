#!/bin/bash
# The split full validator's RPC (node/spv.tl, TL_SPLITVAL) with r3's
# roots (TL_FULL_R3=1): a lone STATE_FILES=full validator on
# tests/node/pipe_devnet's one-validator genesis, nothing fed (NOFEED=1),
# and tests/node/spv_rpc/hook.sh (LONE_HOOK) asking for a proof and for
# state at an older block, then eth_blockNumber within a second, then
# killing the mempool process. The mempool process is forked after r3
# started and cannot take its roots: such a request halted it in r3_prod
# (exit 100), and with it every front worker, while the consensus process,
# which still holds the listener, finalized on, so every later request
# (eth_blockNumber too) was accepted and never answered.
# usage: bash tests/node/spv_rpc/run.sh   env: VAL (a STATE_FILES=full
#        validator ELF; built when unset), W (work dir, kept with KEEP=1
#        or on failure)
set -euo pipefail
R=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$R"
W=${W:-$(mktemp -d "${TMPDIR:-/tmp}/spv_rpc.XXXXXX")}
mkdir -p "$W"
KEEP=1 W=$W/run VAL_STATE=full VAL_ENV="TL_FULL_R3=1" STEPS=1 NOFEED=1 TIMEOUT=20 \
  LONE_HOOK=tests/node/spv_rpc/hook.sh bash tests/node/pipe_devnet/run.sh > "$W/run.log" 2>&1 || :
grep -E '^spv_rpc: ' "$W/run.log" || :
fail=0
grep -q '^spv_rpc: FAIL' "$W/run.log" && fail=1
[ "$(grep -c '^spv_rpc: ok ' "$W/run.log")" = 7 ] || fail=1
if [ $fail = 0 ]; then echo "spv_rpc: all ok"; [ -n "${KEEP:-}" ] || rm -rf "$W"
else echo "spv_rpc: FAIL (work dir $W)"; fi
exit $fail
