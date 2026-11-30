#!/bin/bash
# One keep-alive sender's answer latency through xe's intake (TL_XE_SRC=1):
# a lone STATE_FILES=xe validator on tests/node/pipe_devnet's one-validator
# genesis, nothing fed from the node input (NOFEED=1), and
# tests/xe/lat_send.sh (LONE_HOOK) sending LAT_N eth_sendRawTransaction
# requests one at a time over one keep-alive connection, each after the
# previous one's answer. Every one must be admitted, and their mean answer
# time must stay under LAT_MAX_US (1500 us): the front worker publishes a
# record, admission drains it and wakes the worker, with no wait on a timer
# between (a drain that finds the ring empty used to leave the validator
# in its 20 ms idle poll, and each answer then took a millisecond or more:
# a mean of 2-3 ms on a hosted machine against ~0.2 ms with the wakes).
# usage: bash tests/xe/lat.sh   env: VAL (an xe validator ELF), REF (a
#        STATE_FILES=full one; both built when unset), LAT_N (300),
#        LAT_MAX_US (1500), W (work dir, kept with KEEP=1 or on failure)
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$R"
W=${W:-$(mktemp -d "${TMPDIR:-/tmp}/xe_lat.XXXXXX")}
mkdir -p "$W"
LAT_N=${LAT_N:-300}; LAT_MAX_US=${LAT_MAX_US:-1500}
export LAT_N LAT_MAX_US
build() { # build <state> <out>
  STATE_FILES=$1 sh scripts/node-devnet/build-validator.sh seed/tlc "$2" > "$2.log" 2>&1 || { tail -n 5 "$2.log"; echo "xe_lat: FAIL build $1"; exit 1; }
}
[ -n "${VAL:-}" ] || { VAL=$W/val_xe; build xe "$VAL"; }
[ -n "${REF:-}" ] || { REF=$W/val_full; build full "$REF"; }
KEEP=1 W=$W/run VAL=$VAL REF=$REF VAL_STATE=full VAL_ENV=TL_XE_SRC=1 STEPS=1 NOFEED=1 \
  LONE_HOOK=tests/xe/lat_send.sh bash tests/node/pipe_devnet/run.sh > "$W/run.log" 2>&1 || :
grep -E '^(lat_send: )' "$W/run.log" | sed 's/^/xe_lat: /'
fail=0
grep -q '^lat_send: ok' "$W/run.log" || fail=1
if [ $fail = 0 ]; then echo "xe_lat: ok"; [ -n "${KEEP:-}" ] || rm -rf "$W"
else echo "xe_lat: FAIL (work dir $W)"; fi
exit $fail
