#!/bin/sh
# tests/cf/valnet/gate.sh CORE.wasm [SECONDS]: tests/cf/valnet/run.sh's
# localnet (4 native full-state tempolang validators, slots 2..5) with slot
# 6, needed for every quorum, played by the Validator DO's core under node
# (tests/cf/val_host.mjs): every native must finalize at least 20 heights,
# the same digests, each with slot 6's finalize vote in it, and slot 6 must
# reach epoch 1 through the DKG at block 39 with a share. Builds the native
# validator (scripts/node-devnet/build-validator.sh) unless NATIVE names one.
set -eu
C=$1; SECS=${2:-75}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
N=${NATIVE:-}
if [ -z "$N" ]; then N=$W/native; sh scripts/node-devnet/build-validator.sh seed/tlc "$N" > "$W/build.log" 2>&1; fi
OUT=$W/run SLOT6=wasm VALCORE=$C NATIVE=$N /bin/bash tests/cf/valnet/run.sh "$SECS" > "$W/run.log" 2>&1 || :
fail=0
for i in 2 3 4 5; do
  n=$(grep -o ' n=[0-9]*' "$W/run/o$i" | tail -n 1 | cut -c4-)
  [ "${n:-0}" -ge 20 ] || { echo "valnet: slot $i finalized to ${n:-0}"; fail=1; }
done
bad=$(cat "$W"/run/o[2345] | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) bad++; d[n] = $3 } END { print bad + 0 }')
[ "$bad" = 0 ] || { echo "valnet: $bad heights disagree"; fail=1; }
f6=$(grep -c '^core: F [0-9]* [0-9a-f]* \*$' "$W/run/o6" || :)
a6=$(grep -c '^core: F ' "$W/run/o6" || :)
[ "$f6" -ge 20 ] && [ "$f6" = "$a6" ] || { echo "valnet: slot 6 finalized $a6, $f6 with its vote"; fail=1; }
grep -q '^core: E 1 [0-9a-f]* share 6$' "$W/run/o6" || { echo "valnet: slot 6 did not enter epoch 1 with a share"; fail=1; }
st=$(grep '^steps kind 6 ' "$W/run/o6" | tail -n 1)
[ $fail = 0 ] && echo "valnet: 4 natives and the DO core finalized $(grep -o ' n=[0-9]*' "$W/run/o2" | tail -n 1 | cut -c4-) heights, all $f6 with slot 6's vote, epoch 1 with a share; CONN_DATA $st"
exit $fail
