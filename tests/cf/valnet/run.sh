#!/bin/sh
# tests/cf/valnet/run.sh: a 7-slot localnet (tempolang's tests/node/tlnet
# genesis and keys, chain 1337, slots on 127.0.0.1:8000 + 100 i) with four
# native tempolang full-state validators (slots 2..5) and slot 6, the
# highest key of the genesis players, run by SLOT6 (default: the native
# consensus-only sx_validator; "none" leaves it to an outside validator such
# as the Cloudflare one behind tests/cf/valnet/bridge.mjs; "wasm": the
# Validator DO's core, VALCORE, under node: tests/cf/val_host.mjs). The genesis has
# 5 of 7 players live, exactly a quorum, so every finalization needs slot 6.
# usage: tests/cf/valnet/run.sh SECONDS   (from the tree: target/tree)
# env: NATIVE (the full validator binary), STUB (the sx_validator binary),
#      SLOT6, OUT (the run directory, kept), EPOCH_LEN (genesis epochLength,
#      default the tlnet genesis's 40), TMO (ms, default 2000)
set -eu
SECS=${1:-60}
D=$(pwd)/tests/node/tlnet
OUT=${OUT:-$(mktemp -d)}
mkdir -p "$OUT"
PIDS=""
trap 'for p in $PIDS; do kill $p 2> /dev/null || :; done' EXIT INT TERM
. "$D/lock.sh"
tlnet_lock
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
if [ -n "${EPOCH_LEN:-}" ]; then sed -i "s/\"epochLength\": 40,/\"epochLength\": $EPOCH_LEN,/" "$OUT/genesis.json"; fi
sh src-tl/node/genesis.sh "$OUT/genesis.json" - > "$OUT/node0.txt"
while read -r i k s; do
  echo "$k" > "$OUT/key$i"
  if [ "$s" = - ]; then echo - > "$OUT/sharearg$i"; else echo "$s" > "$OUT/share$i"; echo "$OUT/share$i" > "$OUT/sharearg$i"; fi
  : > "$OUT/m$i"; { echo "M $OUT/m$i"; cat "$OUT/node0.txt"; } > "$OUT/in$i"
done < $D/slots.txt
TMO=${TMO:-2000}
# slot 6's config for the Validator DO core (src-tl/cf/val_step.tl)
GH=$(gzip -dc "$D/node0.txt.gz" | awk '$1 == "B" && $2 == 0 { print substr($3, 3); exit }')
EX=$(grep '"extraData"' "$OUT/genesis.json" | head -n 1 | sed 's/.*"0x\([0-9a-f]*\)".*/\1/')
EL=$(sed -n 's/.*"epochLength": \([0-9]*\),.*/\1/p' "$OUT/genesis.json")
printf 'sk=%s\nshare=%s\nextra=%s\nepoch_len=%s\ngen=%s\ntmo=%s\n' "$(cat "$OUT/key6")" "$(cat "$OUT/share6")" "$EX" "$EL" "$GH" "$TMO" > "$OUT/slot6.cfg"

trap '' PIPE
for i in 2 3 4 5; do
  "$NATIVE" "8${i}00" "$(cat "$OUT/key$i")" "$(cat "$OUT/sharearg$i")" "$OUT/genesis.json" "$SECS" "$OUT/j$i" "$TMO" 0 < "$OUT/in$i" > "$OUT/o$i" 2> "$OUT/e$i" &
  PIDS="$PIDS $!"
done
case ${SLOT6:-stub} in
  stub) "$STUB" 8600 "$(cat "$OUT/key6")" "$(cat "$OUT/sharearg6")" "$OUT/genesis.json" "$SECS" "$OUT/j6" "$TMO" > "$OUT/o6" 2> "$OUT/e6" & PIDS="$PIDS $!" ;;
  wasm) CF_MEM_MIB=${CF_MEM_MIB:-96} node tests/cf/val_host.mjs "$VALCORE" --cfg "$OUT/slot6.cfg" --listen 8600 --secs "$SECS" > "$OUT/o6" 2> "$OUT/e6" & PIDS="$PIDS $!" ;;
  none) ;;
esac
echo "valnet: $OUT" >&2
wait

