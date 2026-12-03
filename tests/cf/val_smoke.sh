#!/bin/sh
# tests/cf/val_smoke.sh CORE.wasm: the Validator DO's core (scripts/cf-val-core.sh)
# boots under node from slot 6's config of tempolang's tests/node/tlnet
# localnet (its genesis's DKG outcome, slot 6's test keys): it must take its
# place as participant 6 of 7 with its share in epoch 0, answer tfv_status,
# and refuse a share that is not its own (participant index mismatch: halt).
set -eu
C=$1
D=tests/node/tlnet
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
G=$(gzip -dc $D/node0.txt.gz | awk '$1 == "B" && $2 == 0 { print substr($3, 3); exit }')
X=$(gzip -dc $D/genesis.json.gz | grep '"extraData"' | head -n 1 | sed 's/.*"0x\([0-9a-f]*\)".*/\1/')
K=$(awk '$1 == 6 { print $2 }' $D/slots.txt)
S=$(awk '$1 == 6 { print $3 }' $D/slots.txt)
S5=$(awk '$1 == 5 { print $3 }' $D/slots.txt)
printf 'sk=%s\nshare=%s\nextra=%s\nepoch_len=40\ngen=%s\ntmo=2000\n' "$K" "$S" "$X" "$G" > "$W/ok.cfg"
printf 'sk=%s\nshare=%s\nextra=%s\nepoch_len=40\ngen=%s\ntmo=2000\n' "$K" "$S5" "$X" "$G" > "$W/bad.cfg"
P=$((20000 + $$ % 20000))
node tests/cf/val_host.mjs "$C" --cfg "$W/ok.cfg" --listen $P --secs 2 > "$W/ok.out" 2>&1 || { tail -n 5 "$W/ok.out"; exit 1; }
grep -q '^core: sx_validator: participant 6 of 7 epochs 40$' "$W/ok.out" || { echo "val_smoke: no participant line"; exit 1; }
grep -q "^core: E 0 $G share 6\$" "$W/ok.out" || { echo "val_smoke: did not enter epoch 0 with share 6"; exit 1; }
grep -q '^status {"ready":1,"view":1,' "$W/ok.out" || { echo "val_smoke: no status"; exit 1; }
if node tests/cf/val_host.mjs "$C" --cfg "$W/bad.cfg" --listen $P --secs 1 > "$W/bad.out" 2>&1; then echo "val_smoke: slot 5's share was taken"; exit 1; fi
grep -q 'halt\|unreachable' "$W/bad.out" || { echo "val_smoke: slot 5's share: $(tail -n 1 "$W/bad.out")"; exit 1; }
echo "val_smoke: participant 6 of 7, epoch 0 with share 6, status ok; a wrong share refused"
