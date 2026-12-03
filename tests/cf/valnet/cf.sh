#!/bin/bash
# tests/cf/valnet/cf.sh URL SECONDS: tests/cf/valnet/run.sh's devnet with
# slot 6 played by the Validator DO at URL (wrangler dev locally, or a
# deployed worker with TF_VALIDATOR=1 and TF_VAL_CONFIG set to slot 6's
# lines, OUT/slot6.cfg): resets the DO (a fresh validator for a fresh
# chain), runs the tunnel (bridge.mjs) on 127.0.0.1:8600 and the four
# native validators, then prints what each finalized and the DO's
# /_tf/val/status. env: TOKEN (the admin token file; default
# ~/.tempoflare-admin-token), NATIVE, OUT, as run.sh.
set -eu
URL=$1; SECS=${2:-120}
TOKEN=${TOKEN:-$HOME/.tempoflare-admin-token}
OUT=${OUT:-$(mktemp -d)}; export OUT; mkdir -p "$OUT"
H="x-tf-admin: $(cat "$TOKEN" 2> /dev/null || :)"
curl -fsS -m 30 -H "$H" "$URL/_tf/val/reset" > "$OUT/reset.json"
node tests/cf/valnet/bridge.mjs "$URL" --listen 8600 --token "$TOKEN" > "$OUT/bridge.log" 2>&1 &
BP=$!
trap 'kill $BP 2> /dev/null || :' EXIT INT TERM
SLOT6=none /bin/bash tests/cf/valnet/run.sh "$SECS" || :
curl -fsS -m 30 -H "$H" "$URL/_tf/val/status" > "$OUT/status.json" || :
curl -sS -m 60 -H "$H" "$URL/_tf/val/votes" > "$OUT/votes.json" 2> "$OUT/votes.err" || :
for i in 2 3 4 5; do
  echo "slot $i: finalized $(grep -c '^F' "$OUT/o$i") (to height $(grep -o ' n=[0-9]*' "$OUT/o$i" | tail -n 1 | cut -c4-)), proposed $(grep -c '^P [0-9]* [0-9]' "$OUT/o$i")"
done
echo "bridge: $(tail -n 1 "$OUT/bridge.log")"
echo "status: $(cat "$OUT/status.json" | head -c 3000)"
