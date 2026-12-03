#!/bin/sh
# scripts/deploy.sh: tempoflare on Cloudflare from a built tree. The core is
# built here (x86-64 Linux: the seed compiler); wrangler runs wherever its
# login is, so the steps split:
#
#   sh scripts/deploy.sh app [CORE.wasm]  assemble target/cf/deploy: worker.js,
#                                         core.wasm (default: the tl0 toy, by
#                                         scripts/cf-core.sh), wrangler.toml,
#                                         this script
#   sh deploy.sh push [DIR]               in that directory, on a machine with
#                                         `npx wrangler@4.169.1 login`: deploy,
#                                         set the admin token once, check
#   sh scripts/deploy.sh check URL        GET /status and eth_blockNumber
#   sh snap-upload.sh URL SNAPSHOT [CHAIN] (in the app directory) a TLSNAP02
#                                         into a full-state core (scripts/cf-full-core.sh)
#   sh scripts/deploy.sh [CORE.wasm]      app, then push (wrangler logged in here)
#
# Environment (app): TF_ACCOUNT the Cloudflare account id (required: wrangler
# otherwise uses whatever account it cached), TF_NAME worker name (tempoflare), TF_RPC upstream JSON-RPC
# (https://rpc.tempo.xyz), TF_START first height, TF_CONFIG more key=value
# lines for tf_init, TF_CHAIN the Chain DO's name (chain; a new name starts
# a fresh chain), TF_R2 an R2 bucket to bind as BLOBS (none: no diff log,
# replicas or edge reads; the follower needs none), TF_ALARM_BUDGET_MS and
# TF_ALARM_FETCHES (one alarm's wall time and subrequests), TF_CPU_MS (the
# worker's CPU limit per invocation, paid plan; unset: the plan's default),
# TF_REPLICA_METHODS (methods the edge sends to a Replica DO when R2 is
# bound; default none: the Chain DO answers every method from its own
# state and blocks, src-tl/cf/rpc.tl).
# TF_VALIDATOR=1 binds the Validator DO (VALIDATOR, class Validator: the
# Simplex validator core of scripts/cf-val-core.sh at /_tf/val/*); its
# tf_init lines (keys) are the secret TF_VAL_CONFIG, set apart with
# wrangler secret put.
# The admin token (x-tf-admin for /_tf/*) lives in ~/.tempoflare-admin-token
# on the push machine (mode 600, made by the first push) and in the worker
# as the secret TF_ADMIN_TOKEN; it is never printed.
set -eu
WRANGLER=${WRANGLER:-wrangler@4.169.1}
here=$(cd "$(dirname "$0")" && pwd)

app() {
  root=$(cd "$here/.." && pwd)
  out=${TF_APP:-$root/target/cf/deploy}
  core=${1:-}
  account=${TF_ACCOUNT:?set TF_ACCOUNT to the Cloudflare account id}
  rm -rf "$out"
  mkdir -p "$out"
  if [ -z "$core" ]; then
    core=$root/target/cf/toy-tl.wasm
    TL0C=${TL0C:-$root/seed/tlc} sh "$root/scripts/cf-core.sh" "$core"
  fi
  pages=$(node "$root/scripts/wasm-mem.mjs" "$core")
  cp "$root/host/worker.js" "$out/worker.js"
  cp "$core" "$out/core.wasm"
  cp "$0" "$out/deploy.sh"
  cp "$root/scripts/snap-upload.sh" "$out/snap-upload.sh"
  # TF_CONFIG's lines as one TOML string
  cfg=$(printf '%s' "${TF_CONFIG:-}" | awk 'BEGIN { ORS = "" } NR > 1 { print "\\n" } { gsub(/["\\]/, ""); print }')
  {
    echo "# made by scripts/deploy.sh app: core sha256 $(sha256sum "$core" | cut -c1-16), $pages pages"
    echo "name = \"${TF_NAME:-tempoflare}\""
    echo "account_id = \"$account\""
    echo 'main = "worker.js"'
    echo 'compatibility_date = "2025-11-01"'
    echo 'workers_dev = true'
    echo '[observability]'
    echo 'enabled = true'
    if [ -n "${TF_CPU_MS:-}" ]; then echo '[limits]'; echo "cpu_ms = $TF_CPU_MS"; fi
    echo '[[durable_objects.bindings]]'
    echo 'name = "CHAIN"'
    echo 'class_name = "Chain"'
    echo '[[durable_objects.bindings]]'
    echo 'name = "REPLICA"'
    echo 'class_name = "Replica"'
    echo '[[migrations]]'
    echo 'tag = "v1"'
    echo 'new_sqlite_classes = ["Chain", "Replica"]'
    if [ "${TF_VALIDATOR:-0}" = 1 ]; then
      echo '[[durable_objects.bindings]]'
      echo 'name = "VALIDATOR"'
      echo 'class_name = "Validator"'
      echo '[[migrations]]'
      echo 'tag = "v2"'
      echo 'new_sqlite_classes = ["Validator"]'
    fi
    if [ -n "${TF_R2:-}" ]; then
      echo '[[r2_buckets]]'
      echo 'binding = "BLOBS"'
      echo "bucket_name = \"$TF_R2\""
    fi
    echo '[vars]'
    echo "TF_RPC = \"${TF_RPC:-https://rpc.tempo.xyz}\""
    echo "TF_START = \"${TF_START:-}\""
    echo "TF_CONFIG = \"$cfg\""
    echo "TF_CHAIN = \"${TF_CHAIN:-chain}\""
    echo "TF_MEMORY_PAGES = \"$pages\""
    echo "TF_ALARM_BUDGET_MS = \"${TF_ALARM_BUDGET_MS:-20000}\""
    echo "TF_ALARM_FETCHES = \"${TF_ALARM_FETCHES:-1000}\""
    echo 'TF_IMMUTABLE_METHODS = "tf_getBlock,eth_getBlockByNumber,eth_getBlockByHash,eth_getTransactionReceipt"'
    echo "TF_REPLICA_METHODS = \"${TF_REPLICA_METHODS:-}\""
    echo 'TF_ADMIN = "0"'
  } > "$out/wrangler.toml"
  echo "deploy: app in $out (core $(wc -c < "$core") bytes, $pages pages = $((pages / 16)) MiB)"
}

push() {
  dir=$(cd "${1:-$here}" && pwd)
  grep -q '^account_id = "[0-9a-f]\{32\}"$' "$dir/wrangler.toml" || { echo "deploy: $dir/wrangler.toml names no account_id" >&2; exit 1; }
  rm -rf "$dir/.wrangler"
  export WRANGLER_SEND_METRICS=false
  log=$(mktemp)
  npx --yes "$WRANGLER" deploy --config "$dir/wrangler.toml" 2>&1 | tee "$log"
  url=$(grep -o 'https://[^ ]*workers.dev' "$log" | head -n 1)
  rm -f "$log"
  tok=$HOME/.tempoflare-admin-token
  if [ ! -s "$tok" ] || [ "${TF_SET_TOKEN:-0}" = 1 ]; then
    [ -s "$tok" ] || (umask 077; od -An -tx1 -N24 /dev/urandom | tr -d ' \n' > "$tok")
    npx --yes "$WRANGLER" secret put TF_ADMIN_TOKEN --config "$dir/wrangler.toml" < "$tok" > /dev/null
    echo "deploy: admin token set (in $tok)"
  fi
  [ -z "$url" ] || check "$url"
}

check() {
  url=$1
  curl -fsS -m 30 "$url/status" | head -c 2000; echo
  curl -fsS -m 30 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$url"; echo
}

case "${1:-}" in
  app) shift; app "$@" ;;
  push) shift; push "$@" ;;
  check) shift; check "$@" ;;
  *) app "$@"; push "${TF_APP:-$(cd "$here/.." && pwd)/target/cf/deploy}" ;;
esac
