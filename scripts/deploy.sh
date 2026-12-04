#!/bin/sh
# scripts/deploy.sh: tempoflare on Cloudflare from a built tree. The core is
# built here (x86-64 Linux: the seed compiler); wrangler runs wherever its
# login is, so the steps split:
#
#   sh scripts/deploy.sh app [CORE.wasm]  assemble target/cf/deploy: worker.js,
#                                         core.wasm (default: the tl0 toy, by
#                                         scripts/cf-core.sh), wrangler.toml,
#                                         this script, and the homepage's
#                                         assets (host/ui/dist) when built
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
# lines for tf_init (newlines or \n between them), TF_COMMIT_BLOCKS (W:
# blocks a commit batches, added to TF_CONFIG as commit_blocks= unless it
# names one; default 1, every block durable on its own step, see
# docs/E2E.md), TF_CHAIN the Chain DO's name (chain; a new name starts
# a fresh chain), TF_R2 an R2 bucket to bind as BLOBS (none: no diff log,
# replicas or edge reads; the follower needs none), TF_ALARM_BUDGET_MS and
# TF_ALARM_FETCHES (one alarm's wall time and subrequests), TF_CPU_MS (the
# worker's CPU limit per invocation, paid plan; unset: the plan's default),
# TF_HEDGE_MS (a tip poll unanswered this long is sent again; unset: never),
# TF_HEDGE_CALLS (polls of at most this many calls are hedged; 3),
# TF_FETCH_TIMEOUT_MS (one upstream request at most; 30000), TF_PREFETCH
# (1: while behind, ask for the next window while this one executes),
# TF_FETCHERS (location hints of Fetcher objects that send a catch-up
# window's parts, such as enam,weur,local; binds FETCHER, migration v3),
# TF_REPLICA_METHODS (methods the edge sends to a Replica DO when R2 is
# bound; default none: the Chain DO answers every method from its own
# state and blocks, src-tl/cf/rpc.tl).
# TF_VALIDATOR=1 binds the Validator DO (VALIDATOR, class Validator: the
# Simplex validator core of scripts/cf-val-core.sh at /_tf/val/*); its
# tf_init lines (keys) are the secret TF_VAL_CONFIG, set apart with
# wrangler secret put.
# TF_P2P=1 (blocks from Tempo's p2p network as well:
# a second worker <name>-peer holds the Peer DO, which runs tempolang's
# p2p_fetch (TF_P2P_CORE, default built by scripts/cf-p2p-core.sh) over
# outbound TCP and feeds the Chain DO; the RPC poll stays as the fallback,
# at TF_CONFIG's p2p_poll_ms= while peers deliver; TF_P2P_PEERS_URL, default
# https://peers.tempo.xyz, or TF_P2P_PEERS, enodes; TF_P2P_NET,
# TF_P2P_GENESIS and TF_P2P_FORKS default to mainnet's).
# The admin token (x-tf-admin for /_tf/*) lives in ~/.tempoflare-admin-token
# on the push machine (mode 600, made by the first push) and in the worker
# as the secret TF_ADMIN_TOKEN; it is never printed.
set -eu
WRANGLER=${WRANGLER:-wrangler@4.169.1}
# mainnet (presto, chain 4217): its genesis hash and EIP-2124 forks (bN / tN
# activations, tempo crates/chainspec/src/genesis/presto.json, in
# scripts/node-follow/p2p.sh's form), for the Peer DO's Status
MAINNET_GENESIS=49d7ec7085e77bf5a403d0fcb4cfc42a4084a89dfff60477579c5e09c9e03c54
MAINNET_FORKS=b0,b0,b0,b0,b0,b0,b0,b0,b0,b0,b0,t0,t0,t0,t0,t0,t1770908400,t1770908400,t1771858800,t1773327600,t1774965600,t1777298400,t1779112800,t1781013600,t1782223200,t1783605600,t1785420000,t1786024800,t1787320800,t1789048800,t1791900000,t1793718000,t1796742000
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
  # the Peer DO's module: worker.js imports it whether or not TF_P2P binds a Peer
  if [ -n "${TF_P2P_CORE:-}" ]; then cp "$TF_P2P_CORE" "$out/p2p.wasm"; else sh "$root/scripts/cf-p2p-core.sh" "$out/p2p.wasm"; fi
  cp "$0" "$out/deploy.sh"
  cp "$root/scripts/snap-upload.sh" "$out/snap-upload.sh"
  # the homepage (host/ui, built by scripts/ui-build.sh into host/ui/dist):
  # static assets the worker serves through its ASSETS binding
  ui=
  if [ -f "$root/host/ui/dist/index.html" ]; then cp -R "$root/host/ui/dist" "$out/assets"; ui=1; fi
  # TF_CONFIG's lines (a \n in it is a line break too), commit_blocks=
  # from TF_COMMIT_BLOCKS unless TF_CONFIG has one, as one TOML string
  conf=$(printf '%b' "${TF_CONFIG:-}")
  case "$conf" in
    *commit_blocks=*) ;;
    *) conf="$conf${conf:+
}commit_blocks=${TF_COMMIT_BLOCKS:-1}" ;;
  esac
  cfg=$(printf '%s' "$conf" | awk 'BEGIN { ORS = "" } NR > 1 { print "\\n" } { gsub(/["\\]/, ""); print }')
  {
    echo "# made by scripts/deploy.sh app: core sha256 $(sha256sum "$core" | cut -c1-16), $pages pages"
    echo "name = \"${TF_NAME:-tempoflare}\""
    echo "account_id = \"$account\""
    echo 'main = "worker.js"'
    echo 'compatibility_date = "2025-11-01"'
    echo 'workers_dev = true'
    echo '[observability]'
    echo 'enabled = true'
    if [ -n "$ui" ]; then
      echo '[assets]'
      echo 'directory = "assets"'
      echo 'binding = "ASSETS"'
      echo 'run_worker_first = true'
    fi
    if [ -n "${TF_CPU_MS:-}" ]; then echo '[limits]'; echo "cpu_ms = $TF_CPU_MS"; fi
    echo '[[durable_objects.bindings]]'
    echo 'name = "CHAIN"'
    echo 'class_name = "Chain"'
    echo '[[durable_objects.bindings]]'
    echo 'name = "REPLICA"'
    echo 'class_name = "Replica"'
    if [ "${TF_P2P:-0}" = 1 ]; then
      echo '[[durable_objects.bindings]]'
      echo 'name = "PEER"'
      echo 'class_name = "Peer"'
      echo "script_name = \"${TF_NAME:-tempoflare}-peer\""
    fi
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
    if [ -n "${TF_FETCHERS:-}" ]; then
      echo '[[durable_objects.bindings]]'
      echo 'name = "FETCHER"'
      echo 'class_name = "Fetcher"'
      echo '[[migrations]]'
      echo 'tag = "v3"'
      echo 'new_sqlite_classes = ["Fetcher"]'
    fi
    if [ -n "${TF_R2:-}" ]; then
      echo '[[r2_buckets]]'
      echo 'binding = "BLOBS"'
      echo "bucket_name = \"$TF_R2\""
    fi
    echo '[vars]'
    echo "TF_RPC = \"${TF_RPC:-https://rpc.tempo.xyz}\""
    echo "TF_START = \"${TF_START:-}\""
    printf 'TF_CONFIG = "%s"\n' "$cfg" # printf: dash's echo would turn the \n into newlines
    echo "TF_CHAIN = \"${TF_CHAIN:-chain}\""
    echo "TF_MEMORY_PAGES = \"$pages\""
    echo "TF_ALARM_BUDGET_MS = \"${TF_ALARM_BUDGET_MS:-20000}\""
    echo "TF_ALARM_FETCHES = \"${TF_ALARM_FETCHES:-1000}\""
    [ -z "${TF_HEDGE_MS:-}" ] || echo "TF_HEDGE_MS = \"$TF_HEDGE_MS\""
    [ -z "${TF_HEDGE_CALLS:-}" ] || echo "TF_HEDGE_CALLS = \"$TF_HEDGE_CALLS\""
    [ -z "${TF_FETCH_TIMEOUT_MS:-}" ] || echo "TF_FETCH_TIMEOUT_MS = \"$TF_FETCH_TIMEOUT_MS\""
    [ -z "${TF_PREFETCH:-}" ] || echo "TF_PREFETCH = \"$TF_PREFETCH\""
    [ -z "${TF_SPLIT_CALLS:-}" ] || echo "TF_SPLIT_CALLS = \"$TF_SPLIT_CALLS\""
    [ -z "${TF_FETCHERS:-}" ] || echo "TF_FETCHERS = \"$TF_FETCHERS\""
    [ -z "${TF_RPC_CALLS_PER_S:-}" ] || echo "TF_RPC_CALLS_PER_S = \"$TF_RPC_CALLS_PER_S\""
    echo 'TF_IMMUTABLE_METHODS = "tf_getBlock,eth_getBlockByNumber,eth_getBlockByHash,eth_getTransactionReceipt"'
    echo "TF_REPLICA_METHODS = \"${TF_REPLICA_METHODS:-}\""
    echo 'TF_ADMIN = "0"'
    echo "TF_P2P = \"${TF_P2P:-0}\""
  } > "$out/wrangler.toml"
  if [ "${TF_P2P:-0}" = 1 ]; then
    # the Peer DO's own worker: the same worker.js, only the Peer class
    # bound here, the Chain DO reached across scripts
    {
      echo "# made by scripts/deploy.sh app (TF_P2P=1): the Peer DO of ${TF_NAME:-tempoflare}"
      echo "name = \"${TF_NAME:-tempoflare}-peer\""
      echo "account_id = \"$account\""
      echo 'main = "worker.js"'
      echo 'compatibility_date = "2025-11-01"'
      echo 'workers_dev = false'
      echo '[observability]'
      echo 'enabled = true'
      echo '[[durable_objects.bindings]]'
      echo 'name = "PEER"'
      echo 'class_name = "Peer"'
      echo '[[durable_objects.bindings]]'
      echo 'name = "CHAIN"'
      echo 'class_name = "Chain"'
      echo "script_name = \"${TF_NAME:-tempoflare}\""
      echo '[[migrations]]'
      echo 'tag = "p1"'
      echo 'new_sqlite_classes = ["Peer"]'
      echo '[vars]'
      echo "TF_CHAIN = \"${TF_CHAIN:-chain}\""
      echo 'TF_P2P = "1"'
      echo "TF_P2P_PEERS_URL = \"${TF_P2P_PEERS_URL:-https://peers.tempo.xyz}\""
      echo "TF_P2P_PEERS = \"${TF_P2P_PEERS:-}\""
      echo "TF_P2P_NET = \"${TF_P2P_NET:-4217}\""
      echo "TF_P2P_GENESIS = \"${TF_P2P_GENESIS:-$MAINNET_GENESIS}\""
      echo "TF_P2P_FORKS = \"${TF_P2P_FORKS:-$MAINNET_FORKS}\""
      echo "TF_RPC = \"${TF_RPC:-https://rpc.tempo.xyz}\""
      echo "TF_P2P_WATCH_MS = \"${TF_P2P_WATCH_MS:-100}\""
      echo "TF_P2P_BATCH = \"${TF_P2P_BATCH:-16}\""
    } > "$out/wrangler-peer.toml"
  fi
  echo "deploy: app in $out (core $(wc -c < "$core") bytes, $pages pages = $((pages / 16)) MiB)"
}

push() {
  dir=$(cd "${1:-$here}" && pwd)
  grep -q '^account_id = "[0-9a-f]\{32\}"$' "$dir/wrangler.toml" || { echo "deploy: $dir/wrangler.toml names no account_id" >&2; exit 1; }
  rm -rf "$dir/.wrangler"
  export WRANGLER_SEND_METRICS=false
  log=$(mktemp)
  npx --yes "$WRANGLER" deploy --config "$dir/wrangler.toml" 2>&1 | tee "$log"
  # TF_P2P=1: the Peer DO's worker, which binds the Chain class across
  # scripts; on a first deploy the main worker's PEER binding fails until
  # the peer worker exists, so the main worker goes up once more after it
  if [ -f "$dir/wrangler-peer.toml" ]; then
    npx --yes "$WRANGLER" deploy --config "$dir/wrangler-peer.toml" 2>&1 | grep -E 'Uploaded|Deployed|rror' || true
    grep -q 'Deployed' "$log" || npx --yes "$WRANGLER" deploy --config "$dir/wrangler.toml" 2>&1 | tee "$log"
  fi
  url=$(grep -o 'https://[^ ]*workers.dev' "$log" | head -n 1)
  rm -f "$log"
  tok=${TF_TOKEN_FILE:-$HOME/.tempoflare-admin-token}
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
