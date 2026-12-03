#!/bin/sh
# Runs tempoflare locally under wrangler dev (workerd, local R2, local DO
# SQLite): assembles target/cf/app from host/ and a core, then execs
# wrangler. Wrangler is a dev tool fetched by npx at a pinned version, never
# a dependency of the tree.
#
#   scripts/cf-dev.sh                 port 8787, the toy core (64 MiB memory)
#   PORT=8790 PAGES=1600 scripts/cf-dev.sh      the toy core at 100 MiB
#   TOY_MEMORY=import scripts/cf-dev.sh   the toy imports tf.memory (host-owned)
#   TF_CORE=path/to/core.wasm scripts/cf-dev.sh  a tl0c-built core
#   TF_CONFIG='up=http://127.0.0.1:9000' ...     tf_init's config
#   TF_NO_R2=1 ...                    no R2 binding (a deploy without TF_R2)
#   TF_STATE=dir ...                  where workerd persists DO SQLite and R2
#                                     (default target/cf/state; reused, so a
#                                     restart keeps state)
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
WRANGLER=${WRANGLER:-wrangler@4.169.1}
PORT=${PORT:-8787}
PAGES=${PAGES:-1024}
app=${TF_APP:-$root/target/cf/app}
state=${TF_STATE:-$root/target/cf/state}
mkdir -p "$app" "$state"
cp host/worker.js host/wrangler.toml "$app/"
# TF_NO_R2=1: no BLOBS binding, as a deploy without TF_R2 (no diff log)
if [ "${TF_NO_R2:-0}" = 1 ]; then
    awk '/^\[\[r2_buckets\]\]/ { skip = 3 } skip > 0 { skip--; next } { print }' host/wrangler.toml > "$app/wrangler.toml"
fi
# the Peer DO's module (worker.js imports it; the dev config binds no Peer)
if [ -n "${TF_P2P_CORE:-}" ]; then cp "$TF_P2P_CORE" "$app/p2p.wasm"; else sh scripts/cf-p2p-core.sh "$app/p2p.wasm" 2> /dev/null; fi
if [ -n "${TF_CORE:-}" ]; then
    cp "$TF_CORE" "$app/core.wasm"
else
    node tests/cf/toycore.mjs "$app/core.wasm" "$PAGES" ${TOY_MEMORY:-export} >&2
fi
# dev-only variables: the core's config and the admin routes
{
    printf 'TF_CONFIG="%s"\n' "${TF_CONFIG:-}"
    printf 'TF_ADMIN="1"\n'
    printf 'TF_MEMORY_PAGES="%s"\n' "$PAGES"
    # one alarm's budget (host/README.md, "The alarm loop")
    [ -z "${TF_ALARM_FETCHES:-}" ] || printf 'TF_ALARM_FETCHES="%s"\n' "$TF_ALARM_FETCHES"
    [ -z "${TF_ALARM_BUDGET_MS:-}" ] || printf 'TF_ALARM_BUDGET_MS="%s"\n' "$TF_ALARM_BUDGET_MS"
} > "$app/.dev.vars"
export WRANGLER_SEND_METRICS=false
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"
exec npx --yes "$WRANGLER" dev --config "$app/wrangler.toml" --ip 127.0.0.1 --port "$PORT" \
    --persist-to "$state" --show-interactive-dev-session=false --log-level "${LOG_LEVEL:-log}"
