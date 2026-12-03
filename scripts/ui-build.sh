#!/bin/sh
# scripts/ui-build.sh: the homepage (host/ui: React and Tempo's design
# system, @tempoxyz/ds) into host/ui/dist, the static assets
# scripts/deploy.sh ships with the worker (served through its ASSETS
# binding; host/worker.js uiRoute). Build-time only: the worker imports none
# of it, and host/ui/dist is committed so a deploy needs no npm. The page
# reads GET /blocks and GET /status from the worker and rpc.tempo.xyz from
# the browser.
#
#   sh scripts/ui-build.sh
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
cd "$R/host/ui"
[ -d node_modules ] || npm ci --no-audit --no-fund
npx vite build --logLevel warn 2>&1 | grep -v -e MODULE_LEVEL_DIRECTIVE -e 'use client' -e '^ *[│╭╰─]' -e '^ *[0-9]* │' -e 'Help: For more' -e '^$' || true
test -f dist/index.html
echo "ui-build: $(find dist -type f | wc -l) files, $(du -sk dist | cut -f1) KiB in host/ui/dist"
