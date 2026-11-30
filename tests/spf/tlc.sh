#!/usr/bin/env bash
# tlc-compatible front for the seed compiler, for the SPF scripts written against the old
# Rust stage0 ("tlc build0 a.tl b.tl -o out"): forwards to scripts/build0.sh (seed/tlc).
#   tests/spf/tlc.sh build0 a.tl b.tl ... -o out
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
[ "${1:-}" = build0 ] || { echo "tests/spf/tlc.sh: only build0 is supported" >&2; exit 2; }
shift
out=; files=()
while [ $# -gt 0 ]; do
    if [ "$1" = -o ]; then out=$2; shift 2; else files+=("$1"); shift; fi
done
[ -n "$out" ] || { echo "tests/spf/tlc.sh: missing -o" >&2; exit 2; }
exec "$root/scripts/build0.sh" -o "$out" "${files[@]}"
