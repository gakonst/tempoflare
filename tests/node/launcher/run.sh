#!/bin/sh
# Raw stdin-build0 compiler, NOT the tests/crypto/tlc.sh file-list frontend.
# usage: sh tests/node/launcher/run.sh <tl0c, e.g. seed/tlc>
set -eu
[ "$#" = 1 ] || { echo "usage: $0 <stdin-build0 compiler>" >&2; exit 64; }
TLC=$(readlink -f -- "$1")
[ -x "$TLC" ] || { echo 'launcher: compiler is not executable' >&2; exit 1; }
ROOT=$(CDPATH= cd -- "$(dirname -- "$(readlink -f -- "$0")")/../../.." && pwd -P)
cd "$ROOT"
OUT=$(mktemp -d "${TMPDIR:-/tmp}/launcher-test.XXXXXX")
trap 'rm -rf -- "$OUT"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# Static composition checks do not compile, execute TL, acquire a lease, or use network.
python3 -B tests/launcher/build_contract_test.py
# Genuine production leaves, including full-u64 launcher decimal policy.
# This native gate needs the same explicit heavy authorization as this runner.
TL0C="$TLC" timeout -k 5 90 /bin/sh scripts/build0.sh -o "$OUT/checked-cases" \
  src-tl/rt.tl src-tl/sys.tl src-tl/fetch_live/bytes.tl src-tl/exec/span.tl \
  src-tl/lib/json.tl src-tl/launcher/linux.tl src-tl/launcher/config.tl \
  tests/launcher/checked_cases.tl
timeout -k 5 30 "$OUT/checked-cases"
echo 'PASS launcher bounded-kernel native edge cases'
# Preserve inherited compiler-wrapper environment exactly; no UPDATE or fallback.
timeout -k 5 90 /bin/sh scripts/node-devnet/build-launcher.sh "$TLC" "$OUT/launcher"
timeout -k 5 180 python3 -B tests/launcher/differential.py "$OUT/launcher" \
  --bootstrap "$ROOT/scripts/node-devnet/tl-validator-full.sh"
echo 'PASS launcher (20 offline shell/TL/bootstrap differential cases)'
