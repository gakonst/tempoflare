#!/bin/sh
# Offline CI gate; local native execution only with root's exclusive heavy GO.
# No remote/rust wrapper values or absence are changed or printed.
set -eu
[ "$#" = 1 ] || { echo "usage: $0 <real stdin-build0 compiler>" >&2; exit 64; }
R=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd -P)
C=$(readlink -f -- "$(command -v "$1")")
T=$(mktemp -d "${TMPDIR:-/tmp}/witness-ci.XXXXXXXX")
trap 'rm -rf -- "$T"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if python3 -B "$R/tests/node/witness_fix/ci.py" --compiler "$C" --out "$T/evidence"; then
  exit 0
else
  status=$?
  # Preserve the failing status; emit bounded diagnostics before EXIT cleanup.
  for log in "$T/evidence/gate.stderr" "$T/evidence/gate.stdout" "$T/evidence/work/"*.stderr; do
    [ -f "$log" ] || continue
    printf '\n--- witness_fix: %s (last 40 lines, at most 8192 bytes) ---\n' "$log" >&2
    tail -n 40 -- "$log" | tail -c 8192 >&2 || :
  done
  exit "$status"
fi
