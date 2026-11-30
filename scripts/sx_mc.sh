#!/bin/sh
# Build the Simplex voter model checker (src-tl/drivers/sx_mc.tl) with the
# compiler $1 and run it with the remaining arguments (sx_mc.tl's header).
# Run from the repository root; bugrev cases (tests/bugrev/sxmc_*.rev) use
# it to check a voter bug put back into consensus/simplex.tl.
set -e
TL0C=${1:?usage: scripts/sx_mc.sh TL0C [args...]}
shift
T=$(mktemp -d "${TMPDIR:-/tmp}/sxmc.XXXXXX")
trap 'rm -rf "$T"' EXIT
for f in $(bash scripts/list.sh src-tl/tests/sx_mc.files); do cat "src-tl/$f"; printf '\n\034'; done > "$T/src"
"$TL0C" build0 < "$T/src" > "$T/sx_mc"
[ -s "$T/sx_mc" ] || { echo "sx_mc: build failed"; exit 2; }
chmod +x "$T/sx_mc"
set +e
"$T/sx_mc" "$@"
