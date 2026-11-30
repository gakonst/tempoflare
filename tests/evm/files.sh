#!/usr/bin/env bash
# Prints the tl-exec source list (src-tl/exec/build.d/*.list in name order),
# then any extra args (driver files). Run from the repo root.
#   tlc build0 $(tests/evm/files.sh src-tl/exec/drivers/statetest.tl) -o out
set -euo pipefail
for l in src-tl/exec/build.d/*.list; do
    sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$l"
done
for f in "$@"; do echo "$f"; done
