#!/bin/sh
# Explicit finite gate only; root owns source review/exclusive-heavy GO.
# Required: --compiler ABS_PATH --out NEW_EXTERNAL --phase check0|build|all
# No implicit compiler selection, source mutation or heavy-lease acquisition.
set -eu
R=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd -P)
exec python3 -B "$R/tests/node/fetch_blocks/gate.py" "$@"
