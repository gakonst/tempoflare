#!/bin/sh
# Explicit finite offline gate; no activation, compiler probing or lease.
# --compiler STDIN_COMPILER --out NEW_DIRECTORY --phase models|check0|build|all
set -eu
R=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd -P)
exec python3 -B "$R/tests/node/fetch_witness/gate.py" "$@"
