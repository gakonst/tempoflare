#!/bin/sh
# usage: sh tests/node/parx_recovery/run.sh RAW_STDIN_BUILD0_COMPILER NEW_EVIDENCE_DIR
set -eu
python3 -I -B "$(dirname "$0")/check_source.py"
exec python3 -I -B "$(dirname "$0")/run.py" "$@"
