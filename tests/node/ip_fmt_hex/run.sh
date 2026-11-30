#!/bin/sh
# usage: sh tests/node/ip_fmt_hex/run.sh [stdin-build0 compiler] [--out NEW_DIR]
set -eu
exec python3 "$(dirname "$0")/run.py" "$@"
