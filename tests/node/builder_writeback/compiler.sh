#!/bin/sh
# Internal source adapter for the unchanged production build scripts.
# Builder: actual driver with an observing entry point. Verifier: the frozen
# pre-change import implementation, with batching also disabled at runtime.
set -eu
n=$#
while [ "$n" -gt 0 ]; do
  a=$1; shift
  case "$a" in
    src-tl/drivers/node_build.tl) a=$WB_OUT/node_build.tl ;;
    src-tl/node/import.tl)
      if [ "${WB_VERIFIER:-0}" = 1 ]; then a=$WB_OUT/import-base.tl; fi ;;
  esac
  set -- "$@" "$a"
  n=$((n - 1))
done
exec sh tests/crypto/tlc.sh "$@"
