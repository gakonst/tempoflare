#!/bin/sh
# Lifecycle coverage (docs/TYPESTATE.md, "Lifecycle coverage"): of the
# functions docs/lifecycle.list names (the steps of the transaction and
# block path), those a session line or a sealed or minted declaration names,
# or whose signature takes or returns a session state, a sealed type or a
# minted unit (scripts/lifecycle.awk, lexing only). Prints the share per
# stage; fails when a listed function is not defined in its file. Its
# ratchet is docs/ARCHITECTURE.md's "Lifecycle ratchet: lifecycle >= N".
# Standalone (sh scripts/meter.d/lifecycle.sh, from the repository root)
# it finds the files itself; LIFECYCLE_ALL=1 also lists every step that is
# not typed yet.
set -eu
if [ -n "${METER_DIR:-}" ] && [ -f "$METER_DIR/files" ]; then
    files=$METER_DIR/files
else
    files=$(mktemp "${TMPDIR:-/tmp}/life.XXXXXX")
    trap 'rm -f "$files"' EXIT INT TERM
    find src-tl -name '*.tl' ! -path 'src-tl/tests/*' ! -path 'src-tl/bench*' | LC_ALL=C sort > "$files"
fi
out=$(xargs awk -v list=docs/lifecycle.list -f scripts/lifecycle.awk < "$files") || { printf '%s\n' "$out" | grep '^lifecycle: FAIL' >&2; exit 1; }
if [ "${LIFECYCLE_ALL:-}" = 1 ]; then
    printf '%s\n' "$out" | grep '^lifecycle untyped ' || :
fi
printf '%s\n' "$out" | grep '^lifestage \|^lifecycle typed '
n=$(printf '%s\n' "$out" | sed -n 's/^lifetyped //p')
echo "meter lifecycle $n functions typed of docs/lifecycle.list"
