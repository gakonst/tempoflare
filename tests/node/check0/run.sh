#!/bin/sh
# tlc check0 over the node builds: the follower (with the state stubs and
# with STATE_FILES=full) and the validator (as built and with STATE_FILES=xe). Each build script runs with this
# file as its compiler, so check0 reads exactly the build's program; every
# build must report no violation (a checked function that does what only
# @trusted may, such as exit(8) in a stub, is a violation) but 78, which
# @roots(report) dispatchers list in check0 without stopping build0.
# usage: tests/node/check0/run.sh <tlc>    (repository root; $TL0C is the
# compiler check0 runs on, default seed/tlc). Prints one line per build and
# "check0 builds=<n> fail=<f>"; exits 1 on any violation.
set -eu
if [ "${1:-}" = build0 ]; then
  shift; files=
  while [ $# -gt 0 ]; do case $1 in -o) shift 2 ;; *) files="$files $1"; shift ;; esac; done
  if [ -n "$files" ]; then for f in $files; do cat "$f"; printf '\n\034'; done; else cat; fi > "$C0_OUT.tl"
  "$C0_TLC" check0 < "$C0_OUT.tl" > "$C0_OUT.out" 2>&1 || :
  exit 1
fi
SELF=$(cd "$(dirname "$0")" && pwd)/run.sh
TLC0=${TL0C:-$PWD/seed/tlc}
case $TLC0 in /*) ;; *) TLC0=$PWD/$TLC0 ;; esac
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export C0_TLC=$TLC0
n=0; f=0
for b in follow follow_full validator validator_xe; do
  export C0_OUT=$T/$b
  case $b in
    follow) sh scripts/node-follow/build.sh "$SELF" "$T/$b.bin" > /dev/null 2>&1 || : ;;
    follow_full) STATE_FILES=full sh scripts/node-follow/build.sh "$SELF" "$T/$b.bin" > /dev/null 2>&1 || : ;;
    validator) sh scripts/node-devnet/build-validator.sh "$SELF" "$T/$b.bin" > /dev/null 2>&1 || : ;;
    validator_xe) STATE_FILES=xe sh scripts/node-devnet/build-validator.sh "$SELF" "$T/$b.bin" > /dev/null 2>&1 || : ;;
  esac
  n=$((n + 1))
  r=$(grep -c '^violation 78 ' "$T/$b.out" 2>/dev/null || :)
  v=$(grep '^violation ' "$T/$b.out" 2>/dev/null | grep -c -v '^violation 78 ' || :)
  if grep -q '^summary ' "$T/$b.out" 2>/dev/null && [ "$v" = 0 ]; then echo "$b violations 0 (roots report $r)"; else
    f=$((f + 1)); echo "$b FAIL violations $v"; grep '^violation ' "$T/$b.out" 2>/dev/null | grep -v '^violation 78 ' | head -n 5 || :
  fi
done
echo "check0 builds=$n fail=$f"
[ "$f" = 0 ]
