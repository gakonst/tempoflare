#!/bin/sh
# tl0c/mem.tl's verdict on a node build for tests/bugrev (test=): captures
# the build's program as tests/node/check0/run.sh does, runs tlc mem0 on it
# and prints its violations with the program line each names; exits as
# mem0 did (1: a @mem_budget failed).
# usage: sh tests/bugrev/mem0.sh validator|validator_xe|validator_disk3|follow   ($TL0C: the compiler)
set -u
TLC=${TL0C:-$PWD/seed/tlc}
case $TLC in /*) ;; *) TLC=$PWD/$TLC ;; esac
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export C0_TLC=$TLC C0_OUT=$T/p
SELF=$PWD/tests/node/check0/run.sh
case $1 in
  validator) sh scripts/node-devnet/build-validator.sh "$SELF" "$T/b" > /dev/null 2>&1 ;;
  validator_xe) STATE_FILES=xe sh scripts/node-devnet/build-validator.sh "$SELF" "$T/b" > /dev/null 2>&1 ;;
  validator_disk3) STATE_FILES=disk3 sh scripts/node-devnet/build-validator.sh "$SELF" "$T/b" > /dev/null 2>&1 ;;
  follow) sh scripts/node-follow/build.sh "$SELF" "$T/b" > /dev/null 2>&1 ;;
  *) echo "mem0.sh: unknown build $1" >&2; exit 2 ;;
esac
[ -s "$T/p.tl" ] || { echo "mem0.sh: no program captured for $1" >&2; exit 2; }
"$TLC" mem0 < "$T/p.tl" > "$T/m" 2>&1
code=$?
grep '^violation ' "$T/m" | while read -r v n l line; do
  echo "violation $n line $line: $(sed -n "${line}p" "$T/p.tl" | sed 's/^[[:space:]]*//')"
done
exit $code
