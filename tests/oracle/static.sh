#!/bin/sh
# Spec mutants the compiler rejects (docs/PROPERTIES.md): each source
# mutant of tests/oracle/mutants.txt (a planted bug the oracle must catch
# at run time) applied to a copy of its program, then tlc check. A mutant
# that tlc check rejects is caught before anything runs, by a stated
# property (ensures, modifies, an invariant or a guard) or another check.
#
#   sh tests/oracle/static.sh            one line per mutant, then the count
#   sh tests/oracle/static.sh --check    fail if a mutant listed in
#                                        tests/oracle/static.txt survives
#   PROG=regex                           only programs matching it
#
# TL0C is the compiler (default seed/tlc).
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TLC=${TL0C:-$ROOT/seed/tlc}
case $TLC in /*) ;; *) TLC=$ROOT/$TLC ;; esac
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
n=0; c=0
grep '^source|' "$ROOT/tests/oracle/mutants.txt" > "$T/list"
while IFS='|' read -r kind name prog tr a b; do
  [ -z "${PROG:-}" ] || echo "$prog" | grep -Eq "$PROG" || continue
  n=$((n + 1))
  # the program with its first line equal to a replaced by b (as run.sh)
  awk -v a="$a" -v b="$b" 'done == 0 && $0 == a { print b; done = 1; next } { print } END { exit done ? 0 : 3 }' "$ROOT/$prog" > "$T/m.tl" < /dev/null
  if [ $? != 0 ]; then echo "absent $name $prog"; continue; fi
  if "$TLC" check "$T/m.tl" < /dev/null > "$T/log" 2>&1; then
    echo "missed $name $prog"
  else
    c=$((c + 1))
    echo "caught $name $prog $(grep -m1 -o 'error\[[a-z_]*\]' "$T/log")"
  fi
done < "$T/list" > "$T/out"
cat "$T/out"
echo "static: $c of $n spec mutants rejected by tlc check"
if [ "${1:-}" = --check ]; then
  bad=0
  for m in $(grep -v '^#' "$ROOT/tests/oracle/static.txt"); do
    if ! grep -q "^caught $m " "$T/out"; then
      [ -n "${PROG:-}" ] && ! grep -q " $m " "$T/out" && continue
      echo "static: FAIL: $m is listed in tests/oracle/static.txt but tlc check accepts it"; bad=1
    fi
  done
  [ $bad = 0 ] || exit 1
  echo "static: ok: every listed mutant is rejected"
fi
