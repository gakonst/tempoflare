#!/bin/sh
# tests/conc/meter.sh [--check]: the concurrency meter (docs/ARCHITECTURE.md,
# "Concurrency: model checking the real code"), run by scripts/meter.sh.
# Every function under src-tl/ (but src-tl/tests/) that makes a futex call
# (tests/conc/futex_fns.sh) is model-checked, listed in
# tests/conc/covered.txt (which tests/conc/run.sh COV=1 checks against the
# lines its passing cases reach), or carries an escape with its reason in
# tests/conc/unmodeled.txt ("FILE:FUNCTION reason"). Prints
#   concurrency: F futex functions, M model-checked, U unmodeled, N unlisted; P protocols (harnesses)
# --check: exit 1 when a futex function is in neither list (N > 0), when a
# list names a function that makes no futex call, or when M is below
# ARCHITECTURE.md's "Concurrency ratchet: conc_checked >= K" (scripts/meter.d/conc.sh
# runs this for scripts/meter.sh).
cd "$(dirname "$0")/../.." || exit 1
T=$(mktemp -d "${TMPDIR:-/tmp}/concmeter.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
sh tests/conc/futex_fns.sh > "$T/all"
LC_ALL=C sort -u tests/conc/covered.txt > "$T/cov"
sed -n 's/^\([^ #][^ ]*\) .*/\1/p' tests/conc/unmodeled.txt | LC_ALL=C sort -u > "$T/esc"
LC_ALL=C sort -u "$T/cov" "$T/esc" > "$T/listed"
f=$(wc -l < "$T/all" | tr -d ' ')
m=$(LC_ALL=C comm -12 "$T/all" "$T/cov" | wc -l | tr -d ' ')
u=$(LC_ALL=C comm -12 "$T/all" "$T/esc" | LC_ALL=C comm -23 - "$T/cov" | wc -l | tr -d ' ')
LC_ALL=C comm -23 "$T/all" "$T/listed" > "$T/unlisted"
LC_ALL=C comm -13 "$T/all" "$T/listed" > "$T/stale"
n=$(wc -l < "$T/unlisted" | tr -d ' ')
p=$(ls src-tl/tests/mc_*.tl 2>/dev/null | wc -l | tr -d " ")
echo "concurrency: $f futex functions, $m model-checked, $u unmodeled, $n unlisted; $p harnesses (src-tl/tests/mc_*.tl)"
[ "${1:-}" = --check ] || exit 0
ok=0
if [ "$n" != 0 ]; then
  echo "meter: FAIL: futex functions neither model-checked (tests/conc/covered.txt) nor escaped with a reason (tests/conc/unmodeled.txt):" >&2
  sed 's/^/  /' "$T/unlisted" >&2
  ok=1
fi
if [ -s "$T/stale" ]; then
  echo "meter: FAIL: tests/conc/covered.txt or unmodeled.txt names functions that make no futex call (renamed or gone):" >&2
  sed 's/^/  /' "$T/stale" >&2
  ok=1
fi
want=$(sed -n 's/^Concurrency ratchet: conc_checked >= \([0-9]*\).*/\1/p' docs/ARCHITECTURE.md | head -1)
if [ -z "$want" ]; then
  echo "meter: FAIL: no 'Concurrency ratchet: conc_checked >= N' line in docs/ARCHITECTURE.md" >&2
  ok=1
elif [ "$m" -lt "$want" ]; then
  echo "meter: FAIL: $m model-checked futex functions, below the concurrency ratchet's $want (docs/ARCHITECTURE.md)" >&2
  ok=1
fi
[ $ok = 0 ] && echo "meter: ok: $m model-checked futex functions >= $want, none unlisted"
exit $ok
