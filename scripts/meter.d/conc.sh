#!/bin/sh
# The concurrency rule (docs/ARCHITECTURE.md, "Concurrency: model checking
# the real code"): every function under src-tl/ (but src-tl/tests/) that
# makes a futex call is model-checked (tests/conc/covered.txt, which
# tests/conc/run.sh COV=1 checks against the lines its passing cases reach)
# or escaped with its reason (tests/conc/unmodeled.txt). Exits 1 on one in
# neither list, or a list naming a function that makes no futex call
# (tests/conc/meter.sh --check). Ratchet: docs/ARCHITECTURE.md's
# "Concurrency ratchet:" line.
set -eu
out=$(sh tests/conc/meter.sh --check 2>&1) || { echo "$out" >&2; exit 1; }
echo "$out" | grep -v '^meter: ok'
m=$(echo "$out" | sed -n 's/^concurrency: [0-9]* futex functions, \([0-9]*\) model-checked.*/\1/p')
f=$(echo "$out" | sed -n 's/^concurrency: \([0-9]*\) futex functions.*/\1/p')
echo "meter conc_checked $m futex functions model-checked of $f (tests/conc/covered.txt)"
