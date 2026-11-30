#!/bin/sh
# tests/conc/futex_fns.sh: every function under src-tl/ (but src-tl/tests/)
# that makes a futex call, as FILE:FUNCTION, sorted: a call of xo_wait,
# xo_wake, a raw futex syscall (syscall6(202, ...)) or a futex wrapper
# (r3s_wait, r3s_wake, imp_px_futex, bs_futex, bs_fx), outside comments.
# The wrappers themselves are not listed (their callers are the
# protocols). scripts/meter.sh and tests/conc/run.sh read it.
cd "$(dirname "$0")/../.." || exit 1
find src-tl -name '*.tl' ! -path 'src-tl/tests/*' | LC_ALL=C sort | while read -r f; do
  awk -v F="${f#src-tl/}" '
    / fn [a-z_0-9]*\(/ || /^fn [a-z_0-9]*\(/ { s = $0; sub(/^.*fn /, "", s); sub(/\(.*/, "", s); fn = s }
    {
      l = $0; sub(/\/\/.*/, "", l)
      if (l ~ /(^|[^a-z_0-9])(xo_wait|xo_wake|r3s_wait|r3s_wake|imp_px_futex|bs_futex|bs_fx)\(|syscall6\(202,/ &&
          fn !~ /^(xo_wait|xo_wake|r3s_futex|r3s_wait|r3s_wake|imp_px_futex|bs_fx|bs_futex)$/)
        print F ":" fn
    }' "$f"
done | LC_ALL=C sort -u
