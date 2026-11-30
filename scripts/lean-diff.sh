#!/bin/sh
# The Lean semantics of tl0 (lean/, Tl0/Semantics.lean) against tl0c's
# native code: N random core-tl0 programs from SEED and mutants of
# exec/word.tl, u256.tl and lib/mem.tl, each run by the Lean evaluator and
# as the ELF $TL0C builds (with ASLR off, so the arena's mmap address is
# fixed); a divergence is minimised into OUT/div<k>.tl.
#
#   scripts/lean-diff.sh [N] [SEED] [OUT]     (defaults 200, 1, a temp dir)
#
# Needs a Lean toolchain (elan; lean/lean-toolchain pins it) on PATH or in
# ~/.elan/bin, and nothing from the network: the Lake project has no
# dependencies. Exit 0 when every compared run agreed.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
n=${1:-200}
seed=${2:-1}
out=${3:-$(mktemp -d "${TMPDIR:-/tmp}/leandiff.XXXXXX")}
tl0c=${TL0C:-$root/seed/tlc}
case $tl0c in /*) ;; *) tl0c=$root/$tl0c ;; esac
PATH=$PATH:$HOME/.elan/bin
command -v lake > /dev/null || { echo "lean-diff: no lake (install elan; lean/lean-toolchain pins the version)" >&2; exit 2; }
(cd "$root/lean" && lake build tl0lean > "$out.build.log" 2>&1) || { tail -n 20 "$out.build.log" >&2; exit 1; }
ulimit -s unlimited 2>/dev/null || :
s=$root/src-tl
exec "$root/lean/.lake/build/bin/tl0lean" fuzz "$tl0c" "$n" "$seed" "$out" "$s/exec/word.tl" "$s/u256.tl" "$s/lib/mem.tl"
