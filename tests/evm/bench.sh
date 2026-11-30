#!/usr/bin/env bash
# Interpreter speed: times src-tl/exec/drivers/bench.tl programs.
#   tests/evm/bench.sh [NAME ...]     default: arith stack mem mul div exp mulmod kecc sload
# Environment: TLC (stage0 compiler), ITERS (default 1000000; exp runs ITERS/40),
# REV=<git rev> builds the EVM sources from that revision instead of the work
# tree (the bench driver always comes from the work tree), so a before/after
# pair is: REV=6285b9d tests/evm/bench.sh; tests/evm/bench.sh
# Prints: name ops ns/op Mgas/s secs. Start-up (a 1-iteration run) is
# subtracted; take the best of RUNS (default 3) runs.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
TLC=${TLC:-$HOME/pyramid-workspace/wt/tl-exec/target/release/tlc}
ITERS=${ITERS:-1000000}
RUNS=${RUNS:-3}
tmp=$(mktemp -d /tmp/tl-bench.XXXXXX)
src=$root
if [ -n "${REV:-}" ]; then
    git archive "$REV" src-tl tests/evm/files.sh | tar -x -C "$tmp"
    src=$tmp
fi
(cd "$src" && "$TLC" build0 $(tests/evm/files.sh) "$root/src-tl/exec/drivers/bench.tl" -o "$tmp/bench" >/dev/null)
[ $# -gt 0 ] || set -- arith stack mem mul div exp mulmod kecc sload
# best wall ns of RUNS runs of: bench NAME N
best() {
    local b=0 s e t
    for _ in $(seq "$RUNS"); do
        s=$(date +%s%N); "$tmp/bench" "$1" "$2" > "$tmp/out"; e=$(date +%s%N)
        t=$((e - s)); if [ "$b" = 0 ] || [ "$t" -lt "$b" ]; then b=$t; fi
    done
    echo "$b"
}
printf '%-8s %12s %8s %8s %7s\n' name ops ns/op Mgas/s secs
for n in "$@"; do
    it=$ITERS
    [ "$n" = exp ] && it=$((ITERS / 40))
    t1=$(best "$n" 1); read -r _ _ o1 _ g1 _ _ < "$tmp/out"
    t=$(best "$n" "$it"); read -r _ _ o _ g _ st < "$tmp/out"
    awk -v n="$n" -v t="$t" -v t1="$t1" -v o="$o" -v o1="$o1" -v g="$g" -v g1="$g1" -v st="$st" 'BEGIN {
        d = t - t1; printf "%-8s %12d %8.1f %8.1f %7.2f%s\n", n, o, d / (o - o1), (g - g1) / (d / 1000), t / 1e9, (st != 0 ? " (status " st ")" : "") }'
done
rm -rf "$tmp"

