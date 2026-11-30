#!/usr/bin/env bash
# The EVM interpreter's opcode bench (src-tl/exec/drivers/bench.tl, as
# tests/evm/bench.sh runs it) on both targets: the x86-64 ELF and the wasm
# module under node (tests/wasm/run.mjs), built by the same tlc.
#   bash tests/wasm/bench.sh [NAME ...]   default: arith stack mem mul div exp mulmod kecc sload
# Environment: TL0C (default seed/tlc), ITERS (default 1000000; exp runs
# ITERS/40), RUNS (best of, default 3). Prints per NAME: ns/op on x86, on
# wasm, and their ratio. Start-up (a 1-iteration run) is subtracted.
set -euo pipefail
cd "$(dirname "$0")/../.."
export TL0C=${TL0C:-$PWD/seed/tlc}
ITERS=${ITERS:-1000000}
RUNS=${RUNS:-3}
tmp=$(mktemp -d /tmp/tl-wbench.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
files="$(tests/evm/files.sh) src-tl/exec/drivers/bench.tl"
# shellcheck disable=SC2086
scripts/build0.sh -o "$tmp/x" $files
# shellcheck disable=SC2086
TL_TARGET=wasm scripts/build0.sh -o "$tmp/w.wasm" $files
printf '#!/bin/sh\nexec node %s/tests/wasm/run.mjs %s "$@"\n' "$PWD" "$tmp/w.wasm" > "$tmp/w"
chmod +x "$tmp/w"
[ $# -gt 0 ] || set -- arith stack mem mul div exp mulmod kecc sload
best() { # bin name n
    local b=0 s e t
    for _ in $(seq "$RUNS"); do
        s=$(date +%s%N); "$1" "$2" "$3" > "$tmp/out"; e=$(date +%s%N)
        t=$((e - s)); if [ "$b" = 0 ] || [ "$t" -lt "$b" ]; then b=$t; fi
    done
    echo "$b"
}
nsop() { # bin name iters
    local t1 t o1 o
    t1=$(best "$1" "$2" 1); read -r _ _ o1 _ _ _ _ < "$tmp/out"
    t=$(best "$1" "$2" "$3"); read -r _ _ o _ _ _ _ < "$tmp/out"
    awk -v t="$t" -v t1="$t1" -v o="$o" -v o1="$o1" 'BEGIN { printf "%.2f", (t - t1) / (o - o1) }'
}
printf '%-8s %10s %10s %7s\n' name x86-ns/op wasm-ns/op wasm/x86
for n in "$@"; do
    it=$ITERS
    [ "$n" = exp ] && it=$((ITERS / 40))
    a=$(nsop "$tmp/x" "$n" "$it")
    b=$(nsop "$tmp/w" "$n" "$it")
    awk -v n="$n" -v a="$a" -v b="$b" 'BEGIN { printf "%-8s %10.2f %10.2f %7.2f\n", n, a, b, b / a }'
done
