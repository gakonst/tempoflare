#!/bin/sh
# Direct production ABI decoder bounds, not EVM transaction admission.
# usage: sh tests/node/abi_boundary/run.sh <stdin-build0 compiler, e.g. seed/tlc>
# Uses the normal full node sources with a replacement driver. No refs/UPDATE.
set -eu
[ "$#" = 1 ] || { echo "usage: $0 <tl0c>" >&2; exit 2; }
TLC=$1
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root"
command -v timeout > /dev/null 2>&1 || { echo "abi_boundary: timeout required" >&2; exit 1; }
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
trap 'exit 1' HUP INT TERM
# The production build stages compatibility/trace copies through mktemp.
# Keep those and the compiler adapter's temporary ELF inside this cleanup.
export TMPDIR="$OUT"
# Do not inherit external or stub source seams; use this repository's defaults.
unset CRYPTO_DIR STORE_DIR EXEC_DIR PC_FILES HANDLER_FILES TL_SYMS
for f in src-tl/crypto/hooks.tl src-tl/store/trie_iface.tl src-tl/exec/node_adapter.tl src-tl/node/pc_abi.tl; do
    [ -r "$f" ] || { echo "abi_boundary: missing production source $f" >&2; exit 1; }
done
if DRIVER="$root/tests/node/abi_boundary/driver.tl" STATE_FILES=full TL0C="${TL0C:-$TLC}" \
    timeout -k 10 300 sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$OUT/boundary" \
    > "$OUT/build.out" 2> "$OUT/build.err"; then
    :
else
    status=$?
    echo "abi_boundary: build failed (exit $status)" >&2
    cat "$OUT/build.out" "$OUT/build.err" >&2
    exit 1
fi
[ ! -s "$OUT/build.err" ] || { cat "$OUT/build.err" >&2; exit 1; }
if timeout -k 5 60 "$OUT/boundary" < /dev/null > "$OUT/run.out" 2> "$OUT/run.err"; then
    :
else
    status=$?
    echo "abi_boundary: run failed (exit $status)" >&2
    cat "$OUT/run.out" "$OUT/run.err" >&2
    exit 1
fi
[ ! -s "$OUT/run.err" ] || { cat "$OUT/run.err" >&2; exit 1; }
printf '163 0\n' > "$OUT/want"
cmp -s "$OUT/want" "$OUT/run.out" || {
    echo "abi_boundary: expected exactly 163 assertions and zero failures" >&2
    cat "$OUT/run.out" >&2
    exit 1
}
cat "$OUT/run.out"
