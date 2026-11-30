#!/bin/sh
# Full production node link with a replacement driver; no copied classifiers,
# stub seams, modified generated modules or expected-output UPDATE path.
# usage: sh tests/node/utf8_step/run.sh <stdin-build0 compiler, e.g. seed/tlc>
set -eu
[ "$#" = 1 ] || { echo "usage: $0 <tl0c>" >&2; exit 2; }
TLC=$1
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root"
command -v timeout > /dev/null 2>&1 || { echo "utf8_step: timeout required" >&2; exit 1; }
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
trap 'exit 1' HUP INT TERM
export TMPDIR="$OUT"
unset CRYPTO_DIR STORE_DIR EXEC_DIR PC_FILES HANDLER_FILES TL_SYMS TL0C
for f in src-tl/crypto/hooks.tl src-tl/store/trie_iface.tl src-tl/exec/node_adapter.tl \
    src-tl/node/pc_abi.tl src-tl/node/pc_ip.tl src-tl/node/pc_sys.tl \
    src-tl/node/pc_vc.tl src-tl/node/pc_vc2.tl; do
    [ -r "$f" ] || { echo "utf8_step: missing production source $f" >&2; exit 1; }
done
if DRIVER="$root/tests/node/utf8_step/driver.tl" STATE_FILES=full TL0C="$TLC" \
    timeout -k 10 300 sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$OUT/utf8_step" \
    > "$OUT/build.out" 2> "$OUT/build.err"; then
    :
else
    status=$?
    echo "utf8_step: build failed (exit $status)" >&2
    cat "$OUT/build.out" "$OUT/build.err" >&2; exit 1
fi
[ ! -s "$OUT/build.err" ] || { cat "$OUT/build.err" >&2; exit 1; }
if timeout -k 5 120 "$OUT/utf8_step" < /dev/null > "$OUT/run.out" 2> "$OUT/run.err"; then
    :
else
    status=$?
    echo "utf8_step: run failed (exit $status)" >&2
    cat "$OUT/run.out" "$OUT/run.err" >&2; exit 1
fi
[ ! -s "$OUT/run.err" ] || { cat "$OUT/run.err" >&2; exit 1; }
printf 'OK\n' > "$OUT/want"
cmp -s "$OUT/want" "$OUT/run.out" || {
    echo "utf8_step: unexpected output" >&2; cat "$OUT/run.out" >&2; exit 1
}
cat "$OUT/run.out"
