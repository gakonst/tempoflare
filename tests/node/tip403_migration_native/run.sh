#!/bin/sh
# usage: sh tests/node/tip403_migration_native/run.sh <stdin-build0 compiler> <canonical-source-root>
# Builds the a3d48f7 fallback and candidate with the SAME driver, production
# sources/hosts/np_abi_ok/state. No refs/UPDATE, EVM proxy or transaction.
# Run ONLY after resource-owner release and root review; merely sourcing or
# importing this file must not launch native execution.
if [ "${TIP403_MIGRATION_RUN:-}" != 1 ]; then
    echo 'tip403_migration_native: explicit TIP403_MIGRATION_RUN=1 required' >&2
    return 2 2>/dev/null || exit 2
fi
set -eu
[ "$#" = 2 ] || { echo "usage: $0 <tl0c> <canonical-source-root>" >&2; exit 2; }
TLC=$(realpath "$1")
old=$(cd "$(dirname "$0")/../../.." && pwd)
new=$(cd "$2" && pwd)
driver="$old/tests/node/tip403_migration_native/driver.tl"
[ "$old" != "$new" ] || { echo 'candidate must be a separate source tree' >&2; exit 2; }
[ "$(git -C "$old" rev-parse HEAD)" = a3d48f7c0568eeeeebe68ee287cde3ad9e531d32 ] || {
    echo 'fallback must remain pinned at a3d48f7c0568eeeeebe68ee287cde3ad9e531d32' >&2; exit 2;
}
# Reject modified tracked baseline sources, including staged changes.
git -C "$old" diff --quiet HEAD -- src-tl scripts/node-follow/build.sh tests/crypto/tlc.sh || {
    echo 'fallback production/build sources changed' >&2; exit 2;
}
# Require the active generated selector branch, not removal of fallback helpers.
sed -n '/^    if sel == 0xa783dc99 {$/,/^    }$/p' \
    "$new/src-tl/node/pc_lg_tip403_registry.tl" |
    grep -Fq 'let e = tlg_tip403_registry_migrate_transfer_policy_ids(a);' || {
    echo 'candidate generated migration selector does not call canonical batch op' >&2; exit 2;
}
command -v timeout >/dev/null 2>&1 || exit 2
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
trap 'exit 1' HUP INT TERM
export TMPDIR="$OUT"
unset CRYPTO_DIR STORE_DIR EXEC_DIR PC_FILES HANDLER_FILES TL_SYMS TL0C
printf 'driver '; sha256sum "$driver"
printf 'fallback '; git -C "$old" rev-parse HEAD
printf 'candidate '; git -C "$new" rev-parse HEAD
for lane in fallback candidate; do
    tree=$old; [ "$lane" = fallback ] || tree=$new
    for f in src-tl/crypto/hooks.tl src-tl/store/trie_iface.tl src-tl/exec/node_adapter.tl; do
        [ -r "$tree/$f" ] || { echo "missing production source $tree/$f" >&2; exit 2; }
    done
    # Full production source list, exactly as the existing ABI boundary test.
    if (cd "$tree"; DRIVER="$driver" STATE_FILES=full TL0C="$TLC" \
        timeout -k 10 600 sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$OUT/$lane") \
        >"$OUT/$lane.build.out" 2>"$OUT/$lane.build.err"; then :; else
        cat "$OUT/$lane.build.out" "$OUT/$lane.build.err" >&2; exit 1
    fi
    [ ! -s "$OUT/$lane.build.err" ] || { cat "$OUT/$lane.build.err" >&2; exit 1; }
    # Sequential, finite CPU/wall/output bounds; no compiler/node subprocess
    # survives timeout. No address-space cap: production uses sparse mmaps.
    if (ulimit -t 180; ulimit -f 2048; timeout -k 5 180 "$OUT/$lane" </dev/null) \
        >"$OUT/$lane.out" 2>"$OUT/$lane.err"; then :; else
        cat "$OUT/$lane.out" "$OUT/$lane.err" >&2; exit 1
    fi
    [ ! -s "$OUT/$lane.err" ] || { cat "$OUT/$lane.err" >&2; exit 1; }
    # 1 preactivation + 11 cases at each activated fork. No fabricated ref.
    grep -q '^E 34 [0-9][0-9]* 0$' "$OUT/$lane.out" || { cat "$OUT/$lane.out" >&2; exit 1; }
    sha256sum "$OUT/$lane" "$OUT/$lane.out"
done
cmp "$OUT/fallback.out" "$OUT/candidate.out" || {
    diff -u "$OUT/fallback.out" "$OUT/candidate.out" >&2 || :; exit 1
}
cat "$OUT/candidate.out"
echo 'tip403_migration_native: actual fallback/canonical normalized transcripts match'
