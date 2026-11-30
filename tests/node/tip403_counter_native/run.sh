#!/bin/sh
# Explicit root heavy-lane GO is external to this finite runner.
# usage: TIP403_COUNTER_RUN=1 sh run.sh <stdin compiler> <clean-main656> <candidate> <new evidence dir>
# Does not generate, rewrite refs, update metrics, publish or acquire compute.
if [ "${TIP403_COUNTER_RUN:-}" != 1 ]; then
    echo 'tip403_counter_native: explicit TIP403_COUNTER_RUN=1 required' >&2
    exit 2
fi
set -eu
[ "$#" = 4 ] || { echo "usage: $0 <tl0c> <baseline656> <candidate> <new-out>" >&2; exit 2; }
# One whole-run wall budget, including both fresh builds. No selective retry.
if [ "${TIP403_COUNTER_BOUNDED:-}" != 1 ]; then
    exec timeout -k 5 420 env TIP403_COUNTER_BOUNDED=1 sh "$0" "$@"
fi
TLC=$(realpath "$1"); base=$(realpath "$2"); candidate=$(realpath "$3")
OUT=$(realpath -m "$4")
self=$(cd "$(dirname "$0")" && pwd); driver="$self/driver.tl"
[ "$base" != "$candidate" ] || { echo 'separate source roots required' >&2; exit 2; }
for root in "$base" "$candidate"; do
    case "$OUT/" in "$root/"*) echo 'evidence must be outside source' >&2; exit 2;; esac
    [ "$(git -C "$root" rev-parse HEAD)" = 9b29e3b124db5ae00bfbd1d2c2cfc12cf18de098 ] || {
        echo 'both trees must be based on merged-main656; re-review before rebasing' >&2; exit 2;
    }
done
[ ! -e "$OUT" ] || { echo 'evidence path already exists' >&2; exit 2; }
# Reject tracked or untracked production/build overlays in the baseline.
[ -z "$(git -C "$base" status --porcelain --untracked-files=all -- src-tl examples scripts tests/crypto/tlc.sh)" ] || {
    echo 'baseline production/build sources are not clean' >&2; exit 2;
}
# Candidate production delta must stay inside the reviewed four files.
git -C "$candidate" diff --name-only HEAD -- src-tl examples scripts tests/crypto/tlc.sh |
    grep -Ev '^(examples/precompiles/tip403_registry.tl|src-tl/node/pc_sys.tl|src-tl/node/pc_tip20.tl|src-tl/node/pc_lg_tip403_registry.tl)$' > /dev/null && {
        echo 'unexpected candidate production delta' >&2; exit 2;
    }
[ -z "$(git -C "$candidate" ls-files --others --exclude-standard -- src-tl examples scripts tests/crypto/tlc.sh)" ] || {
    echo 'unexpected untracked candidate production source' >&2; exit 2;
}
grep -q '^fn tlg_tip403_registry_do_get_policy_id_counter() -> u64 {' \
    "$candidate/src-tl/node/pc_lg_tip403_registry.tl" || {
    echo 'genuine generation must precede native parity' >&2; exit 2;
}
mkdir -p "$OUT/tmp"
# Preserve evidence on failure, timeout or interruption. Root owns cleanup.
exec >"$OUT/run.log" 2>&1
printf 'baseline '; git -C "$base" rev-parse HEAD
printf 'candidate-base '; git -C "$candidate" rev-parse HEAD
sha256sum "$TLC" "$driver" "$self/run.sh" > "$OUT/inputs.sha256"
git -C "$candidate" diff HEAD -- src-tl examples > "$OUT/candidate.diff"
# Keep wrapper presence/value exactly; quoted argv only, never eval or log.
export SHIPPY_REMOTE_BUILD=0
set -- env -i PATH="$PATH" HOME="$HOME" TMPDIR="$OUT/tmp" SHIPPY_REMOTE_BUILD=0
if [ "${SHIPPY_REMOTE+x}" = x ]; then
    set -- "$@" "SHIPPY_REMOTE=$SHIPPY_REMOTE"
fi
if [ "${CARGO_BUILD_RUSTC_WRAPPER+x}" = x ]; then
    set -- "$@" "CARGO_BUILD_RUSTC_WRAPPER=$CARGO_BUILD_RUSTC_WRAPPER"
fi
if [ "${RUSTC_WRAPPER+x}" = x ]; then
    set -- "$@" "RUSTC_WRAPPER=$RUSTC_WRAPPER"
fi
for lane in baseline candidate; do
    tree=$base; [ "$lane" = baseline ] || tree=$candidate
    (cd "$tree"; git ls-files src-tl examples scripts tests/crypto/tlc.sh |
        xargs sha256sum) > "$OUT/$lane.sources.sha256"
    # Other compiler/source seams stay clean; preserve only wrappers above.
    # Full production crypto/store/exec/pc/ABI sources in both arms.
    (cd "$tree"; "$@" \
        DRIVER="$driver" STATE_FILES=full TL0C="$TLC" \
        timeout -k 3 180 sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$OUT/$lane") \
        >"$OUT/$lane.build.out" 2>"$OUT/$lane.build.err"
    [ ! -s "$OUT/$lane.build.err" ] || { cat "$OUT/$lane.build.err"; exit 1; }
    (ulimit -t 10; ulimit -f 16384;
        env -i PATH="$PATH" HOME="$HOME" timeout -k 3 10 "$OUT/$lane" </dev/null) \
        >"$OUT/$lane.out" 2>"$OUT/$lane.err"
    [ ! -s "$OUT/$lane.err" ] || { cat "$OUT/$lane.err"; exit 1; }
    grep -q '^E 698 [0-9][0-9]* 0$' "$OUT/$lane.out"
    [ "$(grep -c '^C ' "$OUT/$lane.out")" = 698 ]
    [ "$(grep -c '^T ' "$OUT/$lane.out")" = 4 ]
    ! grep -q '^F ' "$OUT/$lane.out"
    sha256sum "$OUT/$lane" "$OUT/$lane.out" >> "$OUT/results.sha256"
done
cmp "$OUT/baseline.out" "$OUT/candidate.out" || {
    diff -u "$OUT/baseline.out" "$OUT/candidate.out" > "$OUT/parity.diff" || :
    echo 'FAIL: normalized production transcripts differ'; exit 1;
}
echo 'PASS: merged-main656/candidate actual production transcripts match (698 calls)'
