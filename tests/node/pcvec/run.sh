#!/bin/sh
# Precompile parity vectors: every tests/node/pcvec/<name>.txt (cases in the
# tl-evm-ref line protocol, oracle/evm-ref/src/main.rs) runs through the
# fee-mode statedump (handler.tl and the node precompiles src-tl/node/pc*.tl)
# and must match <name>.ref, Tempo's EVM's dump of the same cases: status,
# gas, logs and every account and slot after the transaction. Cases that call
# through a proxy contract also pin the return or revert data (the proxy
# stores success, returndatasize, keccak(returndata) and its first word).
#   sh tests/node/pcvec/run.sh TLC            check every file
#   EVM_REF=path sh tests/node/pcvec/run.sh TLC [name...]
#                                             rewrite the named refs (all
#                                             when none) from tl-evm-ref
#                                             (cargo build -p tl-evm-ref in oracle/)
#   PCVEC_ONLY='name...' sh tests/node/pcvec/run.sh TLC
#                                             check only the named files
set -eu
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$ROOT"
D=tests/node/pcvec
TD=$(mktemp -d)
# Optional failure-only evidence, never a fixture/reference override. Limit
# retained text to 32 MiB per file and require a new outside-tree directory.
if [ -n "${PCVEC_KEEP_OUT:-}" ]; then
  PCVEC_KEEP_OUT=$(realpath -m "$PCVEC_KEEP_OUT")
  case "$PCVEC_KEEP_OUT/" in "$ROOT/"*) echo "pcvec: evidence must be outside source" >&2; exit 2 ;; esac
  [ ! -e "$PCVEC_KEEP_OUT" ] || { echo "pcvec: evidence path exists" >&2; exit 2; }
fi
finish() {
  rc=$?
  trap - EXIT INT TERM
  if [ "$rc" -ne 0 ] && [ -n "${PCVEC_KEEP_OUT:-}" ]; then
    mkdir -p "$PCVEC_KEEP_OUT"
    for item in name actual labels actual-labels ref-labels compare; do
      if [ -f "$TD/$item" ] && [ "$(wc -c < "$TD/$item")" -le 33554432 ]; then
        cp "$TD/$item" "$PCVEC_KEEP_OUT/$item"
      fi
    done
  fi
  rm -rf "$TD"
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
TL0C=${1:-$ROOT/seed/tlc}
if [ $# -gt 0 ]; then shift; fi
case $TL0C in /*) ;; *) TL0C=$ROOT/$TL0C ;; esac
[ -x "$TL0C" ] || { echo "pcvec: no compiler at $TL0C" >&2; exit 2; }
NODE=$ROOT bash tests/evm/diff_fee_build.sh "$TL0C" "$TD/sd" > /dev/null
TL0C=$TL0C sh scripts/build0.sh -o "$TD/dcmp" $(bash tests/evm/files.sh src-tl/exec/drivers/diff.tl) > /dev/null
if [ -n "${EVM_REF:-}" ]; then
  if [ $# -eq 0 ]; then set -- $(cd $D && ls *.txt | sed 's/\.txt$//'); fi
  for n in "$@"; do "$EVM_REF" < "$D/$n.txt" > "$D/$n.ref"; echo "recorded $n ($(grep -c '^case' "$D/$n.ref") cases)"; done
fi
files=0; cases=0; diffs=0
for f in $D/*.txt; do
  n=$(basename "$f" .txt)
  case " ${PCVEC_ONLY:-$n} " in *" $n "*) ;; *) continue ;; esac
  printf '%s\n' "$n" > "$TD/name"
  # Keep subprocess exits visible: a pipeline would hide an sd crash behind
  # the comparator's exit status. A truncated dump must not count as parity.
  "$TD/sd" run < "$f" > "$TD/actual" || { sdrc=$?; echo "pcvec: $n: the statedump exited $sdrc" >&2; exit 1; }
  grep '^case ' "$f" > "$TD/labels"
  grep '^case ' "$TD/actual" > "$TD/actual-labels"
  grep '^case ' "$D/$n.ref" > "$TD/ref-labels"
  cmp -s "$TD/labels" "$TD/actual-labels" || { echo "pcvec: incomplete/reordered native cases in $n" >&2; exit 1; }
  cmp -s "$TD/labels" "$TD/ref-labels" || { echo "pcvec: incomplete/reordered reference cases in $n" >&2; exit 1; }
  expected=$(grep -c '^case ' "$f")
  [ "$(grep -c '^run$' "$f")" -eq "$expected" ] &&
    [ "$(grep -c '^end$' "$TD/actual")" -eq "$expected" ] &&
    [ "$(grep -c '^end$' "$D/$n.ref")" -eq "$expected" ] || {
      echo "pcvec: missing case terminators in $n" >&2; exit 1;
    }
  { cat "$TD/actual"; echo ====; cat "$D/$n.ref"; } > "$TD/compare"
  # diff.tl skips log/logs lines by default; parity includes surviving logs.
  r=$("$TD/dcmp" logs < "$TD/compare")
  last=$(printf '%s\n' "$r" | tail -n 1)
  echo "$n: $last"
  case $last in
    "CASES $expected SAME $expected DIFF 0") ;;
    *) printf '%s\n' "$r" | head -20; echo "pcvec: parity failed in $n" >&2; exit 1 ;;
  esac
  c=$(echo "$last" | sed -n 's/^CASES \([0-9]*\).*/\1/p')
  files=$((files + 1)); cases=$((cases + ${c:-0}))
done
echo "files=$files cases=$cases failing_files=$diffs"
[ $diffs -eq 0 ]
