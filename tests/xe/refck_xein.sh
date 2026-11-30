#!/bin/sh
# refck_xein: the bounded refinement check of xe's intake and admission
# (src-tl/tests/refck_xein.tl) built over a STATE_FILES=xe validator's own
# source: scripts/node-devnet/build-validator.sh writes that source (its
# compiler here a no-op, KEEP_SRC keeping it), the validator's main is
# renamed and the driver appended, so every engine and node function the
# check calls is the one the validator links. A src-tl/tests NAME.files list
# cannot say this (the validator's list is generated: node/sources.sh's
# rpc_fw.tl copy with FW_XE = 1), so this script builds it and runs the
# lines of src-tl/tests/refck_xein.run (TL_HEAVY=1: and refck_xein.heavy),
# in scripts/test.sh's .run format ("!N ARGS": exit N expected).
#   tests/xe/refck_xein.sh        env: TL0C (default seed/tlc), RK_BIN (a
#                                 built checker), KEEP=1, RUNS (a run list
#                                 in place of the two)
set -u
cd "$(dirname "$0")/../.."
TL0C=${TL0C:-seed/tlc}
case $TL0C in /*) ;; *) TL0C=$(pwd)/$TL0C ;; esac
T=$(mktemp -d "${TMPDIR:-/tmp}/refck_xein.XXXXXX")
[ -n "${KEEP:-}" ] && echo "refck_xein: work directory $T" || trap 'rm -rf "$T"' EXIT INT TERM
if [ -n "${RK_BIN:-}" ]; then
  B=$RK_BIN
else
  B=$T/refck_xein
  STATE_FILES=xe KEEP_SRC="$T/val.src" sh scripts/node-devnet/build-validator.sh true "$T/val.none" > "$T/val.log" 2>&1 ||
    { echo "refck_xein: FAIL the validator's source: $(tail -n 2 "$T/val.log" | tr '\n' ' ')"; exit 1; }
  n=$(grep -c '^fn main() -> u64 {$' "$T/val.src")
  [ "$n" = 1 ] || { echo "refck_xein: FAIL the validator's source has $n mains"; exit 1; }
  { sed 's/^fn main() -> u64 {$/fn rk_vmain() -> u64 {/' "$T/val.src"; printf '\n\034'
    sed 's|^[[:space:]]*//.*$||' src-tl/tests/refck_xein.tl; printf '\n\034'; } > "$T/rk.src"
  if ! "$TL0C" build0 < "$T/rk.src" > "$B" 2> "$T/build.log"; then
    e=$(grep -m1 '^tl0c: error' "$T/build.log")
    ln=$(echo "$e" | sed -n 's/^tl0c: error [0-9]* line \([0-9]*\).*/\1/p')
    echo "refck_xein: FAIL build: ${e:-$(tail -n 2 "$T/build.log" | tr '\n' ' ')}: $(sed -n "${ln:-0}p" "$T/rk.src" | cut -c1-160)"; exit 1
  fi
  chmod +x "$B"
fi
fail=0
if [ -n "${RUNS:-}" ]; then echo "$RUNS" > "$T/runs"
else { cat src-tl/tests/refck_xein.run; [ -z "${TL_HEAVY:-}" ] || cat src-tl/tests/refck_xein.heavy; } > "$T/runs"; fi
while IFS= read -r line <&3; do
  case $line in "#"*|"") continue ;; esac
  want=0
  case $line in "!"*) want=${line%% *}; want=${want#!}; line=${line#* } ;; esac
  s0=$(date +%s%N)
  # shellcheck disable=SC2086
  "$B" $line > "$T/out" 2>&1
  code=$?
  ms=$(( ($(date +%s%N) - s0) / 1000000 ))
  if [ "$code" = "$want" ]; then
    echo "ok   refck_xein $line (exit $code, $ms ms): $(tail -n 1 "$T/out" | cut -c1-220)"
  else
    echo "FAIL refck_xein $line: exit $code, want $want ($ms ms)"; sed 's/^/  /' "$T/out" | head -n 30; fail=1
  fi
done 3< "$T/runs"
[ $fail = 0 ] && echo "refck_xein: ok"
exit $fail
