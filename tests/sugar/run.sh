#!/bin/sh
# The sugar equivalence tests (docs/HILLCLIMB.md, "Implemented: sugar"):
# every tests/sugar/X_sugar.tl must compile exactly as its hand-desugared
# twin X_plain.tl.
#   t0_*   tl0: tlc build0's ELF bytes and tlc check0's output (stdout,
#          stderr, exit) are identical; a "Runs: exit N" header runs the
#          sugared program, which must exit N
#   led_*  tl-ledger: tlc check, cost, facts and gen (its listing and its
#          code bytes) print the same, each run on the file under one name
# The reject_*.tl cases (each sugar misuse's error) are src-tl/tests/sugar.run's.
#   tests/sugar/run.sh TLC      TLC: a tlc built from src-tl/tlc.files
set -u
TLC=${1:?usage: tests/sugar/run.sh TLC}
# the tl-ledger pairs run in their own directories: TLC as an absolute path
case $TLC in /*) ;; *) TLC=$(pwd -P)/$TLC ;; esac
[ -x "$TLC" ] || { echo "FAIL sugar: no tlc at $TLC"; exit 1; }
D=$(cd "$(dirname "$0")" && pwd -P)
T=$(mktemp -d "${TMPDIR:-/tmp}/tlsugar.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "PASS sugar/$1"; }
bad() { fail=$((fail + 1)); echo "FAIL sugar/$1: $2"; }
# tl0 pairs
for s in "$D"/t0_*_sugar.tl; do
  x=$(basename "$s" _sugar.tl); p=$D/${x}_plain.tl
  [ -f "$p" ] || { bad "$x" "no ${x}_plain.tl"; continue; }
  for v in sugar plain; do
    f=$D/${x}_$v.tl
    "$TLC" build0 < "$f" > "$T/$x.$v.elf" 2> "$T/$x.$v.err"; echo "exit $?" >> "$T/$x.$v.err"
    "$TLC" check0 < "$f" > "$T/$x.$v.c0" 2>&1; echo "exit $?" >> "$T/$x.$v.c0"
  done
  if ! cmp -s "$T/$x.sugar.err" "$T/$x.plain.err"; then bad "$x build0" "diagnostics differ: $(head -c 200 "$T/$x.sugar.err" | tr '\n' ' ')"; continue; fi
  if ! cmp -s "$T/$x.sugar.elf" "$T/$x.plain.elf"; then bad "$x build0" "ELF bytes differ"; continue; fi
  if ! cmp -s "$T/$x.sugar.c0" "$T/$x.plain.c0"; then bad "$x check0" "check0 output differs"; continue; fi
  ok "$x build0+check0 ($(wc -c < "$T/$x.sugar.elf") bytes, sha256 $(sha256sum < "$T/$x.sugar.elf" | cut -c1-12))"
  want=$(sed -n 's/.*Runs: exit \([0-9]*\).*/\1/p' "$s" | head -n 1)
  if [ -n "$want" ]; then
    chmod +x "$T/$x.sugar.elf"; "$T/$x.sugar.elf" > /dev/null 2>&1; code=$?
    if [ "$code" = "$want" ]; then ok "$x run (exit $code)"; else bad "$x run" "exit $code, want $want"; fi
  fi
done
# tl-ledger pairs: each copy is named X.tl in its own directory, so the
# messages that name the file are the same
for s in "$D"/led_*_sugar.tl; do
  x=$(basename "$s" _sugar.tl); p=$D/${x}_plain.tl
  [ -f "$p" ] || { bad "$x" "no ${x}_plain.tl"; continue; }
  for v in sugar plain; do
    mkdir -p "$T/$v"; cp "$D/${x}_$v.tl" "$T/$v/$x.tl"
    ( cd "$T/$v" || exit 1
      for c in check cost facts; do "$TLC" $c "$x.tl" > "$x.$c" 2>&1; echo "exit $?" >> "$x.$c"; done
      "$TLC" gen "$x.tl" "$x.bin" > "$x.gen" 2>&1; echo "exit $?" >> "$x.gen" )
  done
  d=
  for o in check cost facts gen; do cmp -s "$T/sugar/$x.$o" "$T/plain/$x.$o" || d="$d $o"; done
  if [ -f "$T/sugar/$x.bin" ] || [ -f "$T/plain/$x.bin" ]; then cmp -s "$T/sugar/$x.bin" "$T/plain/$x.bin" || d="$d gen-bytes"; fi
  if [ -n "$d" ]; then bad "$x" "differs:$d"; else ok "$x check+cost+facts+gen ($(head -n 1 "$T/sugar/$x.check" | cut -c1-80))"; fi
done
echo "sugar: $pass passed, $fail failed"
[ "$fail" = 0 ]
