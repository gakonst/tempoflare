#!/bin/sh
# Tree lints for the repository's own files, run by scripts/test.sh's core
# group (lint/tree) and, on trees with each bug put back, by
# tests/harness/guards.sh:
#
#   doc ends        the long, often rewritten docs end with their end line,
#                   "<!-- end: PATH; ... -->", last. Two rewrites of
#                   docs/REAL_STATE.md from a cut-off copy (e28baa34,
#                   a433e0cd8) dropped its last 2,364 and 520 lines: a doc
#                   without its end line fails. A doc with lines after its
#                   end line (rows appended at the end of the file instead of
#                   in their table, as docs/TYPES_LEDGER.md got from
#                   8202b934 on) fails too, naming them; --fix moves them
#                   above the end line, to the end of the last section, and
#                   says so (check which table they belong in).
#   merge markers   no tracked text file has a conflict marker line
#                   (0b400075: tests/node/pc/p384.sh was committed with one)
#   units copy      src-tl/units.tl declares the same domain units as
#                   src-tl/rt.tl, line for line: programs that do not list
#                   rt.tl (the store drivers and canaries) list units.tl,
#                   and a unit added to one alone broke the other's builds
#                   (9c96a0f7 declared them in rt.tl only: the store group
#                   stopped building, error 24).
#   generic env     no script takes BIN or ONLY from the environment
#                   (${BIN:-...}, ${ONLY-...}) but the few whose interface
#                   they are: scripts/test.sh and its runners select tests
#                   by ONLY, so a script reading its own input from ONLY
#                   ran under test.sh with test.sh's value (3814e95c), and
#                   a bare BIN ran whatever binary the host's environment
#                   named BIN (aa9a8fe0, 1967b171). Name the variable for
#                   what it is (FOLLOW_BIN, TL_VAL_BIN, XE_M1_INPUTS).
#
# usage: sh scripts/lint-tree.sh [--fix] [ROOT]   prints "lint-tree: ok" or
# each problem, exit 1
set -u
fix=0; [ "${1:-}" = --fix ] && { fix=1; shift; }
R=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$R"
bad=0
for f in docs/REAL_STATE.md docs/EXEC_ENGINE.md docs/ARCHITECTURE.md docs/BUGS.md docs/TYPES_LEDGER.md; do
  [ -f "$f" ] || continue
  grep -q "^<!-- end: $f[;] .*-->\$\|^<!-- end: $f -->\$" "$f" || { echo "lint-tree: $f has no end line '<!-- end: $f; add new rows and sections above this line -->' (cut off? restore its tail from git)"; bad=1; }
done
for f in docs/*.md docs/*/*.md; do
  [ -f "$f" ] || continue
  e=$(grep -n "^<!-- end: $f[;] .*-->\$\|^<!-- end: $f -->\$" "$f" | tail -n 1 | cut -d: -f1)
  [ -n "$e" ] || continue
  n=$(wc -l < "$f"); after=$((n - e))
  # blank lines after it are harmless
  [ "$after" -gt 0 ] && [ -z "$(tail -n "$after" "$f" | tr -d ' \t\n')" ] && after=0
  [ "$after" -gt 0 ] || continue
  if [ $fix = 1 ]; then
    { head -n $((e - 1)) "$f"; tail -n "$after" "$f" | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'; echo; sed -n "${e}p" "$f"; } > "$f.lint" && mv "$f.lint" "$f"
    echo "lint-tree: fixed: moved the $after lines after $f's end line above it (the end of its last section: check they belong there)"
  else
    echo "lint-tree: $f has $after lines after its end line (line $e), first: '$(sed -n "$((e + 1)),\$p" "$f" | grep -m1 . | cut -c1-80)': add new rows and sections above the end line, which stays last (sh scripts/lint-tree.sh --fix moves them)"
    bad=1
  fi
done
if git -C "$R" rev-parse --is-inside-work-tree > /dev/null 2>&1; then files=$(git -C "$R" ls-files); else files=$(find . -type f ! -path './.git/*' | sed 's|^\./||'); fi
m=$(printf '%s\n' "$files" | grep -v '^seed/\|\.gz$\|\.tgz$\|\.bin$' | tr '\n' '\0' | xargs -0 grep -lIE '^(<<<<<<< |>>>>>>> )' 2> /dev/null | head -5)
[ -z "$m" ] || { echo "lint-tree: merge conflict markers in: $(echo $m)"; bad=1; }
# generic env names: the scripts whose interface they are
genv_ok='scripts/test.sh tests/bugrev/run.sh tests/oracle/run.sh tests/launcher/reference.sh'
g=$(printf '%s\n' "$files" | grep -E '[.](sh|run|heavy)$' | while read -r f; do
  case " $genv_ok " in *" $f "*) continue ;; esac
  [ -f "$f" ] && grep -nE '[$][{](BIN|ONLY)(:?[-=?+])' "$f" | grep -v '^[0-9]*:[[:space:]]*#' | sed "s|^|$f:|" | head -2
done | head -5)
[ -z "$g" ] || { echo "lint-tree: a script takes a generic name from the environment (test.sh selects tests by ONLY; BIN is whatever the host set): $(echo "$g" | cut -c1-120 | tr '\n' ';') name it for what it is (FOLLOW_BIN, TL_VAL_BIN, XE_M1_INPUTS)"; bad=1; }
if [ -f src-tl/units.tl ] && [ -f src-tl/rt.tl ] && [ "$(grep '^unit ' src-tl/rt.tl)" != "$(grep '^unit ' src-tl/units.tl)" ]; then
  echo "lint-tree: src-tl/units.tl and src-tl/rt.tl declare different units: keep their 'unit' lines identical"; bad=1
fi
[ $bad = 0 ] && echo "lint-tree: ok"
exit $bad
