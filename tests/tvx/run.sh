#!/bin/sh
# tvx's expected results (scripts/tvx.sh step 0): every tests/tvx/*.tl is a
# one-file tl0 program whose header names the verdict tvx must give some of
# its functions, one line each:
#
#   // tvx: NAME strict     validated with no checker fact assumed
#   // tvx: NAME assumed    validated with at least one checker fact assumed
#   // tvx: NAME ok         validated, either way
#   // tvx: NAME skip       outside tvx's fragment
#
# The program is fed to tvx as scripts/test.sh builds a one-file program
# (the file, a newline and 0x1c); a function the header does not name (or
# any function of a program with no such header) may have any verdict but
# FAIL. Prints PASS tvx/FILE or FAIL tvx/FILE: why per
# program and a total; exit 1 when any fails.
#
#   TVX=path/to/tvx sh tests/tvx/run.sh [FILE...]   (default: scripts/tvx.sh --bin)
set -u
cd "$(dirname "$0")/../.."
TVX=${TVX:-$(sh scripts/tvx.sh --bin)} || { echo "FAIL tvx: tvx does not build"; exit 1; }
[ $# -gt 0 ] || set -- tests/tvx/*.tl
T=$(mktemp -d "${TMPDIR:-/tmp}/tvxexp.XXXXXX")
trap 'rm -rf "$T"' EXIT
pass=0; fail=0
for f in "$@"; do
    b=${f##*/}; b=${b%.tl}
    { cat "$f"; printf '\n\034'; } | "$TVX" - > "$T/$b.out" 2>&1
    code=$?
    why=
    sed -n -E 's#^// tvx: ([A-Za-z0-9_]+) (strict|assumed|ok|skip)$#\1 \2#p' "$f" > "$T/$b.want"
    grep -q '^tvx: [0-9]*/[0-9]* functions validated' "$T/$b.out" || why="${why:+$why; }no summary (exit $code): $(tail -n 1 "$T/$b.out" | cut -c1-120)"
    if grep -q '^tvx: [A-Za-z0-9_]* FAIL' "$T/$b.out"; then why="${why:+$why; }$(grep -m 1 '^tvx: [A-Za-z0-9_]* FAIL' "$T/$b.out" | cut -c6-200)"; fi
    while read -r fn want; do
        l=$(grep -m 1 "^tvx: $fn \(ok\|skip\|FAIL\)" "$T/$b.out")
        case $l in
            "tvx: $fn ok ("*" assumed)") got=assumed ;;
            "tvx: $fn ok ("*) got=strict ;;
            "tvx: $fn skip"*) got=skip ;;
            "tvx: $fn FAIL"*) got=FAIL ;;
            *) got=none ;;
        esac
        case $want:$got in
            strict:strict|assumed:assumed|ok:strict|ok:assumed|skip:skip) ;;
            *) why="${why:+$why; }$fn: want $want, got $got" ;;
        esac
    done < "$T/$b.want"
    if [ -z "$why" ]; then pass=$((pass + 1)); echo "PASS tvx/$b"; else fail=$((fail + 1)); echo "FAIL tvx/$b: $why"; fi
done
echo "tvx expected results: $pass/$((pass + fail)) programs"
[ $fail = 0 ]
