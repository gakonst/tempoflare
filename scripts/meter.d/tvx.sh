#!/bin/sh
# Translation validation of tl0c's x86 (docs/ARCHITECTURE.md, Verification,
# "tvx"): the functions of the disk3 validator (scripts/node-devnet/
# build-validator.sh STATE_FILES=disk3, the build0 input tvx compiles in
# process) whose code tvx validates against their source. scripts/tvx.sh
# --result reuses tvx's output kept in target/tvx/res when the input's and
# tvx's sha256 match (the gate's run, scripts/tvx.sh, leaves it there), else
# runs tvx. Meters:
#   tvx         functions validated (strict and with checker facts assumed)
#   tvx_strict  functions validated with no checker fact assumed
#   tvx_share   tenths of a percent of the validator's functions validated
# Exits 1 when tvx does not build or prints no summary; a function tvx
# fails is the gate's to refuse (scripts/tvx.sh), counted here as not
# validated.
set -eu
r=$(TL0C="${TL0C:-seed/tlc}" sh scripts/tvx.sh --result disk3) || { echo "tvx: no result for the disk3 validator (scripts/tvx.sh --result disk3)" >&2; exit 1; }
s=$(sed -n 's/^tvx: \([0-9]*\)\/\([0-9]*\) functions validated (\([0-9]*\) strict, \([0-9]*\) with checker facts assumed; \([0-9]*\) skipped, \([0-9]*\) failed; \([0-9]*\) paths).*/\1 \2 \3 \4 \5 \6 \7/p' "$r" | tail -n 1)
[ -n "$s" ] || { echo "tvx: no summary line in $r: $(tail -n 1 "$r" | cut -c1-200)" >&2; exit 1; }
# shellcheck disable=SC2086
set -- $s
[ "$2" -gt 0 ] || { echo "tvx: no functions in $r" >&2; exit 1; }
echo "tvx: disk3 validator: $1 of $2 functions validated ($3 strict, $4 with checker facts assumed; $5 skipped, $6 failed; $7 paths)"
echo "meter tvx $1 functions of the disk3 validator translation-validated (strict + assumed)"
echo "meter tvx_strict $3 functions of the disk3 validator validated with no checker fact assumed"
echo "meter tvx_share $(($1 * 1000 / $2)) tenths of a percent of the disk3 validator's $2 functions validated"
