#!/bin/sh
# JSON reader check: builds src-tl/store/drivers/json_test.tl and diffs its
# re-serialization against Python's json.dumps(separators=(",",":"),
# ensure_ascii=False) on every vector file and on edge cases, and requires
# both to reject malformed input. The Python oracle keeps duplicate keys in
# input order (tempo_dev.json repeats "t10Time"), as the tl0 reader does.
# Usage: sh tests/store/json_test.sh   (from the repository root; TLC
# overrides the compiler path).
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
T=${TMPDIR:-/tmp}/tl-store-json.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
"$TLC" build0 src-tl/rt.tl src-tl/exec/span.tl src-tl/lib/json.tl src-tl/store/drivers/json_test.tl -o "$T/jt" >/dev/null || exit 1
cat > "$T/oracle.py" <<'EOF'
import json, sys
class Pairs(dict):
    def __init__(self, pairs):
        super().__init__(pairs)
        self.pairs = pairs
    def items(self):
        return self.pairs
data = sys.stdin.buffer.read()
try:
    v = json.loads(data.decode("utf-8"), object_pairs_hook=Pairs,
                   parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
except Exception:
    sys.exit(1)
enc = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False)
enc.c_make_encoder = None
sys.stdout.buffer.write((enc.encode(v) + "\n").encode("utf-8"))
EOF
pass=0
fail=0
run() { # run NAME FILE
    r=0
    while :; do
        "$T/jt" < "$2" > "$T/got" 2>"$T/err"; r=$?
        grep -q 'Text file busy' "$T/err" || break
    done
    python3 "$T/oracle.py" < "$2" > "$T/want"; o=$?
    if [ $o -ne 0 ]; then
        if [ $r -ne 0 ]; then pass=$((pass+1)); else echo "FAIL $1: python rejects, tl0 accepts"; fail=$((fail+1)); fi
    elif [ $r -ne 0 ]; then
        echo "FAIL $1: tl0 rejects ($(cat "$T/err")), python accepts"; fail=$((fail+1))
    elif cmp -s "$T/got" "$T/want"; then
        pass=$((pass+1))
    else
        echo "FAIL $1: output differs"; fail=$((fail+1))
    fi
}
for f in tests/store/vectors/*.json; do run "$f" "$f"; done
# Edge cases, one per line: valid ones must match Python byte for byte,
# invalid ones must be rejected by both. Numbers are chosen so Python's
# re-serialization is the input spelling (the tl0 driver copies numbers).
n=0
while IFS= read -r line; do
    n=$((n+1))
    printf '%s' "$line" > "$T/case"
    run "edge $n: $line" "$T/case"
done <<'EOF'
{}
[]
{"a":{}}
[[],[[]],[[[]]],{}]
  { "a" : [ 1 , 2 ] , "b" : null }	
"plain"
""
0
-1
123456789012345678901234567890
1.5
-0.25
true
false
null
[true,false,null,"x",{"k":[{"k":[]}]}]
"esc \" \\ \/ \b \f \n \r \t"
"\u0000\u001f\u0020\u007f"
"\u00e9\u20ac\uD83D\uDE00"
"\uFFFF\uFEFF"
"raw é € 😀 \u2028"
{"":""}
{"a":1,"a":2}
{"k\u0041":"v\u0042"}
[1,[2,[3,[4,[5,[6,[7]]]]]]]
{"a":[1,{"b":[2,{"c":[3]}]}]}
EOF
# Invalid inputs (both must reject).
for c in '' ' ' '{' '}' '[1,]' '{"a":1,}' '{"a"}' '{"a":}' '{1:2}' "{'a':1}" '[1 2]' \
         '01' '-' '1.' '.5' '1e' '+1' '-01' 'tru' 'nul' 'True' 'NaN' 'Infinity' '[NaN]' \
         '"abc' '"\x"' '"\u12"' '"\uZZZZ"' '1 2' '{}{}' '[]]' '"\a"' '//c' ; do
    printf '%s' "$c" > "$T/case"
    run "invalid: $c" "$T/case"
done
# Bytes Python accepts but strict JSON forbids are checked against fixed
# expectations: raw control bytes, invalid UTF-8 and lone surrogates.
strict() { # strict NAME PRINTF-FORMAT
    printf "$2" > "$T/case"
    if "$T/jt" < "$T/case" >/dev/null 2>&1; then echo "FAIL strict $1: accepted"; fail=$((fail+1)); else pass=$((pass+1)); fi
}
strict tab-in-string '"a\tb"'
strict newline-in-string '"a\nb"'
strict lone-high '"\\ud800"'
strict lone-low '"\\udc00"'
strict high-then-ascii '"\\ud800x"'
strict bad-utf8 '"\377"'
strict overlong '"\300\200"'
strict surrogate-utf8 '"\355\240\200"'
strict truncated-utf8 '"\342\202"'
strict above-10ffff '"\364\220\200\200"'
strict nul-byte '[\000]'
echo "json_test: $pass passed, $fail failed"
[ $fail -eq 0 ]
