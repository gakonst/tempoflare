#!/bin/sh
# Compares two nodes' answers to the same requests, call by call: each
# response's result after jq -S (key order free, every value exact), an
# error by its code only (messages differ between implementations). Prints
# one line per method, "<method> <matched>/<total>", then "rpc parity
# <matched>/<total>", and the first MAX mismatches (both answers) to stderr.
# Exits 1 on any mismatch.
# usage: scripts/node-rpc/compare.sh <requests.jsonl> <reference.jsonl> <candidate.jsonl>
# env: MAX (mismatches shown, default 5)
set -eu
Q=$1; A=$2; B=$3; MAX=${MAX:-5}
H=$(mktemp -d); trap 'rm -rf "$H"' EXIT
norm() { jq -cS 'if has("error") then {error: .error.code} else {result: .result} end' "$1"; }
norm "$A" > "$H/a"; norm "$B" > "$H/b"
jq -r .method "$Q" > "$H/m"
na=$(wc -l < "$H/a"); nb=$(wc -l < "$H/b"); nq=$(wc -l < "$H/m")
if [ "$na" != "$nq" ] || [ "$nb" != "$nq" ]; then
  echo "compare: $nq requests, $na reference and $nb candidate answers" >&2
fi
paste -d '\t' "$H/m" "$H/a" "$H/b" | awk -F '\t' -v max="$MAX" '
  { t[$1]++; if ($2 == $3) m[$1]++; else { bad++; if (bad <= max) { print "MISMATCH " NR " " $1 > "/dev/stderr"; print "  ref " substr($2, 1, 1500) > "/dev/stderr"; print "  tl  " substr($3, 1, 1500) > "/dev/stderr" } }
    tot++; if ($2 == $3) ok++ }
  END { for (k in t) printf "%s %d/%d\n", k, m[k], t[k] | "sort"; close("sort"); printf "rpc parity %d/%d\n", ok, tot; exit bad > 0 }'
