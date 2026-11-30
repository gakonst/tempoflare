#!/bin/sh
# The corpus (docs/BUGS.md, docs/TYPES_LEDGER.md): bugrev, the past bugs
# put back into the real tree that the compiler (or a named test) refuses
# (tests/bugrev/NAME.rev), and corpus_open, the target corpus's rows
# (docs/TYPES_LEDGER.md, "Target corpus": bug, fix, class, lane, rule today,
# rule that rejects it, regression) with no regression yet ("-": no
# bugrev/NAME or harness/NAME case that puts the bug back and shows it
# refused). Ratchets: docs/ARCHITECTURE.md's "Corpus ratchet:" lines.
set -eu
n=$(ls tests/bugrev/*.rev 2> /dev/null | wc -l | tr -d ' ')
echo "meter bugrev $n cases past bugs the build refuses"
awk -F '|' '
/^## / { in_t = ($0 ~ /^## Target corpus/); next }
in_t && /^\| / && $2 !~ /^ *bug *$/ && $2 !~ /^ *-+ *$/ {
    n++; r = $8; gsub(/ /, "", r); if (r == "" || r == "-") open++
    by[$5] += (r == "" || r == "-")
}
END {
    for (k in by) if (by[k]) { l = k; gsub(/^ +| +$/, "", l); printf "corpus open %s %d\n", l, by[k] | "LC_ALL=C sort" }
    close("LC_ALL=C sort")
    printf "meter corpus_open %d rows of %d target corpus bugs with no regression yet\n", open, n
}' docs/TYPES_LEDGER.md
