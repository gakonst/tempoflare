#!/bin/sh
# Refinement (docs/ARCHITECTURE.md, "Refinement"): every engine step
# function (a function named on the "Refinement steps:" line, defined in a
# file the "Refinement scope:" line covers) carries @refines(REF, ABS),
# discharged by a refinement checker (src-tl/tests/refck_*.tl defines REF
# and ABS, and its .run runs the check), or @unrefined("reason"). Fails
# (exit 1) for a step function with neither, a @refines that names no
# checker function, or a refinement table that differs from the source;
# the count in scope ratchets ("Refinement ratchet: refines >= N").
set -eu
T=$METER_DIR
doc=docs/ARCHITECTURE.md
awk '
/^F / { f = $2; next }
/^r / { print "R", f, $2, $3, $4; next }
/^u / { r = $0; sub(/^u [^ ]+ /, "", r); print "U", f, $2, r; next }
' "$T/raw" > "$T/refines"
rscope=$(sed -n 's/^Refinement scope: \(.*\)$/\1/p' "$doc" | head -1)
rsteps=$(sed -n 's/^Refinement steps: \(.*\)$/\1/p' "$doc" | head -1)
: > "$T/steps"
if [ -n "$rsteps" ]; then
    rre=$(echo $rsteps | tr ' ' '|')
    while read -r f; do
        in=0
        for p in $rscope; do case $f in "$p"*) in=1 ;; esac; done
        [ $in = 1 ] || continue
        grep -oE "(^|[ )])fn ($rre)\(" "$f" | sed 's/.*fn \([A-Za-z0-9_]*\)(/\1/' | LC_ALL=C sort -u | sed "s|^|$f |" >> "$T/steps" || :
    done < "$T/files"
fi
# the checkers' functions, where REF and ABS must be defined
cat src-tl/tests/refck_*.tl 2> /dev/null | grep -oE '(^|[ )])fn [A-Za-z0-9_]+\(' | sed 's/.*fn \([A-Za-z0-9_]*\)(/\1/' | LC_ALL=C sort -u > "$T/rfns" || :
awk -v steps="$T/steps" -v fns="$T/rfns" '
BEGIN { while ((getline l < fns) > 0) have[l] = 1
        while ((getline l < steps) > 0) { split(l, a, " "); st[a[1] " " a[2]] = 1; ns++ } }
$1 == "R" { nr++; k = $2 " " $3; if (k in st) { sr++; done[k] = 1 }
            if (!($4 in have) || ($5 != "-" && !($5 in have))) printf "%s %s: @refines(%s, %s) names no refinement checker function (src-tl/tests/refck_*.tl)\n", $2, $3, $4, $5 > "/dev/stderr" }
$1 == "U" { nu++; k = $2 " " $3; if (k in st) { su++; done[k] = 1 } }
END {
    for (k in st) if (!(k in done)) { na++; printf "unannotated %s\n", k }
    printf "refines %d of %d engine step functions (%s), unrefined %d, unannotated %d; @refines anywhere %d, @unrefined anywhere %d\n", sr, ns, ns ? sprintf("%.1f%%", 100 * sr / ns) : "-", su, na, nr, nu
}' "$T/refines" > "$T/rsum" 2> "$T/rbad"
grep '^refines ' "$T/rsum" || :
rhave=$(sed -n 's/^refines \([0-9]*\) of .*/\1/p' "$T/rsum")
rok=0
if [ -n "$rsteps" ]; then
    if grep -q '^unannotated ' "$T/rsum"; then
        echo "refines: engine step functions without @refines(REF, ABS) or @unrefined(\"reason\") ($doc, Refinement):" >&2
        sed -n 's/^unannotated /  /p' "$T/rsum" >&2
        rok=1
    fi
    if [ -s "$T/rbad" ]; then
        cat "$T/rbad" >&2
        rok=1
    fi
    awk '$1 == "R" { printf "| `%s` | `%s` | `%s` | `%s` |\n", $2, $3, $4, $5 }' "$T/refines" > "$T/rrows"
    sed -n '/<!-- refines:begin -->/,/<!-- refines:end -->/p' "$doc" | grep '^| `' > "$T/doc_rrows" || :
    if ! cmp -s "$T/rrows" "$T/doc_rrows"; then
        echo "refines: the @refines functions differ from $doc's refinement table (< source, > doc):" >&2
        diff "$T/rrows" "$T/doc_rrows" >&2 || :
        rok=1
    fi
fi
# Unbounded: a @refines whose ABS a checker defines that states its proof
# holds for every depth ("// proof: unbounded" in its header); the rest of
# the checkers are bounded (exhaustive within their stated scope).
: > "$T/rubd"
for f in src-tl/tests/refck_*.tl; do
    [ -f "$f" ] || continue
    if grep -q '^// proof: unbounded' "$f"; then
        grep -oE '(^|[ )])fn [A-Za-z0-9_]+\(' "$f" | sed 's/.*fn \([A-Za-z0-9_]*\)(/\1/' >> "$T/rubd" || :
    fi
done
runb=$(awk -v u="$T/rubd" 'BEGIN { while ((getline l < u) > 0) ub[l] = 1 } $1 == "R" && ($5 in ub) { n++ } END { print n + 0 }' "$T/refines")
echo "refines: $runb @refines proven unbounded (checkers with '// proof: unbounded'), the rest bounded"
echo "meter refines ${rhave:-0} functions engine step functions with @refines in scope"
echo "meter refines_unbounded $runb functions with @refines whose checker's proof is unbounded"
exit $rok
