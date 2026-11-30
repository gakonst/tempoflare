#!/bin/sh
# Determinism (tl0c/det.tl; docs/HILLCLIMB.md, "Implemented: determinism" and
# "Default on: node/, exec/, store/, xe/"): function lines of @deterministic
# files and functions, less the world's seam functions (a world item of
# their own file names them) and the escaped ones, per directory; the
# escapes (@nondeterministic("why") files and functions) and their lines;
# and the files of the determinism scope that carry neither marker.
# Ratchets in docs/ARCHITECTURE.md: "Determinism ratchet: deterministic >=
# N", "Determinism escape ratchet: det_escaped <= N" and "Determinism scope
# ratchet: det_unmarked <= 0" (its directories are the "Determinism scope:"
# line's; a file there but under drivers/ that has functions and neither
# @deterministic; nor @nondeterministic("why"); is unmarked).
set -eu
scope=$(sed -n 's/^Determinism scope: \([a-z0-9 ]*\)(.*/\1/p' docs/ARCHITECTURE.md | head -1)
awk -v SCOPE="$scope" '
function pct(a, b) { return b ? sprintf("%.1f%%", 100 * a / b) : "-" }
/^F / { f = $2; d = f; sub(/^src-tl\//, "", d); if (d ~ /\//) sub(/\/.*/, "", d); else d = "(top)"; next }
/^C / { n = $2 + $4 + $6; fl = n; tot[d] += n; N += n; next }
/^D / {
    dd[d] += $2; DD += $2
    # escapes: the lines of an escaped file and of escaped functions
    if ($3 == 1) { E++; ed[d]++; XL += fl; xl[d] += fl }
    EF += $4; ef[d] += $4; XL += $5; xl[d] += $5
    SL += $6
    # the scope: every file there but drivers/ with functions has a mode
    if ((" " SCOPE " ") ~ (" " d " ") && f !~ /\/drivers\// && $7 == 0 && fl > 0) { printf "detunmarked %s\n", f; U++ }
    next
}
END {
    for (k in dd) if (dd[k] || ed[k] || ef[k]) printf "detdir %s deterministic %d of %d (%s)%s%s%s\n", k, dd[k], tot[k], pct(dd[k], tot[k]), (ed[k] ? sprintf(", escapes %d", ed[k]) : ""), (ef[k] ? sprintf(", escaped functions %d", ef[k]) : ""), ((ed[k] || ef[k]) ? sprintf(", escaped lines %d", xl[k]) : "") | "LC_ALL=C sort"
    close("LC_ALL=C sort")
    printf "meter deterministic %d lines %s of function lines (seams %d lines)\n", DD, pct(DD, N), SL
    printf "meter det_escaped %d lines escaped: %d files, %d functions\n", XL, E, EF
    printf "meter det_unmarked %d files in the determinism scope (%s) without @deterministic; or @nondeterministic\n", U, SCOPE
}' "$METER_DIR/raw"
