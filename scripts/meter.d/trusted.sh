#!/bin/sh
# The trusted base (docs/ARCHITECTURE.md, "Checks on by default"): @trusted
# functions (a @trusted module counts as one) and their function lines, in
# all and per directory ("trusteddir"), gen0 modules' included. The goal is
# 0 @trusted under src-tl. Ratchets: "Trusted ratchet: trusted <= F" and
# "Trusted lines ratchet: trusted_lines <= L".
set -eu
awk '
function pct(a, b) { return b ? sprintf("%.1f%%", 100 * a / b) : "-" }
/^F / { d = $2; sub(/^src-tl\//, "", d); if (d ~ /\//) sub(/\/.*/, "", d); else d = "(top)"; next }
/^C / { t[d] += $4; TT += $4; N += $2 + $4 + $6; next }
/^[tm] / { tf[d]++; TF++; next }
END {
    printf "trusted functions %d, %d function lines (%s)\n", TF, TT, pct(TT, N)
    for (k in t) if (t[k] || tf[k]) printf "trusteddir %s functions %d lines %d\n", k, tf[k], t[k] | "LC_ALL=C sort"
    close("LC_ALL=C sort")
    printf "meter trusted %d functions @trusted under src-tl\n", TF
    printf "meter trusted_lines %d lines function lines of @trusted functions (%s)\n", TT, pct(TT, N)
}' "$METER_DIR/raw"
