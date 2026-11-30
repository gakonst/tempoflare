#!/bin/sh
# Domain units (tl0c/units.tl un_meter0, error 148; docs/ARCHITECTURE.md,
# "Domain units by default"): in node/, exec/, store/, xe/, consensus/ and
# net/ (gen0 modules aside), the globals, parameters and results whose names
# say they hold a domain quantity: typed (they carry a unit), escaped (a
# counted unitless item with its reason) or untyped. Each untyped one is
# error 148, printed as "error 148 FILE:LINE NAME". Two meters: units_typed
# (its ratchet only rises) and units_untyped (its ratchet is 0).
set -eu
awk '
/^F / { f = $2; g = ($3 == "G"); s = (f ~ /^src-tl\/(node|exec|store|xe|consensus|net)\//); d = f; sub(/^src-tl\//, "", d); sub(/\/.*/, "", d); next }
/^U / && s && !g { ty += $2; es += $3; un += $4; dt[d] += $2; de[d] += $3; du[d] += $4; next }
/^V / && s && !g { printf "error 148 %s:%s %s has no unit (or unitless escape)\n", f, $2, $3 }
END {
    n = ty + es + un
    for (k in dt) printf "unitsdir %s typed %d escaped %d untyped %d\n", k, dt[k], de[k], du[k] | "LC_ALL=C sort"
    close("LC_ALL=C sort")
    printf "meter units_typed %d declarations %s of %d domain-named, %d escaped\n", ty, n ? sprintf("%.1f%%", 100 * ty / n) : "-", n, es
    printf "meter units_untyped %d declarations without a unit or an escape (error 148)\n", un
}' "$METER_DIR/raw"
