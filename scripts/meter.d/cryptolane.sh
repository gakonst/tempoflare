#!/bin/sh
# The crypto lane's class (docs/TYPES_LEDGER.md, "Classes of the trusted
# rows"): @trusted functions in src-tl/crypto and the rows outside it that
# docs/trusted_classes.tsv gives lane crypto (byte loops and arithmetic
# cores), by class (a crypto/ row missing from the tsv is "unclassified"),
# and src-tl/crypto's trusted function lines. Ratchets: "Crypto lane
# ratchet: crypto_trusted <= F" and "Crypto lines ratchet:
# crypto_trusted_lines <= L".
set -eu
T=$METER_DIR
awk -F'\t' '
NR == FNR { if (FNR > 1 && $4 == "crypto") cls[$1 " " $2] = $3; next }
{
    split($0, q, sprintf("%c", 96))
    k = q[2] " " q[4]
    if (k in cls) c = cls[k]; else if (q[2] ~ /^src-tl\/crypto\//) c = "unclassified"; else next
    N++; by[c]++
}
END {
    s = ""
    for (c in by) s = s " " c " " by[c]
    printf "crypto lane: %d functions:%s\n", N + 0, s
    printf "meter crypto_trusted %d functions @trusted in the crypto lane\n", N + 0
}' docs/trusted_classes.tsv "$T/rows"
awk '
/^F / { c = ($2 ~ /^src-tl\/crypto\//); next }
/^C / && c { L += $4 }
END { printf "meter crypto_trusted_lines %d lines @trusted function lines in src-tl/crypto\n", L }' "$T/raw"
