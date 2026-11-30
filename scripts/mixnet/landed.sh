#!/bin/sh
# Landed transactions from the tl validators' own logs, beside any RPC
# count (an RPC answers null for a block its ring evicted, and a script
# that drops nulls counts too few): every finalized height (an F line's
# n=, from any validator), its digest joined to the P line of the validator
# that built it (t=<txs>; none for an empty block). A block a tempo
# validator built has no P line here: counted as unmatched, its txs unknown.
# usage: scripts/mixnet/landed.sh <mixnet> [<lo> <hi> [<from_ms> <to_ms>]]
#   the logs are <mixnet>/run/v*/out (or <mixnet> itself, a log file);
#   heights lo..hi (0 0: all); from_ms..to_ms: only blocks whose P line's
#   wall clock (w=, unix ms: when it was built) is in that window, and
#   tps= over it. Prints
#   landed_log blocks=<finalized heights> txs=<n> empty=<n> unmatched=<n>
#     lo=<lowest height> hi=<highest> [tps=<txs per s over the window>]
M=$1; LO=${2:-0}; HI=${3:-0}; A=${4:-0}; E=${5:-0}
if [ -d "$M" ]; then set -- "$M"/run/v*/out; else set -- "$M"; fi
cat "$@" 2> /dev/null | awk -v lo="$LO" -v hi="$HI" -v a="$A" -v e="$E" '
  $1 == "P" && $3 ~ /^[0-9]+$/ && $5 != "r" {
    t = 0; w = ""; for (i = 5; i <= NF; i++) { if ($i ~ /^t=/) t = substr($i, 3); if ($i ~ /^w=/) w = substr($i, 3) }
    pt[$4] = t; pw[$4] = w }
  $1 == "F" {
    n = ""; bad = 0; for (i = 4; i <= NF; i++) { if ($i ~ /^n=/) n = substr($i, 3); if ($i ~ /^fail=/) bad = 1 }
    if (n != "" && !bad) f[n] = $3 }
  END {
    for (n in f) {
      n += 0; if ((lo > 0 || hi > 0) && (n < lo || n > hi)) continue
      d = f[n]
      if (!(d in pt)) { if (e == 0) { u++; nb++; if (mn == "" || n < mn) mn = n; if (n > mx) mx = n }; continue }
      if (e > 0 && (pw[d] == "" || pw[d] < a || pw[d] > e)) continue
      nb++; s += pt[d]; if (pt[d] == 0) z++
      if (mn == "" || n < mn) mn = n; if (n > mx) mx = n }
    printf "landed_log blocks=%d txs=%d empty=%d unmatched=%d lo=%d hi=%d", nb, s, z, u, mn, mx
    if (e > a) printf " tps=%.0f", s * 1000 / (e - a)
    printf "\n" }'
