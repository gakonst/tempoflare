#!/bin/sh
# Weight-balanced shards: reads "K NAME..." lines (a runner's checks in
# order, such as tests/oracle/run.sh's LIST=1 output) and prints "K S", the
# shard S (1..N) of each check. Checks go heaviest first to the lightest
# shard so far (ties: earlier check, lower shard), so every shard's sum of
# weights is close to the others'. Same input, same shards.
#
#   scripts/shard.sh WEIGHTS N
#
# WEIGHTS has "W NAME" lines (W a number, any unit, as long as the file uses
# one; NAME the rest of the line, as the runner names the check), "#"
# comments, and "W *" for a check the file does not list (default 1).
set -eu
awk -v n="$2" -v wf="$1" '
BEGIN {
  dflt = 1
  while ((getline l < wf) > 0) {
    if (l ~ /^#/ || l !~ / /) continue
    w = l; sub(/ .*/, "", w); nm = l; sub(/^[^ ]* /, "", nm)
    if (nm == "*") dflt = w + 0; else W[nm] = w + 0
  }
}
NF >= 2 {
  m++; K[m] = $1; nm = $0; sub(/^[^ ]* /, "", nm); X[m] = nm
}
END {
  for (i = 1; i <= m; i++) { O[i] = i; Y[i] = (X[i] in W) ? W[X[i]] : dflt }
  for (i = 2; i <= m; i++) {
    j = i; while (j > 1 && Y[O[j]] > Y[O[j - 1]]) { t = O[j]; O[j] = O[j - 1]; O[j - 1] = t; j-- }
  }
  for (s = 1; s <= n; s++) L[s] = 0
  for (i = 1; i <= m; i++) {
    b = 1; for (s = 2; s <= n; s++) if (L[s] < L[b]) b = s
    L[b] += Y[O[i]]; S[O[i]] = b
  }
  for (i = 1; i <= m; i++) print K[i], S[i]
}'
