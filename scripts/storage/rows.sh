#!/bin/sh
# Turns storage scorecard results (scripts/storage/run.sh's JSON lines) into
# docs/scorecard.txt's storage lines, one per impl, dataset and metric: the
# median over the rounds (docs/ARCHITECTURE.md, "Storage scorecard").
#   scripts/storage/rows.sh <results.jsonl>...
# A line: storage <axis.metric> <impl> <dataset> <value> <unit> <group> <cold> <mem_cap>
# A metric no round measured (a cgroup counter on a host without one) is left
# out; KEEP_NULL=1 keeps it as "-". A run that failed shows ok 0.
set -eu
for f in "$@"; do
  g=$(basename "$f" .jsonl)
  jq -r --arg g "$g" '[.axis + "." + .metric, .impl, .dataset, (.value // "-" | tostring), .unit, $g, (.cold | tostring), (.mem_cap | tostring)] | @tsv' "$f"
done | awk -F '\t' -v keepnull="${KEEP_NULL:-0}" '
  { k = $1 FS $2 FS $3 FS $5 FS $6 FS $7 FS $8; if (!(k in n)) order[++m] = k
    if ($4 != "-") v[k, ++n[k]] = $4; else if (!(k in n)) n[k] = 0 }
  END { for (i = 1; i <= m; i++) { k = order[i]; split(k, f, FS); c = n[k]
      if (c == 0 && !keepnull) continue # measured by no round (cgroup counters without a cgroup): ok=0 rows say why
      if (c == 0) med = "-"
      else { for (a = 1; a <= c; a++) x[a] = v[k, a] + 0
        for (a = 1; a <= c; a++) for (b = a + 1; b <= c; b++) if (x[b] < x[a]) { t = x[a]; x[a] = x[b]; x[b] = t }
        med = (c % 2) ? x[(c + 1) / 2] : (x[c / 2] + x[c / 2 + 1]) / 2
        if (med >= 1000000 || med <= -1000000) med = sprintf("%.15g", med) } # awk prints 2.36e+10 otherwise
      printf "storage %s %s %s %s %s %s %s %s\n", f[1], f[2], f[3], med, f[4], f[5], f[6], f[7] } }'
