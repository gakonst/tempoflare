# Summary of scripts/bench-box/ab.sh's results file: lines
#   <mode> <arm> <round> <value> <valid 0|1> [k=v ...]
# For each mode, each arm's mean, sample sd and N over its valid runs, then
# B - A paired by round (rounds where both arms are valid): mean difference,
# its 95% confidence interval (Student t, N - 1 degrees of freedom) and the
# change relative to A's mean. verdict=win only when the whole interval is
# above 0, loss when below, else noise.
# usage: awk -f scripts/bench-box/stats.awk <results file>
function tq(df) { # two-sided 95% Student t
  if (df <= 0) return 0
  split("12.706 4.303 3.182 2.776 2.571 2.447 2.365 2.306 2.262 2.228 2.201 2.179 2.160 2.145 2.131 2.120 2.110 2.101 2.093 2.086", T, " ")
  return df <= 20 ? T[df] : (df <= 30 ? 2.042 : 1.960)
}
$5 == 1 {
  m = $1; a = $2; r = $3; v = $4 + 0
  if (!(m in seen)) { seen[m] = 1; modes[++nm] = m }
  n[m, a]++; s[m, a] += v; q[m, a] += v * v
  val[m, a, r] = v; has[m, a, r] = 1; if (r > maxr[m]) maxr[m] = r
}
$5 != 1 { bad[$1, $2]++ }
END {
  for (i = 1; i <= nm; i++) {
    m = modes[i]
    for (j = 1; j <= 2; j++) {
      a = (j == 1 ? "a" : "b"); k = n[m, a] + 0
      mu[a] = k ? s[m, a] / k : 0
      sd = k > 1 ? sqrt((q[m, a] - k * mu[a] * mu[a]) / (k - 1)) : 0
      if (sd != sd) sd = 0
      printf "%s %s mean=%.1f sd=%.1f n=%d invalid=%d\n", m, a, mu[a], sd, k, bad[m, a] + 0
    }
    d = 0; dq = 0; p = 0
    for (r = 0; r <= maxr[m]; r++) if (has[m, "a", r] && has[m, "b", r]) { x = val[m, "b", r] - val[m, "a", r]; d += x; dq += x * x; p++ }
    if (p == 0) { printf "%s b-a pairs=0\n", m; continue }
    md = d / p; dsd = p > 1 ? sqrt((dq - p * md * md) / (p - 1)) : 0; if (dsd != dsd) dsd = 0
    h = p > 1 ? tq(p - 1) * dsd / sqrt(p) : 0
    v = (p > 1 && md - h > 0) ? "win" : ((p > 1 && md + h < 0) ? "loss" : "noise")
    printf "%s b-a diff=%.1f ci95=[%.1f, %.1f] pct=%+.2f%% pairs=%d verdict=%s\n", m, md, md - h, md + h, (mu["a"] ? 100 * md / mu["a"] : 0), p, v
  }
}
