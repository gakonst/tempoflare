# Summary of scripts/bench-box/layout-ab.sh's results file: lines
#   <mode> <arm> <pad> <round> <value> <valid 0|1> [k=v ...]
# A mode is the results' first field, e.g. xe_kern-a20000, or
# xe_kern-a20000-p7 and xe_kern-a20000-p0 with layout-ab.sh's
# XK_PARTS="7 0", each summarized on its own. For each mode: each arm's
# mean at each pad, then the layout-only spread
# (the sd of its per-pad means, their max - min and that as a percent of
# the mean, beside noise_sd, the run-to-run sd within a pad, pooled); then
# B - A paired by (round, pad): its mean over pads (each pad weighs the
# same), a 95% interval over rounds (each round's difference averaged over
# its pads, Student t, rounds - 1 df) and one with the pad as a random
# effect (the per-pad mean differences, pads - 1 df), the change relative
# to A's mean, and a verdict from the random-effect interval (the rounds
# one with a single pad): win when the whole interval is better than 0
# (above for Mgas/s, below for the xe_* modes' ns), loss when worse, else
# noise.
#
# -v counters=1: instead, lines "<mode>-<arm>-<pad>-<round> <event> <count>"
# (perf stat's counts), averaged per mode, arm and pad over rounds, then
# per arm over pads and b / a, with derived ipc (instructions / cycles),
# ops_per_insn (ex_ret_ops / instructions), opc_miss_pct
# (op_cache_hit_miss.op_cache_miss / .all_op_cache_accesses), ic_miss_pct
# (ic_tag_hit_miss.instruction_cache_miss / .all_instruction_cache_accesses),
# fe_slot_pct (de_no_dispatch_per_slot.no_ops_from_frontend / (6 x cycles))
# and be_slot_pct (.backend_stalls / (6 x cycles)).
# usage: awk -f scripts/bench-box/layout-stats.awk <results file>
function tq(df) { # two-sided 95% Student t
  if (df <= 0) return 0
  split("12.706 4.303 3.182 2.776 2.571 2.447 2.365 2.306 2.262 2.228 2.201 2.179 2.160 2.145 2.131 2.120 2.110 2.101 2.093 2.086", T, " ")
  return df <= 20 ? T[df] : (df <= 30 ? 2.042 : 1.960)
}
function sd(s, q, k,   m, v) { if (k < 2) return 0; m = s / k; v = (q - k * m * m) / (k - 1); return v > 0 ? sqrt(v) : 0 }
function addpad(m, p) { if (!((m, p) in haspad)) { haspad[m, p] = 1; pads[m, ++np[m]] = p } }
function derive(pre, ev,   c, out) {
  out = ""; c = ev["cycles"]
  if (c > 0 && ("instructions" in ev)) out = out sprintf(" ipc=%.3f", ev["instructions"] / c)
  if (ev["instructions"] > 0 && ("ex_ret_ops" in ev)) out = out sprintf(" ops_per_insn=%.3f", ev["ex_ret_ops"] / ev["instructions"])
  if (ev["op_cache_hit_miss.all_op_cache_accesses"] > 0 && ("op_cache_hit_miss.op_cache_miss" in ev)) out = out sprintf(" opc_miss_pct=%.2f", 100 * ev["op_cache_hit_miss.op_cache_miss"] / ev["op_cache_hit_miss.all_op_cache_accesses"])
  if (ev["ic_tag_hit_miss.all_instruction_cache_accesses"] > 0 && ("ic_tag_hit_miss.instruction_cache_miss" in ev)) out = out sprintf(" ic_miss_pct=%.2f", 100 * ev["ic_tag_hit_miss.instruction_cache_miss"] / ev["ic_tag_hit_miss.all_instruction_cache_accesses"])
  if (c > 0 && ("de_no_dispatch_per_slot.no_ops_from_frontend" in ev)) out = out sprintf(" fe_slot_pct=%.2f", 100 * ev["de_no_dispatch_per_slot.no_ops_from_frontend"] / (6 * c))
  if (c > 0 && ("de_no_dispatch_per_slot.backend_stalls" in ev)) out = out sprintf(" be_slot_pct=%.2f", 100 * ev["de_no_dispatch_per_slot.backend_stalls"] / (6 * c))
  return out
}
counters == 1 {
  nf_ = split($1, f, "-"); if (nf_ < 4) next
  r = f[nf_]; p = f[nf_ - 1]; a = f[nf_ - 2]; m = f[1]; for (i = 2; i <= nf_ - 3; i++) m = m "-" f[i]
  e = $2; v = $3 + 0
  if (!(m in seen)) { seen[m] = 1; modes[++nm] = m }
  addpad(m, p)
  if (!((m, e) in hasev)) { hasev[m, e] = 1; evs[m, ++ne[m]] = e }
  cs[m, a, p, e] += v; cn[m, a, p, e]++
  next
}
$6 == 1 {
  m = $1; a = $2; p = $3; r = $4; v = $5 + 0
  if (!(m in seen)) { seen[m] = 1; modes[++nm] = m }
  addpad(m, p); if (r > maxr[m]) maxr[m] = r
  n[m, a, p]++; s[m, a, p] += v; q[m, a, p] += v * v
  val[m, a, p, r] = v; has[m, a, p, r] = 1
}
$6 != 1 && counters != 1 { bad[$1, $2]++ }
END {
  # pads in numeric order
  for (i = 1; i <= nm; i++) { m = modes[i]; for (x = 2; x <= np[m]; x++) for (y = x; y > 1 && pads[m, y - 1] + 0 > pads[m, y] + 0; y--) { t = pads[m, y]; pads[m, y] = pads[m, y - 1]; pads[m, y - 1] = t } }
  if (counters == 1) {
    for (i = 1; i <= nm; i++) {
      m = modes[i]
      for (j = 1; j <= 2; j++) {
        a = (j == 1 ? "a" : "b")
        for (k = 1; k <= ne[m]; k++) { e = evs[m, k]; tot[a, e] = 0; tn[a, e] = 0 }
        for (pi = 1; pi <= np[m]; pi++) {
          p = pads[m, pi]; line = ""; delete ev
          for (k = 1; k <= ne[m]; k++) {
            e = evs[m, k]
            if (cn[m, a, p, e] > 0) { x = cs[m, a, p, e] / cn[m, a, p, e]; ev[e] = x; line = line sprintf(" %s=%.0f", e, x); tot[a, e] += x; tn[a, e]++ }
          }
          if (line != "") printf "ctr %s %s pad=%s%s%s\n", m, a, p, line, derive("", ev)
        }
      }
      for (j = 1; j <= 2; j++) {
        a = (j == 1 ? "a" : "b"); line = ""; delete ev
        for (k = 1; k <= ne[m]; k++) { e = evs[m, k]; if (tn[a, e] > 0) { ev[e] = tot[a, e] / tn[a, e]; line = line sprintf(" %s=%.0f", e, ev[e]) } }
        printf "ctr %s %s all_pads%s%s\n", m, a, line, derive("", ev)
        for (e in ev) mean[a, e] = ev[e]
      }
      line = ""
      for (k = 1; k <= ne[m]; k++) { e = evs[m, k]; if (mean["a", e] > 0 && tn["b", e] > 0) line = line sprintf(" %s=%.4f", e, mean["b", e] / mean["a", e]) }
      printf "ctr %s b/a%s\n", m, line
      delete mean
    }
    exit
  }
  for (i = 1; i <= nm; i++) {
    m = modes[i]; lower = (m ~ /^xe/)
    for (j = 1; j <= 2; j++) {
      a = (j == 1 ? "a" : "b")
      ps = 0; pq = 0; pk = 0; mx = ""; mn = ""; wss = 0; wdf = 0; nv = 0
      for (pi = 1; pi <= np[m]; pi++) {
        p = pads[m, pi]; k = n[m, a, p] + 0
        if (k == 0) { printf "%s %s pad=%s n=0\n", m, a, p; continue }
        mu = s[m, a, p] / k; w = sd(s[m, a, p], q[m, a, p], k)
        printf "%s %s pad=%s mean=%.2f sd=%.2f n=%d\n", m, a, p, mu, w, k
        ps += mu; pq += mu * mu; pk++; nv += k
        if (mx == "" || mu > mx) mx = mu; if (mn == "" || mu < mn) mn = mu
        if (k > 1) { wss += w * w * (k - 1); wdf += k - 1 }
      }
      am[a] = pk ? ps / pk : 0
      if (pk) printf "%s %s mean=%.2f sd_pads=%.2f range=%.2f range_pct=%.2f%% noise_sd=%.2f pads=%d n=%d invalid=%d\n", m, a, am[a], sd(ps, pq, pk), mx - mn, (am[a] ? 100 * (mx - mn) / am[a] : 0), (wdf ? sqrt(wss / wdf) : 0), pk, nv, bad[m, a] + 0
    }
    # B - A per (round, pad)
    dk = 0; ds = 0; dq = 0; tp = 0
    for (pi = 1; pi <= np[m]; pi++) {
      p = pads[m, pi]; c = 0; t = 0
      for (r = 0; r <= maxr[m]; r++) if (has[m, "a", p, r] && has[m, "b", p, r]) {
        x = val[m, "b", p, r] - val[m, "a", p, r]; c++; t += x; tp++
        rs[r] += x; rc[r]++
      }
      if (c) { D = t / c; ds += D; dq += D * D; dk++; printf "%s b-a pad=%s diff=%.2f pairs=%d\n", m, p, D, c }
    }
    if (dk == 0) { printf "%s b-a pairs=0\n", m; continue }
    md = ds / dk
    hp = dk > 1 ? tq(dk - 1) * sd(ds, dq, dk) / sqrt(dk) : 0
    rk = 0; rsum = 0; rq = 0
    for (r = 0; r <= maxr[m]; r++) if (rc[r]) { y = rs[r] / rc[r]; rk++; rsum += y; rq += y * y }
    hr = rk > 1 ? tq(rk - 1) * sd(rsum, rq, rk) / sqrt(rk) : 0
    delete rs; delete rc
    h = dk > 1 ? hp : hr; k2 = dk > 1 ? dk : rk
    good = lower ? (md + h < 0) : (md - h > 0); worse = lower ? (md - h > 0) : (md + h < 0)
    v = (k2 > 1 && good) ? "win" : ((k2 > 1 && worse) ? "loss" : "noise")
    printf "%s b-a diff=%.2f pct=%+.2f%% ci95_rounds=[%.2f, %.2f] ci95_pads=[%.2f, %.2f] pairs=%d rounds=%d pads=%d better=%s verdict=%s\n", m, md, (am["a"] ? 100 * md / am["a"] : 0), md - hr, md + hr, md - hp, md + hp, tp, rk, dk, (lower ? "lower" : "higher"), v
  }
}
