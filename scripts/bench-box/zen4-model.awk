# Prices instructions with tl0c's machine description and sets the model
# against measured counts (scripts/bench-box/model-check.sh, class-mix.sh).
# Input: objdump -D lines ("  addr:<tab>bytes<tab>instruction").
# -v md=      the machine description (src-tl/tl0c/target_zen4.tl): its
#             TZ_C_* issue costs (hundredths of a cycle); the TZ_K_* classes
#             from -v kd= (default src-tl/x86dec.tl beside md's tl0c/)
# -v syms=    tlc build0 syms (address name, sorted)
# -v insns=   tlc build0 insns ("fn <name> line L ins N cyc C ..."), optional
# -v ips=     optional "ip event count" lines (perf samples x period): with
#             them the per-function and per-class tables of model against
#             measured cycles (model-check); without them each function's
#             static class mix and its model CPI (class-mix)
# -v out=     directory for fn.tsv and class.tsv; -v top= rows printed
function hex(s,   i, c, v) { v = 0; s = tolower(s); sub(/^0x/, "", s)
  for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)) - 1; if (c < 0) break; v = v * 16 + c }
  return v }
function fn_of(a,   lo, hi, mid) { if (a < SA[1] || a > SEND) return "[jit]"; lo = 1; hi = NS
  while (lo < hi) { mid = int((lo + hi + 1) / 2); if (SA[mid] <= a) lo = mid; else hi = mid - 1 }
  return SN[lo] }
# target_zen4.tl's TZ_K_* classes (the comment beside each says what it holds)
function cls(t,   a, m, ops, mem, dst) {
  split(t, a, " "); m = a[1]
  if (m ~ /^rep/) return K["STR"]
  if (m ~ /^(lock|data16|cs|ds|es|ss|notrack|bnd|addr32)$/) { m = a[2]; sub(/^[^ ]+ +/, "", t) }
  ops = t; sub(/^[^ ]+ */, "", ops); gsub(/ /, "", ops); sub(/#.*/, "", ops)
  if (m == "(bad)") return K["UNK"]
  if (m ~ /^(nop|ud2|prefetch|endbr)/) return K["NOP"]
  if (m == "syscall") return K["SYS"]
  if (m ~ /^(mfence|lfence|sfence|rdtsc|cpuid|xgetbv)$/) return K["SER"]
  if (m == "pause") return K["PAUSE"]
  if (ops ~ /%[xyz]mm|%k[0-7]/ || m ~ /^v/) return K["VEC"]
  if (ops ~ /%es:/) return K["STR"]
  gsub(/\([^)]*\)/, "M", ops); mem = (ops ~ /M/)
  if (m ~ /^push/) return K["PUSH"]
  if (m ~ /^pop/) return K["POP"]
  if (m ~ /^call/) return (ops ~ /^\*/) ? K["ICALL"] : K["CALL"]
  if (m ~ /^ret/) return K["RET"]
  if (m ~ /^jmp/) return K["JMP"]
  if (m ~ /^j/) return K["JCC"]
  if (m ~ /^lea/) return K["LEA"]
  if (m ~ /^i?div/) return K["DIV"]
  if (m ~ /^(i?mul|mulx)/) return K["MUL"]
  if (m ~ /^mov/) { dst = ops; sub(/.*,/, "", dst); if (dst ~ /M/) return K["STORE"]; return mem ? K["LOAD"] : K["ALU"] }
  if (m ~ /^set/) return mem ? K["STORE"] : K["ALU"]
  if (m ~ /^(shl|shr|sar|sal|rol|ror|rcl|rcr|bswap|shld|shrd)/) return mem ? K["LDOP"] : K["SHIFT"]
  return mem ? K["LDOP"] : K["ALU"] }
# a VEX wide form's or a serializing form's own issue cost in hundredths
# (target_zen4.tl TZ_FC_*, as tl0c/cost.tl ic_icost prices it: a memory
# source adds its load's), or -1 for any other instruction (its class
# prices it; movnti is a mov to memory: TZ_K_STORE, as tz_kform)
function fcost(t,   a, m, ops, w, mem, dst, f) {
  split(t, a, " "); m = a[1]
  if (m ~ /^(mfence|lfence|sfence|rdtsc|cpuid|xgetbv)$/) return FC[toupper(m)]
  ops = t; sub(/^[^ ]+ */, "", ops); gsub(/ /, "", ops); sub(/#.*/, "", ops)
  if (ops ~ /%zmm|%k[0-7]|\{/) return -1
  if (ops ~ /%ymm/) w = "V"; else if (ops ~ /%xmm/) w = "X"; else return -1
  mem = (ops ~ /\(/)
  if (m == "vmovdqu") { if (!mem) return -1; dst = ops; sub(/.*,/, "", dst); return FC[w (dst ~ /\(/ ? "STORE" : "LOAD")] }
  if (m == "vpxor") f = "PXOR"; else if (m == "vpor") f = "POR"; else if (m == "vpcmpeqb") f = "PCMPEQB"; else if (m == "vptest") f = "PTEST"
  else if (m == "vpmovmskb" && !mem) f = "PMOVMSKB"; else return -1
  return FC[w f] + (mem ? FC[w "LOAD"] : 0) }
BEGIN {
  if (top == "") top = 30
  while ((getline l < md) > 0) {
    if (l ~ /^const TZ_K_[A-Z0-9]+ = [0-9]+;/) { split(l, x, /[ ;=]+/); k = x[2]; sub(/^TZ_K_/, "", k); K[k] = x[3] + 0; KN[x[3] + 0] = k }
    if (l ~ /^const TZ_C_[A-Z0-9]+ = [0-9]+;/) { split(l, x, /[ ;=]+/); k = x[2]; sub(/^TZ_C_/, "", k); C[k] = x[3] + 0 }
    if (l ~ /^const TZ_FC_[A-Z0-9]+ = [0-9]+;/) { split(l, x, /[ ;=]+/); k = x[2]; sub(/^TZ_FC_/, "", k); FC[k] = x[3] + 0 }
  }
  # the TZ_K_* classes live in the decoder, src-tl/x86dec.tl, beside
  # tl0c/ (kd= overrides; a tree from before the move has them in md)
  if (kd == "") { kd = md; sub(/tl0c\/target_zen4\.tl$/, "x86dec.tl", kd) }
  if (kd != md) while ((getline l < kd) > 0) {
    if (l ~ /^const TZ_K_[A-Z0-9]+ = [0-9]+;/) { split(l, x, /[ ;=]+/); k = x[2]; sub(/^TZ_K_/, "", k); K[k] = x[3] + 0; KN[x[3] + 0] = k }
  }
  for (k in K) COST[K[k]] = C[k] / 100
  while ((getline l < syms) > 0) { split(l, x, " "); NS++; SA[NS] = hex(x[1]); SN[NS] = (x[2] == "" ? "?" x[1] : x[2]) }
  SEND = SA[NS] + 65536
  if (insns != "") while ((getline l < insns) > 0) if (l ~ /^fn /) { n = split(l, x, " "); ins = ""; cy = ""
    for (i = 3; i < n; i++) { if (x[i] == "ins") ins = x[i + 1]; if (x[i] == "cyc") cy = x[i + 1] }
    SPATH[x[2]] = (ins ~ /^[0-9]+$/ && ins > 0 && cy ~ /^[0-9.]+$/) ? sprintf("%.2f", cy / ins) : "-" }
  dyn = (ips != "")
  if (dyn) while ((getline l < ips) > 0) { split(l, x, " "); a = hex(x[1]); E[a, x[2]] += x[3]; IP[a] = 1 }
}
{ n = split($0, f, "\t"); if (n < 3) next; a = f[1]; gsub(/[ :]/, "", a); a = hex(a)
  if (dyn && !(a in IP)) next
  k = cls(f[3]); fn = fn_of(a); ic = fcost(f[3]); ic = (ic < 0) ? COST[k] : ic / 100
  if (!dyn) { SI[fn]++; SM[fn] += ic; SK[fn, k]++; GI++; GK[k]++; GM += ic; next }
  DONE[a] = 1; ins = E[a, "instructions"]; cyc = E[a, "cycles"]
  FI[fn] += ins; FC[fn] += cyc; FM[fn] += ins * ic; FB[fn] += E[a, "branch-misses"]; FL[fn] += E[a, "L1-dcache-load-misses"]
  CI[k] += ins; CC[k] += cyc; CM[k] += ins * ic; CB[k] += E[a, "branch-misses"]; CL[k] += E[a, "L1-dcache-load-misses"]
  TI += ins; TC += cyc; TM += ins * ic }
END {
  if (!dyn) {
    # class-mix: every function's static instructions, model CPI and its
    # three largest classes; the whole program's mix
    print "function\tins\tmodel_cpi\tpath_cpi\tmix" > (out "/mix.tsv")
    for (fn in SI) { m = ""; for (r = 1; r <= 3; r++) { b = -1; bk = -1; for (k = 0; k < 32; k++) if (!((fn, k) in U) && SK[fn, k] > b) { b = SK[fn, k]; bk = k }
        if (b > 0) { U[fn, bk] = 1; m = m (m == "" ? "" : ",") KN[bk] ":" int(100 * b / SI[fn] + 0.5) "%" } }
      printf "%s\t%d\t%.3f\t%s\t%s\n", fn, SI[fn], SM[fn] / SI[fn], (fn in SPATH ? SPATH[fn] : "-"), m > (out "/mix.tsv") }
    printf "%-6s %7s %6s\n", "class", "ins%", "cost"
    for (k = 0; k < 32; k++) if (GK[k] > 0) printf "%-6s %6.2f%% %6.2f\n", KN[k], 100 * GK[k] / GI, COST[k]
    printf "program: %d instructions in %d functions, static model CPI %.3f\n", GI, length(SI), GM / GI
    exit
  }
  for (a in IP) if (!(a in DONE)) { fn = fn_of(a); if (fn != "[jit]") fn = "[undecoded]"; FI[fn] += E[a, "instructions"]; FC[fn] += E[a, "cycles"]; JI += E[a, "instructions"]; JC += E[a, "cycles"] }
  AC = TC + JC
  for (fn in FC) print FC[fn], fn > (out "/fn.sort")
  close(out "/fn.sort")
  cmd = "sort -rn " out "/fn.sort"
  printf "%-28s %6s %8s %5s %5s %6s %6s %6s %5s %6s\n", "function", "cyc%", "Mins", "IPC", "CPI", "model", "m/meas", "path", "bmpki", "l1mpki"
  print "function\tcyc_share\tins\tcycles\tmeas_cpi\tmodel_cpi\tpath_cpi\tbr_miss\tl1d_miss" > (out "/fn.tsv")
  while ((cmd | getline l) > 0) { split(l, x, " "); fn = x[2]; i = FI[fn]; c = FC[fn]
    mc = (i > 0 && fn !~ /^\[/) ? FM[fn] / i : 0
    printf "%s\t%.4f\t%d\t%d\t%.3f\t%.3f\t%s\t%d\t%d\n", fn, (AC > 0 ? c / AC : 0), i, c, (i > 0 ? c / i : 0), mc, (fn in SPATH ? SPATH[fn] : "-"), FB[fn], FL[fn] > (out "/fn.tsv")
    if (++shown <= top) printf "%-28s %5.1f%% %8.1f %5.2f %5.2f %6.2f %6.2f %6s %5.1f %6.1f\n", substr(fn, 1, 28), (AC > 0 ? 100 * c / AC : 0), i / 1e6, (c > 0 ? i / c : 0), (i > 0 ? c / i : 0), mc, (i > 0 && c > 0 && mc > 0 ? mc / (c / i) : 0), (fn in SPATH ? SPATH[fn] : "-"), (i > 0 ? 1000 * FB[fn] / i : 0), (i > 0 ? 1000 * FL[fn] / i : 0)
    if (shown <= top && fn !~ /^\[/ && c > 0) { em = FM[fn]; ae += (em > c ? em - c : c - em); ac += c } }
  close(cmd)
  printf "\n%-6s %7s %6s %10s %10s %7s %6s %6s\n", "class", "ins%", "cost", "model Mc", "meas Mc", "m/meas", "bmpki", "l1mpki"
  print "class\tins\tcost\tmodel_cycles\tmeas_cycles\tbr_miss\tl1d_miss" > (out "/class.tsv")
  for (k = 0; k < 32; k++) if (CI[k] > 0 || CC[k] > 0) {
    printf "%-6s %6.2f%% %6.2f %10.1f %10.1f %7.2f %6.1f %6.1f\n", KN[k], 100 * CI[k] / TI, COST[k], CM[k] / 1e6, CC[k] / 1e6, (CC[k] > 0 ? CM[k] / CC[k] : 0), (CI[k] > 0 ? 1000 * CB[k] / CI[k] : 0), (CI[k] > 0 ? 1000 * CL[k] / CI[k] : 0)
    printf "%s\t%d\t%.2f\t%d\t%d\t%d\t%d\n", KN[k], CI[k], COST[k], CM[k], CC[k], CB[k], CL[k] > (out "/class.tsv") }
  printf "\noverall (program code): measured %.0f Mcycles %.0f Mins CPI %.3f; model %.0f Mcycles CPI %.3f; model/measured %.3f (error %+.1f%%)\n", TC / 1e6, TI / 1e6, (TI > 0 ? TC / TI : 0), TM / 1e6, (TI > 0 ? TM / TI : 0), (TC > 0 ? TM / TC : 0), (TC > 0 ? 100 * (TM / TC - 1) : 0)
  printf "top %d functions: sum |model - measured| / measured cycles %.1f%%; outside the program code (jit, undecoded) %.1f%% of cycles\n", top, (ac > 0 ? 100 * ae / ac : 0), (AC > 0 ? 100 * JC / AC : 0)
}
