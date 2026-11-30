#!/bin/sh
# A configuration against a memory cap, from tlc mem0's bound (tl0c/mem.tl,
# docs/ARCHITECTURE.md "Memory bounds"): the bound's input terms (each
# @mem_input global's bytes per unit, "mem form" lines) at the given values,
# plus the data segment, code and stack, against CAP bytes.
#   scripts/mem-config.sh MEMFILE CAP NAME=VALUE ...
# (TL_V3_RT_MIB=N stands for disk3's four table capacities, below.)
# MEMFILE is tlc mem0's output for the build. Prints each term in bytes,
# largest first, then one verdict:
#   fits      the whole bound at these values is at most CAP (exit 0)
#   over      the input terms and the fixed parts alone are above CAP: the
#             configuration cannot be proven to fit (exit 1), the largest
#             term named
#   unproven  the input terms fit but the rest of the bound has no finite
#             value (exit 3)
# Mappings count (anonymous and shared); file mappings (page cache) do not;
# the arena counts at most its mapping's size. When the build has resident
# bounds ("mem resident form maps": a mapping with @mem_fill counted at its
# fill counter's capacity, not its size) the maps terms are those; each
# "mem fill" line's term prints beside them as "fill NAME BYTES (mapped
# BYTES)". A claimed global array (BSS) leaves the data segment ("mem
# resident ... data D") and its resident form joins the maps terms.
# TREE=1: also the process tree ("mem tree" lines: the parent, main's
# process, at its bound above, and per forked child how many the tree
# holds times its private pages: data segment, stack, arena, its own
# mappings and the parent's private mappings at these values, MAP_SHARED
# counted once in the parent). Prints the per-process verdict as
# "process: ...", a line per tree term (largest first) and per cause
# ("tree why ...": a child block that can leave, a fork with no child
# block, a fork with no bound on its count), then the tree's verdict:
#   fits      the whole tree at these values is at most CAP (exit 0)
#   over      the tree's input terms and fixed parts (the parent's, and each
#             child with a count: its data segment, stack and private
#             mappings' input terms) are above CAP, or its whole bound is
#             (exit 1), the largest term named
#   unproven  they fit, but a cause or an unbounded term leaves the tree
#             without a finite value (exit 3)
set -eu
[ $# -ge 2 ] || { echo "usage: scripts/mem-config.sh MEMFILE CAP NAME=VALUE ..." >&2; exit 2; }
m=$1; cap=$2; shift 2
# TL_V3_RT_MIB=N: disk3's table capacities as store/v3_rt.tl v3t_init
# derives them from its budget (1/8 to accounts at 240 bytes an entry, the
# rest to slots at 176; index cells the next power of two of twice the
# entries, in [2^20, 2^25] and [2^20, 2^28]; entries at most 3/4 of them,
# at most 2^24 and 2^27)
v3p2() { c=1024; i=0; while [ "$c" -lt "$1" ] && [ "$c" -lt "$2" ] && [ $i -lt 64 ]; do c=$((c * 2)); i=$((i + 1)); done; [ "$c" -gt "$2" ] && c=$2; echo "$c"; }
for a in "$@"; do
  case $a in TL_V3_RT_MIB=*)
    mib=${a#TL_V3_RT_MIB=}; [ "$mib" -ge 1 ] || mib=1; [ "$mib" -le 1048576 ] || mib=1048576
    b=$((mib * 1048576)); ab=$((b / 8 / 240)); sb=$((b / 8 * 7 / 176))
    ac=$(v3p2 $((ab * 2)) 33554432); sc=$(v3p2 $((sb * 2)) 268435456)
    [ "$ac" -ge 1048576 ] || ac=1048576; [ "$sc" -ge 1048576 ] || sc=1048576
    am=$((ac / 4 * 3)); [ "$am" -le 16777216 ] || am=16777216
    sm=$((sc / 4 * 3)); [ "$sm" -le 134217728 ] || sm=134217728
    set -- "$@" v3t_acap=$ac v3t_scap=$sc v3t_amaxn=$am v3t_smaxn=$sm ;;
  esac
done
awk -v cap="$cap" -v vals="$*" -v tree="${TREE:-0}" '
BEGIN { n = split(vals, a, " "); for (i = 1; i <= n; i++) { split(a[i], kv, "="); v[kv[1]] = kv[2] + 0 } }
/^mem bound / { for (i = 3; i < NF; i++) { if ($i == "data") d = $(i + 1); if ($i == "text") tx = $(i + 1); if ($i == "stack") st = $(i + 1); if ($i == "arena") ar = $(i + 1); if ($i == "maps") bm = $(i + 1) } }
/^mem form / {
    k = $3; c[k] = $4
    for (i = 5; i + 3 <= NF; i += 4) {
        name = $(i + 3); co = $(i + 1)
        if (!(name in v)) { miss = miss " " name; continue }
        b = co * v[name]; t[k] += b; term[k " " name] = b
    }
}
/^mem resident [0-9u]/ { for (i = 3; i < NF; i++) if ($i == "data") rdata = $(i + 1) }
/^mem resident / && $3 != "form" { for (i = 3; i < NF; i++) if ($i == "maps") rbm = $(i + 1) }
/^mem resident form maps / {
    res = 1; rc = $5
    for (i = 6; i + 3 <= NF; i += 4) {
        name = $(i + 3); co = $(i + 1)
        if (!(name in v)) { miss = miss " " name; continue }
        b = co * v[name]; rt += b; rterm["maps " name] = b
    }
}
/^mem tree cow data / { td = $5; ts = $7; tm = $9; tl = ""; for (i = 11; i + 1 <= NF; i += 2) tl = tl (tl == "" ? "" : ", ") $i " " $(i + 1) }
/^mem tree cow form maps / {
    tpf = 1; tpc = $6
    for (i = 7; i + 3 <= NF; i += 4) {
        name = $(i + 3); co = $(i + 1)
        if (!(name in v)) { miss = miss " " name; continue }
        tpt += co * v[name]
    }
}
/^mem tree child line / { nt++; tcl[nt] = $5; tcf[nt] = $7; tcx[nt] = $9; tca[nt] = $11; tcm[nt] = $13 }
/^mem tree why line / { nw++; twl[nw] = $5; twf[nw] = $7; twk[nw] = $8 }
/^mem fill / {
    fb = 0
    for (i = 1; i <= NF; i++) if ($i == "form") { fb = $(i + 1); for (j = i + 2; j + 3 <= NF; j += 4) { if (($(j + 3)) in v) fb += $(j + 1) * v[$(j + 3)] } }
    for (i = 1; i <= NF; i++) if ($i == "mapped") mp = $(i + 1)
    fill[$3] = fb; fmap[$3] = mp
}
END {
    if (miss != "") { print "mem-config: no value for" miss > "/dev/stderr"; exit 2 }
    if (res) {
        # the resident bound: its maps terms replace the mapped ones
        for (x in term) if (x ~ /^maps /) delete term[x]
        for (x in rterm) term[x] = rterm[x]
        t["maps"] = rt; c["maps"] = rc
        # claimed global arrays: out of the data segment, in the maps terms
        if (rdata != "") d = rdata
        for (x in fill) printf "fill %s %.0f (mapped %s)\n", x, fill[x], fmap[x]
    }
    fixed = d + tx + st
    printf "fixed %.0f (data %s, text %s, stack %s)\n", fixed, d, tx, st
    for (x in term) printf "term %s %.0f\n", x, term[x] | "sort -k4 -rn"
    close("sort -k4 -rn")
    arena = t["arena"]; if (c["arena"] != "unbounded") arena += c["arena"]; else arena = 17179869184
    if (arena > 17179869184) arena = 17179869184
    if (!("arena" in c)) arena = ar
    low = fixed + t["maps"]
    best = ""; bv = 0; for (x in term) if (x ~ /^maps / && term[x] > bv) { bv = term[x]; best = x }
    # no form line: the maps are a constant, that of mem bound (or mem resident)
    if ("maps" in c) mc = c["maps"]; else { mc = bm; if (rbm != "") mc = rbm; if (mc == "") mc = 0 }
    pinf = 0
    if (low > cap) { pv = sprintf("over: the input terms and fixed parts are %.0f bytes, above %s; largest: %s %.0f", low, cap, best, bv); pc = 1; if (mc == "unbounded") pinf = 1 }
    else if (mc == "unbounded") { pv = sprintf("unproven: the input terms and fixed parts are %.0f bytes, within %s; the rest of the bound has no finite value", low, cap); pc = 3; pinf = 1 }
    else {
        tot = low + mc + arena
        if (tot <= cap) { pv = sprintf("fits: %.0f bytes within %s", tot, cap); pc = 0 }
        else { pv = sprintf("over: the bound is %.0f bytes, above %s; largest: %s %.0f", tot, cap, best, bv); pc = 1 }
    }
    if (tree != 1) { print pv; exit pc }
    print "process: " pv
    # the tree: the parent at its bound, each child with a count at its
    # private pages
    inf = 4611686018427387904
    plow = low; pall = (pinf ? inf : low + mc + arena)
    pcw = 0; if (tpf && tpc != "unbounded") pcw = tpc + 0; pcinf = (tpf && tpc == "unbounded")
    if (!tpf && tm == "unbounded") pcinf = 1
    if (!tpf && tm != "unbounded") pcw = tm + 0
    cwlow = td + ts + tpt
    if (td != "") printf "tree cow data %s (largest: %s), stack %s, private maps %.0f%s per child\n", td, (tl == "" ? "none past 1 MiB" : tl), ts, pcw + tpt, (pcinf ? " + unbounded" : "")
    lt = plow; at = pall; nb = 0; tb = "parent"; tbv = plow
    if (pinf) printf "tree parent %.0f (the rest unbounded)\n", plow
    else printf "tree parent %.0f (whole %.0f)\n", plow, pall
    for (i = 1; i <= nt; i++) {
        if (tcx[i] == "unbounded") { at = inf; continue }
        x = tcx[i] + 0
        lo = x * cwlow; lt += lo
        if (pcinf || tca[i] == "unbounded" || tcm[i] == "unbounded") at = inf
        else at += x * (td + ts + pcw + tpt + tca[i] + tcm[i])
        printf "tree child %s line %s x%s %.0f (each %.0f)\n", tcf[i], tcl[i], tcx[i], lo, cwlow + (tca[i] == "unbounded" ? 0 : tca[i]) + (tcm[i] == "unbounded" ? 0 : tcm[i]) + pcw | "sort -k6 -rn"
        if (lo > tbv) { tbv = lo; tb = "child " tcf[i] " x" tcx[i] }
    }
    close("sort -k6 -rn")
    ws = ""
    for (i = 1; i <= nw; i++) { printf "tree why line %s fn %s %s\n", twl[i], twf[i], twk[i]; ws = ws (ws == "" ? "" : ", ") twf[i] " " twk[i] }
    if (nw > 0) at = inf
    if (lt > cap) { printf "over: the tree'"'"'s input terms and fixed parts are %.0f bytes, above %s; largest: %s %.0f%s\n", lt, cap, tb, tbv, (nw > 0 ? "; also without a bound: " nw " causes" : ""); exit 1 }
    if (at >= inf) { printf "unproven: the tree'"'"'s input terms and fixed parts are %.0f bytes, within %s; without a bound: %s\n", lt, cap, (ws == "" ? "an unbounded term" : ws); exit 3 }
    if (at <= cap) { printf "fits: the tree is %.0f bytes within %s\n", at, cap; exit 0 }
    printf "over: the tree is %.0f bytes, above %s; largest: %s %.0f\n", at, cap, tb, tbv; exit 1
}' "$m"
