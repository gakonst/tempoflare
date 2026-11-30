#!/bin/sh
# State-transition specs on the node path (docs/ARCHITECTURE.md, "Specs by
# default"; tl0c/specs.tl, error 139): every function that writes a
# nonce, balance or supply cell (stores a @cell global, calls a @cell
# primitive, or is one) states its effect on the cell in an @ensures, or
# carries @unspecced("why"). tlc check0 over the node builds (validator
# full, xe and disk3, and the follower) prints one "spec NAME KINDS
# STATUS" line a writer; each function is counted once by name over the
# four builds, so a meter counts only functions some node build links.
# An @ensures is proven at every build that links its function (130), so
# specs_proven counts writers whose clause names every cell they write and
# is checked. Generated writers (gen0's tlg_* host hooks, the TIP-20 ledger
# compiled from its spec) count apart, and each must be defined in a module
# meter.sh proved regenerates byte-identically. Fails (exit 1) on a writer
# with neither (139), a stale @unspecced, a generated writer outside a
# proven module, or a Nonce-unit global in node/, exec/ or xe/ without
# @cell(nonce). Ratchets: "Specs ratchet: specs_proven >= N" and "Specs
# escape ratchet: specs_escaped <= N".
set -eu
tlc=${TL0C:-seed/tlc}
case $tlc in /*) ;; *) tlc=$PWD/$tlc ;; esac
T=${METER_DIR:?}
rc=0
for b in full xe disk3 follow; do
    printf '#!/bin/sh\ncat > "%s/sp_%s.tl"; "%s" check0 < "%s/sp_%s.tl" > "%s/sp_%s.out" 2>&1; rm -f "%s/sp_%s.tl"; exit 1\n' "$T" "$b" "$tlc" "$T" "$b" "$T" "$b" "$T" "$b" > "$T/sp_$b.sh"
    chmod +x "$T/sp_$b.sh"
done
# the follower's build runs its tlc as "TLC build0 FILES -o OUT"
printf '#!/bin/sh\nshift; f=; while [ $# -gt 0 ]; do [ "$1" = -o ] && break; f="$f $1"; shift; done\nfor x in $f; do cat "$x"; printf "\\n\\034"; done | "%s/sp_follow.sh"\n' "$T" > "$T/sp_follow_tlc.sh"
chmod +x "$T/sp_follow_tlc.sh"
FULL_R3=1 STATE_FILES=full sh scripts/node-devnet/build-validator.sh "$T/sp_full.sh" "$T/sp_full.bin" > /dev/null 2>&1 &
FULL_R3=1 STATE_FILES=xe sh scripts/node-devnet/build-validator.sh "$T/sp_xe.sh" "$T/sp_xe.bin" > /dev/null 2>&1 &
wait
STATE_FILES=disk3 sh scripts/node-devnet/build-validator.sh "$T/sp_disk3.sh" "$T/sp_disk3.bin" > /dev/null 2>&1 &
sh scripts/node-follow/build.sh "$T/sp_follow_tlc.sh" "$T/sp_follow.bin" > /dev/null 2>&1 &
wait
for b in full xe disk3 follow; do
    grep -q '^specs ' "$T/sp_$b.out" 2> /dev/null || { echo "specs: check0 over the $b build gave no specs line: $(head -c 300 "$T/sp_$b.out" 2> /dev/null)" >&2; exit 1; }
done
cat "$T/sp_full.out" "$T/sp_xe.out" "$T/sp_disk3.out" "$T/sp_follow.out" | awk '$1 == "spec" { print $2, $3, $4 }' | LC_ALL=C sort -u > "$T/sp_rows"
# a name with two statuses (one build escapes it, another proves it) counts
# by its weakest: missing, stale, unspecced, generated, ensured
awk '{ r = ($3 == "missing") ? 5 : ($3 == "stale") ? 4 : ($3 == "unspecced") ? 3 : ($3 == "generated") ? 2 : 1
       if (!($1 in w) || r > w[$1]) { w[$1] = r; k[$1] = $2; s[$1] = $3 } }
     END { for (n in w) print n, k[n], s[n] }' "$T/sp_rows" | LC_ALL=C sort > "$T/sp_fns"
# each writer's directory: where a node source defines it
for d in node exec xe store; do
    grep -rhoE '(^|[ )])fn [A-Za-z0-9_]+\(' --include='*.tl' "src-tl/$d" 2> /dev/null | sed "s/.*fn \([A-Za-z0-9_]*\)(/\1 $d/" || :
done | LC_ALL=C sort -u > "$T/sp_defs"
if grep ' missing$' "$T/sp_fns" > "$T/sp_bad"; then
    echo "specs: cell writers with no @ensures naming the cell and no @unspecced (error 139):" >&2
    sed 's/^/  /' "$T/sp_bad" >&2
    rc=1
fi
if grep ' stale$' "$T/sp_fns" > "$T/sp_bad"; then
    echo "specs: @unspecced on a function that writes no cell, or whose @ensures already names each one (remove it):" >&2
    sed 's/^/  /' "$T/sp_bad" >&2
    rc=1
fi
if [ -f "$T/gen0.ok" ]; then
    while read -r n _ st; do
        [ "$st" = generated ] || continue
        grep -lE "(^|[ )])fn $n\(" $(cat "$T/gen0.ok") > /dev/null 2>&1 || { echo "specs: $n counts as generated but no module meter.sh proved regenerated defines it" >&2; rc=1; }
    done < "$T/sp_fns"
fi
# every Nonce-unit global in node/, exec/ and xe/ is a declared cell
grep -rnE '^[^/]*var [a-z0-9_]+: \[?Nonce\b' --include='*.tl' src-tl/node src-tl/exec src-tl/xe | grep -v '@cell(nonce)' > "$T/sp_undecl" || :
if [ -s "$T/sp_undecl" ]; then
    echo "specs: Nonce globals without @cell(nonce):" >&2
    sed 's/^/  /' "$T/sp_undecl" >&2
    rc=1
fi
awk -v defs="$T/sp_defs" '
BEGIN { while ((getline l < defs) > 0) { split(l, a, " "); if (!(a[1] in dir)) dir[a[1]] = a[2] } }
{ n++; st[$3]++; d = ($1 in dir) ? dir[$1] : "other"; byd[d]++
  split($2, ks, ","); for (i in ks) byk[ks[i]]++ }
END {
    printf "specs: %d cell writers over the node builds: nonce %d, balance %d, supply %d; node/ %d, exec/ %d, xe/ %d, store/ %d, other %d\n", n, byk["nonce"], byk["balance"], byk["supply"], byd["node"], byd["exec"], byd["xe"], byd["store"], byd["other"]
    sp = st["ensured"] + 0; es = st["unspecced"] + 0; g = st["generated"] + 0
    printf "specs: proven %d, escaped %d, generated %d (gen0 modules), missing %d, stale %d\n", sp, es, g, st["missing"] + 0, st["stale"] + 0
    printf "meter specs_proven %d functions cell writers whose @ensures names each cell they write, of %d hand-written (%s)\n", sp, sp + es, (sp + es) ? sprintf("%.1f%%", 100 * sp / (sp + es)) : "-"
    printf "meter specs_escaped %d functions cell writers with @unspecced(\"why\") instead of a spec\n", es
}' "$T/sp_fns"
exit $rc
