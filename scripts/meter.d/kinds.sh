#!/bin/sh
# The kinds and forks meter (docs/ARCHITECTURE.md, "tl0 sum types"), run by
# scripts/meter.sh as scripts/meter.d/kinds.sh. Lexical, like the rest of the meter: the compiler is what
# rejects (errors 160, 161); this counts what is left and ratchets it.
#
#   kinds  over node/, exec/, store/, xe/, net/, consensus/: comparisons
#          (== !=) and match arms on an enum's variant (typed) against
#          == or != with a const of a kind family (raw: a run of three or
#          more consecutive top-level consts sharing the name part before
#          their first '_' whose values count up by one, as tl0c/enum.tl
#          finds them), the enum share typed / (typed + raw), enum-typed
#          parameters and returns, and the files that carry @kinds("why");
#   forks  over all of src-tl but src-tl/tests: fork gates through the
#          predicates (tempo_at, fork_at, hf_at, ...) against raw
#          comparisons or casts of a Fork or Hardfork outside exec/gas.tl
#          and the gate functions its gate(...) lists.
#
# Run by scripts/meter.sh (scripts/meter.d's protocol: one "meter NAME
# VALUE UNIT" line each): raw_forks, raw_kinds, enum_share (in tenths of a
# percent) and kinds_escapes, ratcheted by docs/ARCHITECTURE.md's "Fork
# ratchet", "Kinds ratchet", "Enum share ratchet" and "Kinds escape ratchet"
# lines. VERBOSE=1 lists the raw fork sites on stderr.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
doc=docs/ARCHITECTURE.md
T=$(mktemp -d "${TMPDIR:-/tmp}/meterk.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
find src-tl -name '*.tl' | LC_ALL=C sort > "$T/all"
grep -E '^src-tl/(node|exec|store|xe|net|consensus)/' "$T/all" > "$T/scope" || :
grep -v '^src-tl/tests/' "$T/all" > "$T/nontest"
awk -v scopef="$T/scope" -v nontestf="$T/nontest" -v verbose="${VERBOSE:-}" '
function strip(s) { sub(/\/\/.*/, "", s); return s }
function pfx(n,   k) { k = index(n, "_"); return k > 1 ? substr(n, 1, k - 1) : "" }
function hexv(v,   i, c, r) { r = 0; v = tolower(substr(v, 3)); for (i = 1; i <= length(v); i++) { c = index("0123456789abcdef", substr(v, i, 1)) - 1; r = r * 16 + c } return r }
function num(v) { return (v ~ /^0x/) ? hexv(v) : v + 0 }
function flush(   i) { if (rn >= 3) { nf++; for (i = 1; i <= rn; i++) FAM[run[i]] = 1 } rn = 0 }
BEGIN {
    while ((getline f < scopef) > 0) SC[f] = 1
    while ((getline f < nontestf) > 0) NT[f] = 1
}
FNR == 1 { flush(); file = FILENAME; FILES[++nfiles] = file }
{
    line = $0
    if (line ~ /^[ \t]*$/ || line ~ /^[ \t]*\/\//) { }
    else if (line ~ /^[ \t]*(priv[ \t]+)?const[ \t]+[A-Za-z][A-Za-z0-9_]*[ \t]*=[ \t]*(0x[0-9a-fA-F]+|[0-9]+)[ \t]*;/) {
        s = line; sub(/^[ \t]*(priv[ \t]+)?const[ \t]+/, "", s); n = s; sub(/[ \t]*=.*/, "", n)
        v = s; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]*;.*/, "", v); v = num(v)
        if (rn > 0 && pfx(n) != "" && pfx(n) == pfx(run[1]) && v == rv + 1) { run[++rn] = n }
        else { flush(); if (pfx(n) != "") { rn = 1; run[1] = n } }
        rv = v
    } else flush()
    if (match(line, /^[ \t]*(priv[ \t]+)?enum[ \t]+[A-Za-z][A-Za-z0-9_]*/)) {
        s = substr(line, RSTART, RLENGTH); sub(/.*enum[ \t]+/, "", s); EN[s] = 1
        if (match(line, /gate\([^)]*\)/)) {
            g = substr(line, RSTART + 5, RLENGTH - 6); ng = split(g, ga, /,/)
            for (i = 1; i <= ng; i++) { gsub(/[ \t]/, "", ga[i]); GATE[ga[i]] = 1 }
        }
    }
    if (match(line, /@expand[ \t]+fn[ \t]+[a-z_0-9]+/)) { s = substr(line, RSTART, RLENGTH); sub(/.*fn[ \t]+/, "", s); XP[s] = 1 }
    L[file, FNR] = line; NL[file] = FNR
}
END {
    flush()
    typed = 0; raw = 0; tparams = 0; esc = 0; pred = 0; rawf = 0
    for (k = 1; k <= nfiles; k++) {
        f = FILES[k]
        insc = (f in SC); innt = (f in NT) && f != "src-tl/exec/gas.tl"
        fn = ""
        for (i = 1; i <= NL[f]; i++) {
            s = strip(L[f, i])
            if (match(s, /fn[ \t]+[a-z_0-9]+[ \t]*\(/)) { fn = substr(s, RSTART, RLENGTH); sub(/^fn[ \t]+/, "", fn); sub(/[ \t]*\($/, "", fn) }
            if (insc) {
                if (s ~ /^@kinds\(/) esc++
                t = s
                while (match(t, /(==|!=)[ \t]*[A-Z][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*|[A-Z][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*[ \t]*(==|!=|=>)/)) {
                    m = substr(t, RSTART, RLENGTH); e = m; gsub(/[=!> \t]/, "", e); sub(/\..*/, "", e)
                    if (e in EN) typed++
                    t = substr(t, RSTART + RLENGTH)
                }
                t = s
                while (match(t, /(==|!=)[ \t]*[A-Z][A-Z0-9_]*[A-Z0-9]|[A-Z][A-Z0-9_]*[A-Z0-9][ \t]*(==|!=)/)) {
                    m = substr(t, RSTART, RLENGTH); gsub(/[=! \t]/, "", m)
                    if (m in FAM) raw++
                    t = substr(t, RSTART + RLENGTH)
                }
                if (s ~ /fn[ \t]+[a-z_0-9]+[ \t]*\(/) {
                    t = s
                    while (match(t, /:[ \t]*[A-Z][A-Za-z0-9_]*|->[ \t]*[A-Z][A-Za-z0-9_]*/)) {
                        m = substr(t, RSTART, RLENGTH); gsub(/[-:> \t]/, "", m); if (m in EN) tparams++
                        t = substr(t, RSTART + RLENGTH)
                    }
                }
            }
            if (f != "src-tl/node/import.tl") { t = s; while (match(t, /imp_sched_builtin\(/)) { nbs++; t = substr(t, RSTART + RLENGTH) } }
            if (innt) {
                t = s
                while (match(t, /(tempo_at|tempo_before|tempo_on|fork_at|fork_before|fork_after|fork_is|fork_isnt|hf_at|hf_before|hf_after|hf_is|hf_isnt)\(/)) { pred++; t = substr(t, RSTART + RLENGTH) }
                if (!(fn in GATE) && !(fn in XP)) {
                    t = s
                    while (match(t, /(gas_tempo|tz_tempo|zv_tempo|dp_tempo|xe_fk|x3_fk|pr_shf)[ \t]*(>=|<=|==|!=|<|>)|(>=|<=|==|!=|<|>)[ \t]*(Fork|Hardfork)\.[A-Za-z0-9]|(Fork|Hardfork)\.[A-Za-z0-9]+[ \t]*(>=|<=|==|!=|<[^-]|>)|(^|[^A-Za-z0-9_.])(Fork|Hardfork)\(/)) {
                        rawf++
                        if (verbose != "") print "rawfork " f ":" i ": " L[f, i] > "/dev/stderr"
                        t = substr(t, RSTART + RLENGTH)
                    }
                }
            }
        }
    }
    printf "kinds: enum comparisons %d, raw kind comparisons %d (enum share %s), enum-typed parameters and returns %d, families %d, @kinds files %d\n", typed, raw, (typed + raw) ? sprintf("%.1f%%", 100 * typed / (typed + raw)) : "-", tparams, nf, esc
    printf "forks: gates through predicates %d, raw fork comparisons %d\n", pred, rawf
    printf "meter raw_forks %d comparisons or casts of a Fork or Hardfork outside exec/gas.tl and its gate functions\n", rawf
    printf "meter raw_kinds %d == or != with a kind family const in node, exec, store, xe, net, consensus\n", raw
    printf "meter enum_share %d tenths of a percent of kind comparisons on enums (%d of %d)\n", (typed + raw) ? int(1000 * typed / (typed + raw)) : 0, typed, typed + raw
    printf "meter kinds_escapes %d files in the node directories marked @kinds\n", esc
    printf "meter builtin_scheds %d calls of imp_sched_builtin outside node/import.tl\n", nbs
}' $(cat "$T/all") 2> "$T/err" > "$T/out"
cat "$T/out"
grep '^rawfork ' "$T/err" >&2 || :
