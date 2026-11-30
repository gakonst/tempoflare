# scripts/lifecycle.awk: the lifecycle meter (docs/TYPESTATE.md
# "Lifecycle coverage"). Reads the src-tl files named on the command line
# (FILENAME is each path), then the list (-v list=PATH): one lifecycle
# function per line, "path function stage", # comments. A listed function
# is typed when a session line or a sealed or minted declaration names it
# (a transition, use, peek, start, end, drain, or the validator that mints),
# or when its signature takes or returns a session state, a sealed type or
# a minted unit. Prints the counts, one line per untyped function, and
# exits 2 if a listed function is not defined in its file.
function addtype(n) { if (n ~ /^[A-Za-z_][A-Za-z0-9_]*$/) ty[n] = 1 }
function addfn(n) { gsub(/[;() ]/, "", n); if (n ~ /^[A-Za-z_][A-Za-z0-9_]*$/) named[n] = 1 }
FNR == 1 { insess = 0; pend = "" }
/^session [A-Za-z_][A-Za-z0-9_]* *\{/ { s = $2; sub(/\{.*/, "", s); sess[s] = 1; insess = 1; next }
insess && /^\}/ { insess = 0; next }
insess {
    l = $0; sub(/\/\/.*/, "", l); gsub(/;/, " ; ", l)
    if (l ~ /->/ || l ~ /:/) {
        b = l; f = ""
        if (b ~ / by /) { f = b; sub(/.* by /, "", f); sub(/ by .*/, "", b) }
        gsub(/->|:/, " ", b); nb = split(b, w, /[ \t]+/)
        for (i = 1; i <= nb; i++) if (w[i] != "" && w[i] != ";") { addtype(w[i]); st[w[i]] = 1 }
        if (l ~ /:/ && l !~ /->/) { f = l; sub(/^[^:]*:/, "", f) }
        nf2 = split(f, w, /[ \t|;]+/)
        for (i = 1; i <= nf2; i++) if (w[i] != "") addfn(w[i])
    } else if ($1 == "drain") addfn($2)
    next
}
/^(@[^ ]+ )*sealed [A-Za-z_]/ || /^(@[^ ]+ )*unit [A-Za-z_][A-Za-z0-9_]* *=/ {
    l = $0; sub(/\/\/.*/, "", l); sub(/^(@[^ ]+ )*(sealed|unit) /, "", l)
    n = l; sub(/[ =;].*/, "", n)
    if ($0 ~ /sealed/) sealedn[n] = 1; else minted[n] = 1
    addtype(n)
    if (l ~ /=/) { f = l; sub(/^[^=]*= */, "", f); sub(/[ (;].*/, "", f); addfn(f) }
    next
}
# function signatures, joined until the body's brace
pend != "" { sig = sig " " $0; if ($0 ~ /\{/) { def[FILENAME SUBSEP pend] = sig; pend = "" }; next }
/(^|[ \t])fn [A-Za-z_][A-Za-z0-9_]*\(/ {
    n = $0; sub(/.*(^|[ \t])fn /, "", n); sub(/\(.*/, "", n)
    sig = $0; sub(/.*(^|[ \t])fn [A-Za-z_][A-Za-z0-9_]*/, "", sig)
    if ($0 ~ /\{/) def[FILENAME SUBSEP n] = sig; else pend = n
    next
}
END {
    nt = 0; for (k in ty) nt++
    ns = 0; for (k in sess) ns++
    nst = 0; for (k in st) nst++
    nse = 0; for (k in sealedn) nse++
    nm = 0; for (k in minted) nm++
    N = 0; T = 0; bad = 0
    while ((getline line < list) > 0) {
        sub(/#.*/, "", line); if (line ~ /^[ \t]*$/) continue
        split(line, a, /[ \t]+/); p = a[1]; f = a[2]; stage = a[3]
        if (!((p SUBSEP f) in def)) { printf "lifecycle: FAIL: %s %s is listed but not defined there\n", p, f; bad = 1; continue }
        N++; ok = (f in named)
        if (!ok) {
            sg = def[p SUBSEP f]; sub(/\{.*/, "", sg); gsub(/[(),:]|->/, " ", sg)
            m = split(sg, w, /[ \t]+/)
            for (i = 1; i <= m; i++) if (w[i] in ty) { ok = 1; break }
        }
        if (ok) { T++; per[stage] += 1 } else printf "lifecycle untyped %s %s %s\n", stage, p, f
        all[stage] += 1
    }
    for (k in all) printf "lifestage %s typed %d of %d\n", k, per[k], all[k] | "LC_ALL=C sort"
    close("LC_ALL=C sort")
    printf "lifecycle typed %d of %d listed functions (%s), sessions %d (%d states), sealed %d, minted %d\n", T, N, N ? sprintf("%.1f%%", 100 * T / N) : "-", ns, nst, nse, nm
    printf "lifetyped %d\n", T
    exit bad ? 2 : 0
}
