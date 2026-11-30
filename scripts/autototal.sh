#!/bin/bash
# Coverage driver for checks on by default (docs/ARCHITECTURE.md, "Checks on
# by default"): which functions of a build tlc check0 already proves, and
# what blocks the rest.
#
#   scripts/autototal.sh LIST [REGEX]          report only
#   scripts/autototal.sh --apply LIST [REGEX]  also mark @total every
#                                              function that checks
#
# LIST is a build list (paths under src-tl/, as src-tl/tlc.files), a
# directory of whole build inputs (DIR/*.tl, each what one build feeds tlc
# build0, such as the node's builds, which scripts put together with their
# seams), or several of these separated by ":" (the first is reported,
# --apply keeps a mark only where every one checks: inferred global ranges
# and the functions inference proves are per build). A build input's
# functions map to the src-tl/ file that defines their name; a name defined
# more than once under src-tl/ is left alone. Only files matching REGEX
# (default: all) are reported and edited. --apply adds @total to each
# function with no unproven trap site and each one check0's inference proves
# ("infer NAME": total once its callees' summaries hold), then drops the
# mark again from every function a check fails in (a call to an unchecked
# function, 66, is the usual one), until every build checks clean, so a
# function keeps @total only when it is proven. A candidate that calls a
# hook (a name some file under src-tl/ defines bare, with neither @total nor
# @trusted, beside another definition: a driver's stub, where the @total
# caller fails with 66) or a promise (@trusted with a reason about its
# caller and no @span) is never marked ("autototal: skips" on stderr). Then
# it drops @legacy; from
# each edited file whose functions are now all @total or @trusted. The
# report lists per file the share of trap sites proven, the blockers of the
# unchecked functions by kind (the "site L kind K" lines of check0), and the
# functions one or two sites short of checking. The compiler is $TL0C
# (default seed/tlc).
#
#   AT_JOBS=n    check0 runs on up to n build inputs at once (default: the
#                CPU count); the report is the same for any n
#   AT_EXCL=RE   files matching RE are never marked (a file another lane is
#                editing, generated code)
#   AT_DIR=DIR   keep the work files in DIR (created if missing); when a
#                --apply in DIR was stopped after marking its candidates
#                (DIR/marked exists), --apply resumes its drop loop from
#                there instead of starting again (the edits it made under
#                src-tl/ must still be in place)
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
tlc=${TL0C:-$root/seed/tlc}
apply=0
[ "${1:-}" = --apply ] && { apply=1; shift; }
[ $# -ge 1 ] || { echo "usage: scripts/autototal.sh [--apply] LIST [REGEX]" >&2; exit 2; }
list=$1; edit=${2:-.}
jobs=${AT_JOBS:-$(nproc 2>/dev/null || echo 2)}
excl=${AT_EXCL:-}
resume=0
if [ -n "${AT_DIR:-}" ]; then
    T=$AT_DIR; mkdir -p "$T"
    [ $apply = 1 ] && [ -f "$T/marked" ] && resume=1
    # a fresh run starts from copies of the build inputs as they are now
    [ $resume = 1 ] || { rm -rf "$T/in" "$T/marked"; mkdir "$T/in"; }
else
    T=$(mktemp -d "${TMPDIR:-/tmp}/autototal.XXXXXX")
    trap 'rm -rf "$T"' EXIT INT TERM
    mkdir "$T/in"
fi
# every name src-tl/ defines once (but its tests): name, file, line
grep -rnE '(^|[ )])(priv )?fn [A-Za-z0-9_]+\(' --include='*.tl' src-tl | grep -v '^src-tl/tests/' |
    sed -E 's#^src-tl/([^:]*):([0-9]+):(.*[ )]|)(priv )?fn ([A-Za-z0-9_]+)\(.*#\5 \1 \2#' |
    awk '{ n[$1]++; d[$1] = $0 } END { for (k in n) if (n[k] == 1) print d[k] }' > "$T/defs"
# the check0 report of every build in LIST, each line with its file and
# line: F (function), S (unproven site), V (violation, but 78: what @roots(report) lists, which build0 does not
# stop on), I (inferred total);
# F and I end with the build's number
run() {
    : > "$T/loc"; : > "$T/rep"; b=0
    # first check0 every build input of the directories, AT_JOBS at once,
    # in the order the loop below reads their reports
    : > "$T/jobs"; jb=0
    for l in $(echo "$list" | tr ':' ' '); do
        if [ -d "$l" ]; then
            for c in "$l"/*.tl; do
                jb=$((jb + 1))
                w=$T/in/$(echo "$c" | tr '/' '_')
                [ -e "$w" ] || cp "$c" "$w"
                echo "$w $T/rep.$jb" >> "$T/jobs"
                [ "$all" = 1 ] || break
            done
        fi
        [ "$all" = 1 ] || break
    done
    [ -s "$T/jobs" ] && xargs -P "$jobs" -L 1 sh -c '"$0" check0 < "$1" > "$2" 2>&1' "$tlc" < "$T/jobs"
    jb=0
    for l in $(echo "$list" | tr ':' ' '); do
        if [ -d "$l" ]; then
            for c in "$l"/*.tl; do
                b=$((b + 1)); jb=$((jb + 1))
                mv "$T/rep.$jb" "$T/rep1"
                cat "$T/rep1" >> "$T/rep"
                # a site maps to its function's definition plus its offset in it
                awk -v B=$b 'FNR == 1 { pass++ }
                pass == 1 { df[$1] = $2; dl[$1] = $3; next }
                pass == 2 { if ($1 == "fn") { m++; fs[m] = $4; fnm[m] = $2 } next }
                function own(L,  i, b) { b = 0; for (i = 1; i <= m; i++) if (fs[i] <= L && (b == 0 || fs[i] > fs[b])) b = i; return b }
                function loc(L,  b) { b = own(L); if (b == 0 || !(fnm[b] in df)) return "? 0"; return df[fnm[b]] " " (dl[fnm[b]] + L - fs[b]) }
                $1 == "fn" { print "F", ($2 in df) ? df[$2] " " dl[$2] : "? 0", $2, $8, $10, $12, ($0 ~ /@total/) ? 1 : 0, ($0 ~ /@trusted/) ? 1 : 0, B; next }
                $1 == "site" { print "S", loc($2), $4; next }
                $1 == "violation" { if ($2 != 78) print "V", loc($4), $2; next }
                $1 == "infer" && $3 == "line" { print "I", ($2 in df) ? df[$2] " " dl[$2] : "? 0", $2, B; next }' \
                    "$T/defs" "$T/rep1" "$T/rep1" >> "$T/loc"
                [ "$all" = 1 ] || break
            done
        else
            b=$((b + 1))
            files=$(cat "$l")
            : > "$T/map"; off=0
            for f in $files; do n=$(wc -l < "src-tl/$f"); echo "$off $n $f" >> "$T/map"; off=$((off + n + 1)); done
            (for f in $files; do cat "src-tl/$f"; printf '\n\034'; done) | "$tlc" check0 > "$T/rep1" 2>&1
            cat "$T/rep1" >> "$T/rep"
            awk -v B=$b 'NR == FNR { o[NR] = $1; n[NR] = $2; p[NR] = $3; m = NR; next }
            function loc(L,  i) { for (i = 1; i <= m; i++) if (o[i] < L && L <= o[i] + n[i] + 1) return p[i] " " (L - o[i]); return "? 0" }
            $1 == "fn" { print "F", loc($4), $2, $8, $10, $12, ($0 ~ /@total/) ? 1 : 0, ($0 ~ /@trusted/) ? 1 : 0, B; next }
            $1 == "site" { print "S", loc($2), $4; next }
            $1 == "violation" { if ($2 != 78) print "V", loc($4), $2; next }
            $1 == "infer" && $3 == "line" { print "I", loc($4), $2, B; next }' "$T/map" "$T/rep1" >> "$T/loc"
        fi
        [ "$all" = 1 ] || break
    done
}
# awk: tot(NAME) adds (how=on) or drops (off) @total on this line's fn NAME(
TOT='function tot(nm,  r, a) { if (!match($0, "(priv )?fn " nm "\\(")) return; a = RSTART; if (a > 1 && substr($0, a - 1, 1) !~ /[ )]/) return
    if (how == "on") { if (a < 8 || substr($0, a - 7, 7) != "@total ") $0 = substr($0, 1, a - 1) "@total " substr($0, a) }
    else if (a >= 8 && substr($0, a - 7, 7) == "@total ") $0 = substr($0, 1, a - 8) substr($0, a) }'
# mark (on) or unmark (off) every "FILE LINE NAME" of SET, in src-tl/ and in
# every build input that defines NAME
mark() {
    local how=$1 set=$2 f w
    for f in $(cut -d' ' -f1 "$set" | sort -u); do
        awk -v how="$how" -v F="$f" "$TOT"'
        NR == FNR { if ($1 == F) L[$2] = $3; next }
        (FNR in L) { tot(L[FNR]) } { print }' "$set" "src-tl/$f" > "$T/x" && cat "$T/x" > "src-tl/$f"
    done
    for w in "$T"/in/*; do
        awk -v how="$how" "$TOT"'
        NR == FNR { N[$3] = 1; next }
        match($0, /(priv )?fn [A-Za-z0-9_]+\(/) { s = substr($0, RSTART, RLENGTH); sub(/^(priv )?fn /, "", s); sub(/\($/, "", s); if ((s in N) && !(s in done)) { done[s] = 1; tot(s) } } { print }' "$set" "$w" > "$T/x" && cat "$T/x" > "$w"
    done
    return 0
}
all=0
[ $resume = 1 ] || run
if [ $apply = 1 ]; then
    all=1
  if [ $resume = 1 ]; then
    echo "autototal: resuming with the $(wc -l < "$T/marked") functions marked in $T" >&2
  else
    run
    : > "$T/mk"
    # candidates: with no unproven site or inferred total in every build
    # that has them
    awk '$1 == "F" { k = $2 " " $3 " " $4; has[k]++; if ($6 == 0 && $7 == 0) good[k, $10] = 1; if ($8 || $9) no[k] = 1 }
    $1 == "I" { good[$2 " " $3 " " $4, $5] = 1 }
    END { for (g in good) { split(g, p, SUBSEP); n[p[1]]++ } for (k in has) if (!(k in no) && n[k] >= has[k]) print k }' "$T/loc" | grep -v '^? ' | sort -u > "$T/cand"
    while read -r f l nm; do
        echo "$f" | grep -qE "$edit" || continue
        [ -n "$excl" ] && echo "$f" | grep -qE "$excl" && continue
        if sed -n "${l}p" "src-tl/$f" | grep -qE "(^|[ )])(priv )?fn ${nm}\("; then
            echo "$f $l $nm" >> "$T/mk"
        fi
    done < "$T/cand"
    # skip a candidate that calls what a proof of it can't go through: a
    # hook (a name defined in several files under src-tl/, one with neither
    # @total nor @trusted: a stub another build links, such as a driver's,
    # where the @total caller fails with 66) or a promise (@trusted with a
    # reason about its caller and no @span stating it, such as rt_call2's
    # JIT page or keccak256_many's arrays: check0 proves the caller without
    # the obligation the reason puts on it). A hook counts only for a
    # candidate some build can link with its bare definition: a build list
    # (*.files, @exec being tl-exec's lists) naming both files, or any
    # candidate when a script (scripts/, tests/ *.sh) names the stub's file
    # and no build of LIST links it; a stub no list or script names, or one
    # LIST's builds link (as the node's state backends), is left to the drop
    # loop below, which checks those builds.
    for l in $(find src-tl tests -name '*.files' 2>/dev/null | sort); do
        for w in $(cat "$l"); do
            case $w in
            @exec) cat src-tl/exec/build.d/*.list 2>/dev/null | sed -e 's/#.*//' -e '/^[[:space:]]*$/d' ;;
            *) echo "$w" ;;
            esac
        done | sed -E 's#^(\.\./)*(src-tl/)?##' | tr '\n' ' '; echo
    done > "$T/lists"
    # the files LIST's builds link: each file of a build input is its text
    # and a newline, so a file is linked when its checksum is one of theirs
    rm -rf "$T/ck"; mkdir "$T/ck"
    for l in $(echo "$list" | tr ':' ' '); do
        if [ -d "$l" ]; then cat "$l"/*.tl; else for f in $(cat "$l"); do cat "src-tl/$f"; printf '\n\034'; done; fi
    done | awk -v D="$T/ck" 'BEGIN { RS = "\034" } { f = D "/" NR; printf "%s", $0 > f; close(f) }'
    (cd "$T/ck" && for c in *; do [ -f "$c" ] && cksum < "$c"; done) | sort -u > "$T/cks"
    rm -rf "$T/ck"
    grep -rhoE '[A-Za-z0-9_./-]+\.tl' scripts tests --include='*.sh' 2>/dev/null |
        sed -E 's#^(\./)?(\.\./)*(src-tl/)?##' | sort -u | while read -r f; do
        [ -f "src-tl/$f" ] || continue
        k=$({ cat "src-tl/$f"; printf '\n'; } | cksum)
        grep -qxF "$k" "$T/cks" || echo "$f"
    done > "$T/scripted"
    find src-tl -name '*.tl' ! -path 'src-tl/tests/*' ! -path 'src-tl/bench*' | sort | xargs awk -v LS="$T/lists" -v SC="$T/scripted" '
    BEGIN { while ((getline ln < SC) > 0) sc[ln] = 1
            nl = 0; while ((getline ln < LS) > 0) L[++nl] = " " ln " " }
    FNR == 1 { n = 0; fp = FILENAME; sub(/^src-tl\//, "", fp) }
    { if ($0 ~ /^[ \t]*@/ && $0 !~ /(^|[ )])(priv )?fn [A-Za-z0-9_]+\(/) { att[++n] = $0; next }
      if (match($0, /(^|[ )])(priv )?fn [A-Za-z0-9_]+\(/)) {
        s = substr($0, RSTART, RLENGTH); sub(/^.*fn /, "", s); sub(/\($/, "", s)
        a = $0; for (i = 1; i <= n; i++) a = a " " att[i]
        nd[s]++
        if (a !~ /@total/ && a !~ /@trusted/) { bare[s] = 1; bf[s] = bf[s] " " fp }
        if (a ~ /@trusted\("[^"]*caller/ && a !~ /@span\(/) prom[s] = 1
      }
      n = 0 }
    END {
      for (s in nd) if (nd[s] > 1 && (s in bare)) {
        k = split(bf[s], b, " "); all = 0; delete w
        for (j = 1; j <= k; j++) {
          if (b[j] in sc) all = 1
          for (i = 1; i <= nl; i++) if (index(L[i], " " b[j] " ")) {
            m = split(L[i], x, " "); for (q = 1; q <= m; q++) w[x[q]] = 1 }
        }
        if (all) { print s, "hook *"; continue }
        o = ""; for (f in w) o = o " " f
        if (o != "") print s, "hook" o
      } else if (s in prom) print s, "promise" }' > "$T/risky"
    : > "$T/mk2"
    for f in $(cut -d' ' -f1 "$T/mk" | sort -u); do
        awk -v F="$f" -v O="$T/mk2" '
        FILENAME == ARGV[1] { if (NF == 2 || $3 == "*" || index($0 " ", " " F " ")) r[$1] = $2; next }
        FILENAME == ARGV[2] { if ($1 == F) L[$2] = $3; next }
        (FNR in L) { cur = L[FNR]; ln = FNR; d = 0; open = 0; why = "" }
        cur != "" {
            t = $0; gsub(/"([^"\\]|\\.)*"/, "", t); sub(/\/\/.*/, "", t)
            x = t
            while (match(x, /[A-Za-z_][A-Za-z0-9_]*\(/)) {
                c = substr(x, RSTART, RLENGTH - 1); x = substr(x, RSTART + RLENGTH)
                if (c != cur && (c in r) && why == "") why = r[c] " " c
            }
            o = gsub(/\{/, "{", t); e = gsub(/\}/, "}", t); d += o - e; if (o) open = 1
            if (open && d <= 0) {
                if (why == "") print F, ln, cur >> O
                else print "autototal: skips " cur " (" F "): calls " why > "/dev/stderr"
                cur = ""
            }
        }' "$T/risky" "$T/mk" "src-tl/$f"
    done
    mv "$T/mk2" "$T/mk"
    mark on "$T/mk"
    # marked exists once every candidate is marked: what a resume needs
    mv "$T/mk" "$T/marked"
  fi
    for it in $(seq 1 60); do
        run
        awk '$1 == "V" { print $2, $3 }' "$T/loc" | sort -u > "$T/vl"
        [ -s "$T/vl" ] || break
        # each violation drops the mark of the marked function around it
        # (the last one of its file starting at or before it)
        awk '$1 == "F" { print $2, $3 }' "$T/loc" | sort -u > "$T/fns"
        # the marked functions with a violation in them
        awk 'FILENAME == ARGV[1] { fl[$1] = fl[$1] " " $2; next }
        FILENAME == ARGV[2] { b = 0; n = split(fl[$1], a, " "); for (i = 1; i <= n; i++) if (a[i] <= $2 && a[i] > b) b = a[i]; if (b) bad[$1 " " b] = 1; next }
        ($1 " " $2) in bad' "$T/fns" "$T/vl" "$T/marked" > "$T/drop"
        nd=$(wc -l < "$T/drop")
        mark off "$T/drop"
        grep -vxF -f "$T/drop" "$T/marked" > "$T/m2"; mv "$T/m2" "$T/marked"
        [ $nd -gt 0 ] || { echo "autototal: violations outside the functions it marked:" >&2; grep '^violation' "$T/rep" | head -5 >&2; exit 1; }
    done
    echo "marked $(wc -l < "$T/marked") functions @total"
    # @legacy; goes from an edited file once each of its functions is
    # @total or @trusted
    for f in $(cut -d' ' -f1 "$T/marked" | sort -u); do
        grep -q '^@legacy;' "src-tl/$f" || continue
        if ! grep -E '(^|[ )])(priv )?fn [A-Za-z0-9_]+\(' "src-tl/$f" | grep -vqE '@total|@trusted'; then
            sed -i '/^@legacy;$/d' "src-tl/$f"
            echo "checked by default: $f"
        fi
    done
    # a finished run does not resume: the next --apply in DIR starts afresh
    mv "$T/marked" "$T/applied"
    all=0
    run
fi
# report
awk -v E="$edit" '
BEGIN { split("+ - * / % << >> index shift-count carry store8 syscall u8-store fuel raw pre", K, " ") }
$1 == "F" && $2 ~ E { nf++; fn[nf] = $4; ff[nf] = $2; fl[nf] = $3; tr[$2] += $5; un[$2] += $6; ok[nf] = $8; tru[nf] = $9; fs[$2]++; if ($8) fc[$2]++ }
$1 == "S" && $2 ~ E { ns++; sf[ns] = $2; sl[ns] = $3; sk[ns] = $4 }
$1 == "I" && $2 ~ E { ni++ }
END {
    for (i = 1; i <= ns; i++) {
        # owner: the function of that file starting last at or before the site
        b = 0; for (j = 1; j <= nf; j++) if (ff[j] == sf[i] && fl[j] <= sl[i] && (b == 0 || fl[j] > fl[b])) b = j
        if (b == 0 || ok[b] || tru[b]) continue
        blk[b]++; bk[b] = bk[b] " " K[sk[i]] "@" sl[i]; kind[K[sk[i]]]++; nb++
    }
    for (f in tr) printf "file %s fns %d checked %d sites %d proven %.1f%%\n", f, fs[f], fc[f], tr[f], tr[f] ? 100 * (tr[f] - un[f]) / tr[f] : 100
    printf "blockers %d by kind:", nb; for (k in kind) printf " %s=%d", k, kind[k]; printf "\n"
    for (j = 1; j <= nf; j++) if (!ok[j] && !tru[j]) { if (blk[j] == 0) nc++; else if (blk[j] <= 2) printf "near %s:%d %s:%s\n", ff[j], fl[j], fn[j], bk[j] }
    printf "unchecked with no unproven site (calls or recursion): %d\n", nc
    printf "inferred total, not marked: %d\n", ni
}' "$T/loc" | sort
