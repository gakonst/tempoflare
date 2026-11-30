#!/bin/sh
# Translation validation of tl0c's x86 (src-tl/tvx, docs/ARCHITECTURE.md
# Verification, "tvx"), with no cargo: builds tvx with a tl0 compiler from
# src-tl/tvx/tvx.files (tl0c's own files and tvx's), then
#   0. checks tests/tvx/run.sh's expected results (small programs, each
#      function's verdict named in its header);
#   1. validates every function of the full, disk3 and xe validators: the
#      exact tlc build0 input scripts/node-devnet/build-validator.sh makes
#      (KEEP_SRC, its whole-line comments emptied), compiled by tl0c's passes
#      inside tvx, each function's code checked against its source tokens;
#   2. refutes jcc mutants: TVX_MUT=k flips the k-th conditional jump of the
#      disk3 validator's code, MUTANTS of them (default 50) spread evenly
#      over the sites in functions tvx validated in step 1; tvx must FAIL in
#      the function the mutant names. A mutant whose function tvx then skips
#      does not count; one whose jump targets its own fall-through is an
#      equivalent edit (tvx says so; such sites are left out up front) and
#      does not count either; any other mutant tvx validates survives (tvx's
#      interface: TVX_MUT=0 prints "tvx: jcc sites J" and validates
#      nothing, with -v first "tvx: jcc K NAME" a site, " eq" after one
#      whose rel32 is 0; TVX_MUT=k prints "tvx: mutant k flips the jcc at
#      offset O in NAME", with " (equivalent: target is the fall-through)"
#      when its rel32 is 0, and validates that function alone, printing
#      "tvx: mutant k equivalent: no path reaches it" after its ok line when
#      no path executed the flipped jcc; k > J exits 2);
#   3. refutes planted tl0c edits: past miscompiles put back into
#      src-tl/tl0c/gen.tl (docs/BUGS.md 179f9a92, 00520437), a tlc and a tvx
#      built from the edited copy; the edit must change the witness
#      program's code, tvx built from the fixed tree must validate the
#      witness, and tvx built from the edited copy must FAIL on it;
#   4. refutes planted intrinsic edits (tests/tvx/intr_mut.sh): wrong
#      constants, shifts, conditions or register orders in tl0c's lowering
#      of constant division, the divisibility test, syscalls, write,
#      mprotect, call2 and the volatile register saves, each of which a tvx
#      built from the edited copy must FAIL in tests/tvx/intr.tl.
#
#   TL0C=path/to/tlc JOBS=n MUTANTS=n scripts/tvx.sh
#   scripts/tvx.sh --prog FILE...    only build tvx and validate these tl0
#                                    programs (each fed as scripts/test.sh
#                                    builds a one-file program); exit 1 on
#                                    any FAIL (tests/bugrev's tvx_* cases)
#   scripts/tvx.sh --bin             only build tvx; print its path
#   scripts/tvx.sh --result VARIANT  print the path of tvx's output on that
#                                    validator (full, disk3 or xe), running
#                                    it unless kept (scripts/meter.d/tvx.sh)
#
# The validators' inputs are made without building their ELFs (tvx compiles
# them itself) and kept in $OUT/in (default target/tvx) under their
# sha256; tvx's output on each is kept in $OUT/res under the sha256 of the
# input and of the tvx binary, so a second run with nothing changed only
# reads them. The validators run JOBS at once (default 2), as do the
# mutants. TVX_PREBUILT=path uses that tvx binary instead of building one
# (a stub while tvx is written); the planted edits still build tvx from
# their edited copies. Exits 1 on any FAIL in the unmutated validators or
# the expected results, any surviving mutant, or a step that could not run.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd -P)
TL0C="${TL0C:-seed/tlc}"
case $TL0C in /*) ;; *) TL0C=$ROOT/$TL0C ;; esac
OUT="${TL_TVX_OUT:-target/tvx}"
case $OUT in /*) ;; *) OUT=$ROOT/$OUT ;; esac
JOBS="${JOBS:-2}"
MUTANTS="${MUTANTS:-50}"
S=src-tl
mkdir -p "$OUT/in" "$OUT/res" "$OUT/bin" "$OUT/mut" "$OUT/tmp"

# srcof DIR LIST: the build0 input of LIST's files (paths under DIR), each
# then a newline and the 0x1c separator.
srcof() { (cd "$1" && for f in $(cat "$2"); do cat "$f" || exit 1; printf '\n\034'; done); }
# mkbin SRCDIR LIST NAME: build LIST's files (paths under SRCDIR, a src-tl)
# into $OUT/bin, kept under the sha256 of the input and the compiler; prints
# the binary's path.
mkbin() {
    t=$OUT/tmp/$3.src
    srcof "$1" "$2" > "$t" || { echo "tvx.sh: a file of $2 is missing under $1" >&2; return 1; }
    k=$( (sha256sum < "$TL0C"; sha256sum < "$t") | sha256sum | cut -c1-16)
    b=$OUT/bin/$3.$k
    if [ ! -x "$b" ]; then
        "$TL0C" build0 < "$t" > "$b.tmp" 2> "$OUT/tmp/$3.err" ||
            { echo "tvx.sh: $3 does not build: $(head -c 300 "$OUT/tmp/$3.err")" >&2; rm -f "$b.tmp"; return 1; }
        chmod +x "$b.tmp" && mv "$b.tmp" "$b"
    fi
    rm -f "$t" "$OUT/tmp/$3.err"
    echo "$b"
}
# mktvx SRCDIR NAME: tvx built from SRCDIR/tvx/tvx.files (TVX_PREBUILT for
# the tree's own when set).
mktvx() {
    if [ -n "${TVX_PREBUILT:-}" ] && [ "$1" = "$ROOT/$S" ]; then echo "$TVX_PREBUILT"; return 0; fi
    [ -f "$1/tvx/tvx.files" ] || { echo "tvx.sh: no $1/tvx/tvx.files" >&2; return 1; }
    mkbin "$1" "$1/tvx/tvx.files" "$2"
}
# tvxkey BIN: the key results are kept under (the binary's own sha256).
tvxkey() { sha256sum < "$1" | cut -c1-16; }
# mkin VARIANT: the exact tlc build0 input of that validator, kept in
# $OUT/in under its sha256; prints its path. build-validator.sh is given a
# compiler that only reads its input, so no ELF is built, and a TMPDIR of
# its own (node/sources.sh's generated files), removed after.
mkin() {
    w=$(mktemp -d "$OUT/tmp/in.XXXXXX")
    printf '#!/bin/sh\ncat > /dev/null\n' > "$w/nobuild"; chmod +x "$w/nobuild"
    case $1 in full) sf= ;; disk3|xe) sf=$1 ;; *) echo "tvx.sh: no validator $1 (full, disk3, xe)" >&2; rm -rf "$w"; return 1 ;; esac
    if ! (TMPDIR=$w STATE_FILES=$sf KEEP_SRC=$w/all.tl sh scripts/node-devnet/build-validator.sh "$w/nobuild" "$w/elf") > "$w/log" 2>&1; then
        echo "tvx.sh: build-validator.sh ($1) failed: $(tail -n 3 "$w/log" | tr '\n' ' ' | cut -c1-300)" >&2; rm -rf "$w"; return 1
    fi
    sed 's|^[[:space:]]*//.*$||' "$w/all.tl" > "$w/in.tl"
    f=$OUT/in/$1.$(sha256sum < "$w/in.tl" | cut -c1-16).tl
    [ -f "$f" ] || mv "$w/in.tl" "$f"
    rm -rf "$w"
    echo "$f"
}
# summary FILE: "V N S A K F P" from tvx's summary line, or nothing.
summary() {
    sed -n 's/^tvx: \([0-9]*\)\/\([0-9]*\) functions validated (\([0-9]*\) strict, \([0-9]*\) with checker facts assumed; \([0-9]*\) skipped, \([0-9]*\) failed; \([0-9]*\) paths).*/\1 \2 \3 \4 \5 \6 \7/p' "$1" | tail -n 1
}
# result VARIANT TVX: tvx's output on that validator (kept), its path
# printed; FILE.code holds tvx's exit status.
result() {
    in=$(mkin "$1") || return 1
    r=$OUT/res/$(basename "$in" .tl).$(tvxkey "$2").txt
    if [ ! -f "$r" ] || [ ! -f "$r.code" ]; then
        "$2" - < "$in" > "$r.tmp" 2>&1
        echo $? > "$r.code.tmp"
        mv "$r.tmp" "$r"; mv "$r.code.tmp" "$r.code"
    fi
    echo "$r"
}

case ${1:-} in
--bin)
    mktvx "$ROOT/$S" tvx || exit 1
    exit 0 ;;
--result)
    [ $# = 2 ] || { echo "usage: scripts/tvx.sh --result full|disk3|xe" >&2; exit 2; }
    tvx=$(mktvx "$ROOT/$S" tvx) || exit 1
    result "$2" "$tvx" || exit 1
    exit 0 ;;
--one)
    # internal: one validator's run, for the parallel step 1
    result "$2" "$3" > "$OUT/tmp/one.$2" || exit 1
    exit 0 ;;
--mut)
    # internal: one jcc mutant, kept under the input's and tvx's keys
    m=$OUT/mut/$4/$2.txt
    [ -f "$m" ] || { TVX_MUT=$2 "$3" - < "$5" > "$m.tmp" 2>&1; echo "exit $?" >> "$m.tmp"; mv "$m.tmp" "$m"; }
    exit 0 ;;
--prog)
    shift
    tvx=$(mktvx "$ROOT/$S" tvx) || exit 1
    bad=0
    for f in "$@"; do
        [ -f "$f" ] || { echo "tvx.sh: no $f" >&2; bad=1; continue; }
        { cat "$f"; printf '\n\034'; } | "$tvx" - > "$OUT/tmp/prog.out" 2>&1
        c=$?
        sed "s|^|$f: |" "$OUT/tmp/prog.out"
        [ $c = 0 ] || { echo "FAIL $f: tvx exit $c"; bad=1; }
    done
    rm -f "$OUT/tmp/prog.out"
    exit $bad ;;
esac

bad=0
tvx=$(mktvx "$ROOT/$S" tvx) || { echo "FAIL build tvx"; exit 1; }
key=$(tvxkey "$tvx")

# 0. expected results
if [ -f tests/tvx/run.sh ]; then
    if TVX="$tvx" sh tests/tvx/run.sh > "$OUT/tmp/expect" 2>&1; then
        tail -n 1 "$OUT/tmp/expect"
    else
        bad=$((bad + 1)); grep '^FAIL' "$OUT/tmp/expect"; tail -n 1 "$OUT/tmp/expect"
    fi
fi

# 1. the validators
VARS="full disk3 xe"
# shellcheck disable=SC2086
printf '%s\n' $VARS | xargs -P "$JOBS" -I{} sh "$0" --one {} "$tvx"
tv=0; tn=0; ts=0; ta=0; tk=0; tf=0; tp=0
for v in $VARS; do
    r=$(cat "$OUT/tmp/one.$v" 2> /dev/null); rm -f "$OUT/tmp/one.$v"
    if [ -z "$r" ] || [ ! -f "$r" ]; then bad=$((bad + 1)); echo "FAIL $v: no tvx run (its input could not be made)"; continue; fi
    sm=$(summary "$r")
    code=$(cat "$r.code")
    if [ -z "$sm" ]; then bad=$((bad + 1)); echo "FAIL $v: tvx exit $code without a summary: $(tail -n 2 "$r" | tr '\n' ' ' | cut -c1-300)"; continue; fi
    # shellcheck disable=SC2086
    set -- $sm
    tv=$((tv + $1)); tn=$((tn + $2)); ts=$((ts + $3)); ta=$((ta + $4)); tk=$((tk + $5)); tf=$((tf + $6)); tp=$((tp + $7))
    echo "$v: $(grep '^tvx: [0-9]*/[0-9]* functions validated' "$r" | tail -n 1 | sed 's/^tvx: //')"
    if [ "$6" != 0 ] || [ "$code" != 0 ]; then
        bad=$((bad + 1)); echo "FAIL $v: $6 functions fail validation (exit $code; $r)"
        grep '^tvx: .* FAIL' "$r" | head -n 20 | sed 's/^/  /'
    fi
done
echo "tvx: $tv/$tn functions of the validators validated ($ts strict, $ta with checker facts assumed; $tk skipped, $tf failed; $tp paths)"

# 2. jcc mutants of the disk3 validator's code
in=$(mkin disk3) || { bad=$((bad + 1)); echo "FAIL mutants: no disk3 input"; in=; }
mk=0; mn=0; me=0; ms=0
if [ -n "$in" ]; then
    mdir=$OUT/mut/$(basename "$in" .tl).$key
    mkdir -p "$mdir"
    [ -f "$mdir/map" ] || { TVX_MUT=0 "$tvx" - -v < "$in" > "$mdir/map.tmp" 2> /dev/null; mv "$mdir/map.tmp" "$mdir/map"; }
    j=$(sed -n 's/^tvx: jcc sites \([0-9]*\)$/\1/p' "$mdir/map")
    # the sites in functions tvx validated on disk3 (step 1's kept output),
    # their jump not to their own fall-through: every Kth of them
    r3=$OUT/res/$(basename "$in" .tl).$key.txt
    sed -n 's/^tvx: \([A-Za-z0-9_]*\) ok (.*/\1/p' "$r3" 2> /dev/null > "$mdir/okfns"
    awk 'NR == FNR { ok[$1] = 1; next } $1 == "tvx:" && $2 == "jcc" && $3 ~ /^[0-9]+$/ && NF == 4 && ($4 in ok) { print $3 }' "$mdir/okfns" "$mdir/map" > "$mdir/cands"
    nc=$(wc -l < "$mdir/cands" | tr -d ' ')
    neq=$(grep -c '^tvx: jcc [0-9]* .* eq$' "$mdir/map")
    if [ -z "$j" ] || [ "$j" = 0 ] || [ "$nc" = 0 ]; then
        bad=$((bad + 1)); echo "FAIL mutants: TVX_MUT=0 -v printed no 'tvx: jcc sites J' or no site in a validated function (J=${j:-none}, $nc candidates)"
    else
        step=$((nc / MUTANTS)); [ $step -ge 1 ] || step=1
        ks=$(awk -v s="$step" -v n="$MUTANTS" '(NR - 1) % s == s - 1 && c < n { print; c++ }' "$mdir/cands")
        # k > J must exit 2, naming no site
        TVX_MUT=$((j + 1)) "$tvx" - < "$in" > "$mdir/over" 2>&1
        oc=$?
        if [ $oc != 2 ] || grep -q 'flips the jcc' "$mdir/over"; then bad=$((bad + 1)); echo "FAIL mutants: TVX_MUT=$((j + 1)) (past the $j sites) exited $oc, not 2"; fi
        # shellcheck disable=SC2086
        printf '%s\n' $ks | xargs -P "$JOBS" -I{} sh "$0" --mut {} "$tvx" "$(basename "$mdir")" "$in"
        for k in $ks; do
            m=$mdir/$k.txt
            ml=$(grep -m 1 "^tvx: mutant $k flips the jcc at offset [0-9]* in " "$m")
            if [ -z "$ml" ]; then bad=$((bad + 1)); echo "FAIL mutant $k: tvx named no flipped jcc: $(tail -n 2 "$m" | tr '\n' ' ' | cut -c1-200)"; continue; fi
            fn=$(echo "$ml" | sed 's/^tvx: mutant [0-9]* flips the jcc at offset [0-9]* in \([^ ]*\).*/\1/')
            code=$(sed -n 's/^exit \([0-9]*\)$/\1/p' "$m" | tail -n 1)
            case $ml in *"(equivalent: "*) me=$((me + 1)); continue ;; esac
            if grep -q "^tvx: $fn skip" "$m"; then ms=$((ms + 1)); continue; fi
            # validated, but no path of the function reaches the flipped jcc
            # (code after a return or a never-returning call): equivalent
            if grep -q "^tvx: mutant $k equivalent: no path reaches it" "$m"; then me=$((me + 1)); continue; fi
            mn=$((mn + 1))
            if [ "$code" = 1 ] && grep -q "^tvx: $fn FAIL" "$m"; then
                mk=$((mk + 1))
            else
                bad=$((bad + 1)); echo "FAIL mutant $k survives (exit $code): ${ml#tvx: }"
                grep "^tvx: $fn " "$m" | head -n 2 | sed 's/^/  /'
            fi
        done
        echo "tvx mutants refuted $mk/$mn (every $step-th of the $nc jcc sites in functions tvx validates, of $j; $neq sites jump to their fall-through; $me equivalent, $ms skipped)"
    fi
fi

# 3. planted tl0c edits: gmut NAME FILE PERL WITNESS... (PERL a perl -0pe
# edit of src-tl/FILE)
gk=0; gn=0
tlc0=$(mkbin "$ROOT/$S" "$ROOT/seed/FILES" tlc) || { bad=$((bad + 1)); tlc0=; echo "FAIL gen mutants: the tree's tlc does not build"; }
gmut() {
    [ -n "$tlc0" ] || return
    name=$1; file=$2; edit=$3; shift 3
    d=$OUT/gm.$name; rm -rf "$d"; mkdir -p "$d/src-tl"
    (cd "$S" && { cat "$ROOT/seed/FILES" tvx/tvx.files; echo tvx/tvx.files; } | sort -u | xargs cp --parents -t "$d/src-tl") 2> "$d/err" ||
        { bad=$((bad + 1)); gn=$((gn + $#)); echo "FAIL gen mutant $name: could not copy its sources: $(head -c 200 "$d/err")"; rm -rf "$d"; return; }
    perl -0pe "$edit" "$S/$file" > "$d/src-tl/$file"
    if cmp -s "$S/$file" "$d/src-tl/$file"; then bad=$((bad + 1)); gn=$((gn + $#)); echo "FAIL gen mutant $name: the edit did not apply to $S/$file"; rm -rf "$d"; return; fi
    if ! { srcof "$d/src-tl" "$ROOT/seed/FILES" | "$TL0C" build0 > "$d/tlc" 2> "$d/err" && chmod +x "$d/tlc"; }; then
        bad=$((bad + 1)); gn=$((gn + $#)); echo "FAIL gen mutant $name: tlc does not build: $(head -c 200 "$d/err")"; rm -rf "$d"; return
    fi
    mt=$(TVX_PREBUILT= mktvx "$d/src-tl" "gm.$name") ||
        { bad=$((bad + 1)); gn=$((gn + $#)); echo "FAIL gen mutant $name: tvx does not build from the edited copy"; rm -rf "$d"; return; }
    for w in "$@"; do
        gn=$((gn + 1))
        { cat "$w"; printf '\n\034'; } > "$d/w.src"
        "$tlc0" build0 < "$d/w.src" > "$d/w0" 2> /dev/null
        "$d/tlc" build0 < "$d/w.src" > "$d/w1" 2> /dev/null
        if cmp -s "$d/w0" "$d/w1"; then bad=$((bad + 1)); echo "FAIL gen mutant $name: the edit does not change $w's code"; continue; fi
        "$tvx" - < "$d/w.src" > "$d/ok.out" 2>&1
        c0=$?
        if [ $c0 != 0 ] || [ -z "$(summary "$d/ok.out")" ]; then bad=$((bad + 1)); echo "FAIL gen mutant $name: tvx of the fixed tree does not validate $w (exit $c0): $(grep -m 1 'FAIL' "$d/ok.out" || tail -n 1 "$d/ok.out")"; continue; fi
        "$mt" - < "$d/w.src" > "$d/m.out" 2>&1
        c1=$?
        if [ $c1 = 1 ] && grep -q '^tvx: [A-Za-z0-9_]* FAIL' "$d/m.out"; then
            gk=$((gk + 1)); echo "refuted gen mutant $name ($w): $(grep -m 1 '^tvx: [A-Za-z0-9_]* FAIL' "$d/m.out" | sed 's/^tvx: //')"
        else
            bad=$((bad + 1)); echo "FAIL gen mutant $name survives on $w: exit $c1"
        fi
    done
    rm -rf "$d"
    rm -f "$mt" "$d/tlc"
}
# 179f9a92: a @pre a @trusted caller need not meet, not checked on entry
# (t0_pre_entry returns before its checks), so its proven index and sums
# lose their traps.
gmut pre-entry tl0c/gen.tl 's/(    if sf_pv_ck\(i\) == 0) \{\n        return 0;/$1 || i < MAX_FN {\n        return 0;/' \
    tests/tl0/pv_index_trap.tl tests/tl0/pv_trusted_chain_trap.tl
# 00520437: a @span length not checked on entry (no t0_span_entry), so a
# product bounded by it loses its overflow trap.
gmut span-entry tl0c/gen.tl 's/    if sf_pv_sck\(i\) && sf_pv_cs\(cs\) == 0 \{\n        t0_span_entry\(i\);\n    \}\n//' \
    tests/tl0/pv_trusted_spanlen_trap.tl tests/tl0/pv_trusted_spanlen_const_trap.tl
echo "tvx gen mutants refuted $gk/$gn"

# 4. planted intrinsic edits
if [ -f tests/tvx/intr_mut.sh ]; then
    if TL0C="$TL0C" sh tests/tvx/intr_mut.sh > "$OUT/tmp/intr_mut" 2>&1; then
        tail -n 1 "$OUT/tmp/intr_mut"
    else
        bad=$((bad + 1)); grep '^FAIL' "$OUT/tmp/intr_mut" | head -n 11; tail -n 1 "$OUT/tmp/intr_mut"
    fi
fi
rm -rf "$OUT/tmp"
[ $bad = 0 ]
