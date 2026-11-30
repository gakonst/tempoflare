#!/bin/sh
# AARA soundness fuzzing and mutants (docs/HILLCLIMB.md, "Implemented: aara").
#
#   tests/aara/fuzz.sh [SEED [N]]    N random programs (default 0xaa7a0000, 60)
#   tests/aara/fuzz.sh mutants [N]   each analysis mutant must be caught
#
# Builds tlc from src-tl/tlc.files and a counting tlc whose interpreter
# (interp.tl, drivers/interp.tl: perl edits on a copy, applied here only)
# prints "c SLOAD SSTORE KECCAK" before each op's outcome line: the storage
# reads of non-extern cells it evaluates (expressions, keys, the read of +=
# and -=, a walk's next link), its writes, and one map-key hash per map
# level of each. tests/aara/fuzz.py runs random programs through both: the
# bound tlc cost infers must cover what ran, for every call.
#
# mutants: aara.tl with one unsound edit each (a loop's per-element cost
# dropped, map2 keys hashed once, an if's else branch skipped, the read of
# += dropped, a walk's next read dropped, an each event counted once, the
# solver halving each row's costs); each must fail: the fuzz finds a bound below what ran,
# or tlc cost refuses the solution itself (E177 against check.tl's worst
# path, E178 when the certificate check rejects the solver's answer).
# Environment: TL0C (default seed/tlc), KEEP=1 (keep the work directory).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
TL0C=${TL0C:-$root/seed/tlc}
W=$(mktemp -d "${TMPDIR:-/tmp}/aarafuzz.XXXXXX")
[ -n "${KEEP:-}" ] && echo "aara fuzz: work in $W" || trap 'rm -rf "$W"' EXIT INT TERM
mkdir -p "$W/src/drivers"

# edit FILE EXPR: perl -0pe EXPR on FILE in place; it must change it
edit() {
    cp "$1" "$1.orig"
    perl -0pi -e "$2" "$1"
    if cmp -s "$1" "$1.orig"; then echo "FAIL aara fuzz: an edit did not apply to $1: $2"; exit 1; fi
}

build() { # out [aara.tl] [interp.tl drivers/interp.tl]
    out=$1; a=${2:-src-tl/aara.tl}; it=${3:-src-tl/interp.tl}; di=${4:-src-tl/drivers/interp.tl}
    set --
    for f in $(cat src-tl/tlc.files); do
        case $f in
            aara.tl) set -- "$@" "$a" ;;
            interp.tl) set -- "$@" "$it" ;;
            drivers/interp.tl) set -- "$@" "$di" ;;
            *) set -- "$@" "src-tl/$f" ;;
        esac
    done
    for f in "$@"; do cat "$f"; printf '\n\034'; done | "$TL0C" build0 > "$out" 2> "$out.err" || { echo "FAIL aara fuzz: build: $(head -c 300 "$out.err")"; return 1; }
    chmod +x "$out"
}

I=$W/src/interp.tl
D=$W/src/drivers/interp.tl
cp src-tl/interp.tl "$I"
cp src-tl/drivers/interp.tl "$D"
edit "$I" 's/(        scalar_key\(\);\n)(        st_get\(IS_V, e_a\[id\], IS_K0, IS_K1\);\n        return push\(IS_V\);)/$1        ac_acc(e_a[id], 0);\n$2/'
edit "$I" 's/(        map_key\(e_b\[id\], e_c\[id\]\);\n)(        st_get\(IS_V, e_a\[id\], IS_K0, IS_K1\);\n        return push\(IS_V\);)/$1        ac_acc(e_a[id], 0);\n$2/'
edit "$I" 's/(        st_get\(d, c >> 3, IS_ARG \+ \(c & 7\), IS_ZERO\);)/        ac_key1(c >> 3);\n$1/'
edit "$I" 's/(        st_get\(d, k - KEY_SCALAR, IS_ZERO, IS_ZERO\);)/        ac_acc(k - KEY_SCALAR, 0);\n$1/'
edit "$I" 's/(        st_get\(d, kn_st\[n\], IS_KN \+ lv \* 2, IS_KN \+ lv \* 2 \+ 1\);)/        ac_acc(kn_st[n], 0);\n$1/'
edit "$I" 's/(            st_get\(IS_CUR, s_b\[s\], IS_K0, IS_K1\);)/            if s_e[s] != 0 {\n                ac_acc(s_b[s], 0);\n            }\n$1/'
edit "$I" 's/(            journal\(s_b\[s\]\);\n            if s >= MAX_STMTS \{\n                fail\(K_LIMIT, 0\);\n            \}\n)(            st_put\(s_b\[s\], IS_K0, IS_K1, IS_V\);)/$1            ac_acc(s_b[s], 1);\n$2/'
edit "$I" 's/(                st_get\(IS_V, s_wn\[s\], IS_K0, IS_K1\);)/                ac_acc(s_wn[s], 0);\n$1/'
edit "$I" 's{\s*\z}{\n\n// tests/aara/fuzz.sh: storage reads (0), writes (1) and map-key hashes (2).\nvar ac_n: [u64; 4];\nfn ac_add(i: u64, d: u64) -> u64 {\n    if i > 2 || d > 2 {\n        return 0;\n    }\n    let v = ac_n[i];\n    if v < 4611686018427387904 {\n        ac_n[i] = v + d;\n    }\n    return 0;\n}\nfn ac_acc(st: u64, w: u64) -> u64 {\n    if st >= MAX_STATES || w > 1 {\n        return 0;\n    }\n    if st_ext[st] {\n        return 0;\n    }\n    ac_add(w, 1);\n    let d = st_kind[st];\n    if d > 2 {\n        d = 2;\n    }\n    ac_add(2, d);\n    return 0;\n}\nfn ac_key1(st: u64) -> u64 {\n    if st < MAX_STATES {\n        if !st_ext[st] {\n            ac_add(0, 1);\n            ac_add(2, 1);\n        }\n    }\n    return 0;\n}\nfn ac_print() -> u64 {\n    put(99);\n    let i = 0;\n    while i < 3 fuel 3 {\n        put(32);\n        put_num(ac_n[i]);\n        ac_n[i] = 0;\n        i = i + 1;\n    }\n    put(32);\n    return 0;\n}\n}'
edit "$D" 's/(fn run_op\(op: u64\) -> u64 \{\n    let r = interp_call\(op\);\n)/fn run_op(op: u64) -> u64 {\n    ac_n[0] = 0;\n    ac_n[1] = 0;\n    ac_n[2] = 0;\n    let r = interp_call(op);\n    ac_print();\n/'

build "$W/tlc_count" src-tl/aara.tl "$I" "$D"

if [ "${1:-}" = mutants ]; then
    n=${2:-40}
    nm=0; nk=0
    # name|perl edit of aara.tl
    while IFS='|' read -r name expr; do
        [ -n "$name" ] || continue
        nm=$((nm + 1))
        cp src-tl/aara.tl "$W/aara_$name.tl"
        edit "$W/aara_$name.tl" "$expr"
        build "$W/tlc_$name" "$W/aara_$name.tl" || exit 1
        if out=$(python3 -B tests/aara/fuzz.py "$W/tlc_$name" "$W/tlc_count" 0xaa7a0000 "$n" "$W" 2>&1); then
            echo "FAIL aara mutant $name survived: $out"
        else
            nk=$((nk + 1)); echo "killed aara mutant $name: $(echo "$out" | grep -m1 'FAIL\|E17' | cut -c1-160)"
        fi
    done <<'EOF'
loop_unregistered|s/            aa_reg\(sz, pv\);\n//
map2_one_hash|s/    aa_add\(l, 2, kd\);/    aa_add(l, 2, 1);/
else_skipped|s/            aa_copy\(l \+ 1, l\);\n            aa_gen\(dep - 1, l \+ 1, o, s_d\[s\], cur, j\);\n//
rmw_read_dropped|s/        if s_e\[s\] != 0 \{\n            aa_access\(l, s_b\[s\], 0\);\n        \}\n//
walk_next_dropped|s/                aa_access\(l \+ 1, s_wn\[s\], 0\);\n//
each_once|s/                    aa_reg\(aa_eeach, pv\);\n/                    aa_edge(cur, pv, AA_LV);\n/
solver_short|s/                let sum = aa_rc\[r \* AA_NR \+ k\];\n                let q = 0;/                let sum = aa_rc[r * AA_NR + k] \/ 2;\n                let q = 0;/
EOF
    echo "aara mutants: $nk of $nm killed"
    [ "$nk" = "$nm" ]
    exit
fi

build "$W/tlc"
python3 -B tests/aara/fuzz.py "$W/tlc" "$W/tlc_count" "${1:-0xaa7a0000}" "${2:-60}" "$W"
