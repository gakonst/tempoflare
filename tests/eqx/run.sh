#!/bin/sh
# eqx (src-tl/tvx/eq.tl) on the xe validator's exact tlc build0 input:
# target 1 hd_spend == xe_spend, target 2 hd_ftt_sg == np_sstore's dynamic
# part, target 3 hd_ftt_sg == xe_sst_gas at the T7+ table; then mutants
# (a guard, lemma, constant or case per statement), each of which eqx must
# refute on its target with a path.
#
#   TL0C=path/to/tlc EQX_IN=input.tl tests/eqx/run.sh
#
# Builds eqx from src-tl/tvx/eqx.files with TL0C (default seed/tlc). The
# input is EQX_IN, else made the way scripts/node-devnet/build-validator.sh
# makes it (STATE_FILES=xe, KEEP_SRC, whole-line comments emptied; a
# compiler that only reads its input, so no ELF is built) and kept in
# target/eqx/in under its sha256. Exits 1 when the proof fails, a mutant
# survives, a mutant's edit does not apply, or a step cannot run.
set -u
cd "$(dirname "$0")/../.."
ROOT=$(pwd -P)
TL0C="${TL0C:-seed/tlc}"
case $TL0C in /*) ;; *) TL0C=$ROOT/$TL0C ;; esac
OUT=$ROOT/target/eqx
mkdir -p "$OUT/in" "$OUT/tmp"
T=$(mktemp -d "$OUT/tmp/run.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
fail=0

# eqx
(cd src-tl && for f in $(cat tvx/eqx.files); do cat "$f" || exit 1; printf '\n\034'; done) > "$T/eqx.src" || { echo "eqx: a file of src-tl/tvx/eqx.files is missing"; exit 1; }
"$TL0C" build0 < "$T/eqx.src" > "$T/eqx" 2> "$T/eqx.err" || { echo "eqx: does not build: $(head -c 300 "$T/eqx.err")"; exit 1; }
chmod +x "$T/eqx"

# the xe validator's input
IN="${EQX_IN:-}"
if [ -z "$IN" ]; then
    w=$T/in
    mkdir -p "$w"
    printf '#!/bin/sh\ncat > /dev/null\n' > "$w/nobuild"; chmod +x "$w/nobuild"
    if ! (TMPDIR=$w STATE_FILES=xe KEEP_SRC=$w/all.tl sh scripts/node-devnet/build-validator.sh "$w/nobuild" "$w/elf") > "$w/log" 2>&1; then
        echo "eqx: build-validator.sh (xe) failed: $(tail -n 3 "$w/log" | tr '\n' ' ' | cut -c1-300)"; exit 1
    fi
    sed 's|^[[:space:]]*//.*$||' "$w/all.tl" > "$w/in.tl"
    IN=$OUT/in/xe.$(sha256sum < "$w/in.tl" | cut -c1-16).tl
    [ -f "$IN" ] || mv "$w/in.tl" "$IN"
fi
[ -f "$IN" ] || { echo "eqx: no input $IN"; exit 1; }

# the proof
s0=$(date +%s)
"$T/eqx" - < "$IN" > "$T/base.txt" 2>&1
rc=$?
s1=$(date +%s)
grep '^eqx' "$T/base.txt"
for tg in 'hd_spend == xe_spend' 'hd_ftt_sg == np_sstore' 'hd_ftt_sg == xe_sst_gas'; do
    if ! grep -q "^eqx: $tg ok (" "$T/base.txt"; then
        echo "eqx: FAIL: $tg did not hold (exit $rc)"; fail=1
    fi
done
[ $rc = 0 ] || { echo "eqx: FAIL: exit $rc"; fail=1; }
echo "eqx: proof $((s1 - s0)) s"

# mutants: NAME, a tab, the target that must refute it, a tab, then a perl
# -0 substitution that must change the input exactly once
mutants() {
cat <<'EOF'
xe_guard_scale	hd_spend == xe_spend	s/(if x > XE_U64 - )\(XE_SCALE - 1\)( \{)/$1XE_SCALE$2/
xe_guard_none	hd_spend == xe_spend	s/(if x > XE_U64)( - \(XE_SCALE - 1\))( \{)/$1$3/
xe_mulhi_gt1	hd_spend == xe_spend	s/(if mulhi\(g, p\) )!= 0( \{\n\s*return XE_U64;)/$1> 1$2/
xe_round	hd_spend == xe_spend	s/(return \(x \+ \(XE_SCALE - )1(\)\) \/ XE_SCALE;)/${1}2$2/
hd_guard_k1	hd_spend == xe_spend	s/(if gas <= \(18446744073709551615 - \(HD_SCALE - )1(\)\) \/ p \{)/${1}2$2/
hd_guard_q1	hd_spend == xe_spend	s/(if gas <= \(18446744073709551615 - \(HD_SCALE - 1\)\) \/ p)( \{)/$1 + 1$2/
hd_zero	hd_spend == xe_spend	s/(let p = w_low64\(price\);\n\s*if p == 0 \{\n\s*w_set64\(d, )0(\);)/${1}1$2/
hd_fast_round	hd_spend == xe_spend	s/(w_set64\(d, wadd\(wmul\(gas, p\), HD_SCALE - )1(\) \/ HD_SCALE\);)/${1}2$2/
hd_wide_round	hd_spend == xe_spend	s/(w_mul\(d, hd_tw\(16\), price\);\n\s*w_set64\(hd_tw\(16\), HD_SCALE - )1(\);)/${1}2$2/
sg_refund_swap	hd_ftt_sg == np_sstore	s/(g = gp\(GP_SSTORE_RESET\);\n\s*if w_is_zero\(val\) \{\n\s*rf = gp\(GP_SSTORE_)CLEAR_REFUND/${1}SET_REFUND/
sg_set_off1	hd_ftt_sg == np_sstore	s/(\n\s*g = )gp\(GP_SSTORE_SET\);/${1}wadd(gp(GP_SSTORE_SET), 1);/
sg_clear_sign	hd_ftt_sg == np_sstore	s/(\n\s*rf = )wsub\(0, gp\(GP_SSTORE_CLEAR_REFUND\)\);/${1}gp(GP_SSTORE_CLEAR_REFUND);/
np_dirty_drop	hd_ftt_sg == np_sstore	s/(\n\s*)if w_is_zero\(cur\) \{\n\s*rf = neg\(gp\(GP_SSTORE_CLEAR_REFUND\)\);\n\s*\} else (if w_is_zero\(val\) \{)/$1$2/
np_restore_swap	hd_ftt_sg == np_sstore	s/(rf = neg\(gp\(GP_SSTORE_CLEAR_REFUND\)\);\n\s*\} else if w_is_zero\(val\) \{\n\s*rf = gp\(GP_SSTORE_CLEAR_REFUND\);\n\s*\}\n\s*\}\n\s*if w_eq\(orig, val\) \{\n\s*if w_is_zero\(orig\) \{\n\s*rf = wadd\(rf, gp\(GP_SSTORE_)SET_REFUND/${1}CLEAR_REFUND/
np_reset_swap	hd_ftt_sg == np_sstore	s/(g = wadd\(g, gp\(GP_SSTORE_)RESET\)\);/${1}SET));/
xe_sst_off1	hd_ftt_sg == xe_sst_gas	s/(if eqcv == 1 \|\| eqoc == 0 \{\n\s*return 100;\n\s*\}\n\s*return )2900;/${1}2901;/
xe_sst_dirty_drop	hd_ftt_sg == xe_sst_gas	s/if eqcv == 1 \|\| eqoc == 0 \{/if eqcv == 1 {/
sg_restore_flip	hd_ftt_sg == xe_sst_gas	s/(rf = wsub\(0, gp\(GP_SSTORE_CLEAR_REFUND\)\);\n\s*\} else if w_is_zero\(val\) \{\n\s*rf = gp\(GP_SSTORE_CLEAR_REFUND\);\n\s*\}\n\s*\}\n\s*if w_eq\(orig, val\)) \{/$1 == 0 {/
EOF
}
nm=0
nk=0
mutants > "$T/mutants"
while IFS='	' read -r name tg sub; do
    [ -n "$name" ] || continue
    nm=$((nm + 1))
    perl -0pe "\$n += ($sub); END { print STDERR \"\$n\\n\" }" "$IN" > "$T/m.tl" 2> "$T/m.n"
    if [ "$(cat "$T/m.n")" != 1 ] || cmp -s "$IN" "$T/m.tl"; then
        echo "eqx: mutant $name: the edit does not apply once ($(cat "$T/m.n"))"; fail=1; continue
    fi
    "$T/eqx" - < "$T/m.tl" > "$T/m.txt" 2>&1
    r=$?
    line=$(grep "^eqx: $tg " "$T/m.txt")
    if [ $r != 0 ] && echo "$line" | grep -q ' FAIL .* path [01]'; then
        nk=$((nk + 1))
        echo "eqx: mutant $name refuted: ${line#eqx: }"
    else
        echo "eqx: mutant $name SURVIVES: $line"; fail=1
    fi
done < "$T/mutants"
echo "eqx: $nk/$nm mutants refuted"
exit $fail
