#!/usr/bin/env bash
# lang2 tests (tl only): builds tlc and the stage drivers with TL0C, then
# diffs each program's output against tests/golden-tl/lang2/<name>.out.
# Each stage appends its own block below. UPDATE=1 rewrites the goldens.
set -u
cd "$(dirname "$0")/.."
TL0C=${TL0C:-$PWD/seed/tlc}
export TL0C
# b0 OUT FILE..: build src-tl/FILE.. with scripts/build0.sh.
b0() { local o=$1 f; shift; set -- $(for f in "$@"; do echo "src-tl/$f"; done); scripts/build0.sh -o "$o" "$@" > /dev/null; }
OUT=${OUT:-$(mktemp -d)}
mkdir -p "$OUT"
G=tests/golden-tl/lang2
fail=0
pass=0
b0 "$OUT/tlc" $(cat src-tl/tlc.files) || { echo "build tlc failed"; exit 1; }
b0 "$OUT/parse" rt.tl u256.tl lex.tl parse.tl drivers/parse.tl || { echo "build parse failed"; exit 1; }
b0 "$OUT/parse_tables" rt.tl u256.tl lex.tl parse.tl drivers/parse_tables.tl || { echo "build parse_tables failed"; exit 1; }

# golden NAME CMD...: run CMD, compare stdout+stderr with $G/NAME.out.
golden() {
    local name=$1
    shift
    local got
    got=$("$@" 2>&1)
    if [ "${UPDATE:-0}" = 1 ]; then
        printf '%s\n' "$got" >"$G/$name.out"
    fi
    if [ "$got" == "$(cat "$G/$name.out" 2>/dev/null)" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL $name"
        printf '%s\n' "$got" > "$OUT/got"
        diff "$OUT/got" "$G/$name.out" | head -20
    fi
}

# Examples stay green.
golden tip20 "$OUT/tlc" check examples/tip20.tl
golden tip20_core "$OUT/tlc" check examples/tip20_core.tl

# --- front (parse.tl): dumps and tables of tests/lang2/parse_*.tl ---
for f in tests/lang2/parse_*.tl; do
    n=$(basename "$f" .tl)
    golden "$n" "$OUT/parse_tables" <"$f"
done
golden front_usage "$OUT/tlc"
golden front_limit_cell "$OUT/tlc" check tests/lang2/front_limit_cell.tl
# --- end front ---

# --- check (agent 111): tlc check of checker-semantics programs and mutants ---
for n in keys_scalar keys_scalar_nofit keys_scalar_raw keys_u128 keys_u128_nofit opaque_facts opaque_facts_noguard opaque_facts_live opaque_facts_cell u128 u128_nobound u128_u256bound muldiv muldiv_mulovf muldiv_ceil muldiv_floor nodes nodes_nofit nodes_raw keyed keyed_bound keyed_nosupply keyed_wrongtoken keyed_genesis; do
    golden "$n" "$OUT/tlc" check "tests/lang2/$n.tl"
done
# fees_keyed (lang2 d, e) takes ~10 min per program on a loaded Hand: FEES=1.
if [ "${FEES:-0}" = 1 ]; then
    for n in fees_keyed fees_keyed_u128 fees_keyed_wrongtoken fees_solvent_t fees_solvent_t_wrongtoken; do
        golden "$n" "$OUT/tlc" check "tests/lang2/$n.tl"
    done
fi
# --- end check ---

# --- stage: back (execution backends) ---
golden dst_supply_rare "$OUT/tlc" check tests/lang2/dst_supply_rare.tl
# dstrun NAME ARGS..: the DST (src-tl/tests/dst.files, which runs gen0's
# module of the program) on tests/lang2/NAME.tl  vs NAME.dst.out
DST=$OUT/dst
b0 "$DST" $(cat src-tl/tests/dst.files) || { echo "dst build failed"; exit 1; }
dstrun() {
    local name=$1; shift
    golden "$name.dst" bash -c 'f=$1; shift; "$0" "$@" < "$f"; echo "exit $?"' "$DST" "tests/lang2/$name.tl" "$@"
}
dstrun dst_supply_rare 0x5eed0001 1 10000
# hand NAME ARGS..: the DST with dst/hand.tl's table patches (lang2 runtime
# before the parser emits it) on tests/lang2/NAME.tl  vs NAME.hand.out
HAND=$OUT/hand
b0 "$HAND" $(cat tests/lang2/hand.files) || { echo "hand build failed"; exit 1; }
hand() {
    local name=$1; shift
    golden "$name.hand" bash -c 'f=$1; shift; o=$("$0" "$@" < "$f" 2>&1); c=$?; [ -z "$o" ] || printf "%s\n" "$o"; echo "exit $c"' "$HAND" "tests/lang2/$name.tl" "$@"
}
hand hand_arith 0x5eed0001 2 10000
hand hand_cons_mutant 0x5eed0001 1 10000
hand hand_mul_mutant 0x5eed0001 1 10000
# Enable once lane/lang2-front parses KEY_SCALAR keys and opaque ==/!=:
dstrun keys 0x5eed0001 2 10000
# --- end stage: back ---

# --- stage: prover scaling (feature i, agent 112) ---
golden many_atoms "$OUT/tlc" check tests/lang2/many_atoms.tl
golden many_atoms_bad "$OUT/tlc" check tests/lang2/many_atoms_bad.tl
b0 "$OUT/prover_props" rt.tl sys.tl u256.tl num.tl prover.tl tests/prover_props.tl
golden prover_props-2000 "$OUT/prover_props" 2000
# --- end stage: prover scaling ---

# --- lead (108): witness-free precompiles (lane/precompiles e2930df rewritten with lang2 features) ---
for n in pc_nonce pc_nonce_noguard pc_validator_config pc_validator_config_nobound; do
    golden "$n" "$OUT/tlc" check "tests/lang2/$n.tl"
done
# --- end lead ---

# --- lang3 flow (agent 174): information-flow labels for Zones (src-tl/flow.tl) ---
# tlc check of labeled programs (tests/lang3/flow_*.tl, goldens in
# tests/golden-tl/lang3): accepted zone programs, one rejection per rule, and
# flow_zone_ok's mutants (each must be rejected).
for f in tests/lang3/flow_*.tl; do
    n=$(basename "$f" .tl)
    G=tests/golden-tl/lang3 golden "$n" "$OUT/tlc" check "$f"
done
# Opt-in: an unused secret state appended to unlabeled programs turns the
# pass on and must not change their output.
mkdir -p "$OUT/flow_probe/examples" "$OUT/flow_probe/tests/lang2"
for f in examples/tip20.tl examples/tip20_core.tl tests/lang2/keyed.tl tests/lang2/opaque_facts.tl tests/lang2/u128_nobound.tl tests/lang2/nodes.tl tests/lang2/muldiv.tl; do
    printf '%s\nstate fl_probe: u256 secret(zprobe);\n' "$(cat "$f")" > "$OUT/flow_probe/$f"
    a=$("$OUT/tlc" check "$f" 2>&1)
    b=$(cd "$OUT/flow_probe" && "$OUT/tlc" check "$f" 2>&1)
    if [ "$a" == "$b" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL flow_probe $f"; fi
done
# Labels leave the AST alone: flow_zone_ok's parse tables equal those of a
# copy with every label, zone clause and declassify( ) removed (statement
# source text aside).
sed -E 's/ secret\([A-Za-z0-9_]*\)//g; s/ (zone|declassifier)\([A-Za-z0-9_]*\)//g; s/declassify\(([^()]*)\)/\1/g' tests/lang3/flow_zone_ok.tl > "$OUT/flow_stripped.tl"
if [ "$("$OUT/parse_tables" < tests/lang3/flow_zone_ok.tl | sed 's/ |.*//')" == "$("$OUT/parse_tables" < "$OUT/flow_stripped.tl" | sed 's/ |.*//')" ] && ! grep -q ' secret(\|) zone(\|declassifier(\|declassify(' "$OUT/flow_stripped.tl"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1))
    echo "FAIL flow_ast_same"
fi
# --- end lang3 flow ---
# --- lead (108): u64 externs; precompiles2-witness acceptance (examples/precompiles/lang2, from b0e20a5) ---
for n in extern_u64 extern_u64_wide lang2_gate; do
    golden "$n" "$OUT/tlc" check "tests/lang2/$n.tl"
done
for f in tests/lang2/precompiles/*.tl; do
    golden "precompiles_$(basename "$f" .tl)" "$OUT/tlc" check "$f"
done
# --- end lead u64 ---

echo "lang2: $pass passed, $fail failed"
[ "$fail" = 0 ]

