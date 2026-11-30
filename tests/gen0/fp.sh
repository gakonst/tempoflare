#!/bin/sh
# gen0's footprints (src-tl/gen0.tl g0_fp*, docs/HILLCLIMB.md "Implemented:
# footprint"): P_fp_OP(c20, a, out, sl) of every op of a node-bound
# program. For fp.tl (the class rules), fp2.tl (packed fields, account
# cells) and examples/tip20_core.tl (the node's TIP-20 balance moves):
#   golden  each op's entries' flags and depth (fp.golden), and the exact
#           slots of tip20_core's transfer_from and mint: the reference
#           layout's (cast index: balances at 9, allowances at 10,
#           total_supply 8, supply_cap 13);
#   fuzz    fz.tl over stub_fp.tl: cover, window and commute (fz.tl's
#           header), FZ_N trials (default 30000) from FZ_SEED (default 1);
#           each check must run and none fail.
# FP_MUT=1 also rewrites gen0.tl's analysis into each of the mutants below
# (a rule dropped or inverted) and wants every one killed by the golden or
# the fuzz.
# GEN0: a built gen0 (else built here). TL0C: the compiler (seed/tlc).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
D=$ROOT/tests/gen0
S=$ROOT/src-tl
TL0C=${TL0C:-$ROOT/seed/tlc}
FZ_N=${FZ_N:-30000}
FZ_SEED=${FZ_SEED:-1}
T=$(mktemp -d "${TMPDIR:-/tmp}/tlfp.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
fail=0

mkgen0() { # gen0.tl out
  for f in $S/rt.tl $S/sys.tl $S/u256.tl $S/num.tl $S/lex.tl $S/parse.tl $S/prover.tl $S/check.tl $S/x86.tl $S/flow.tl $S/errs.tl $S/lin.tl $S/aara.tl $S/costw.tl "$1" $S/drivers/gen0.tl; do cat "$f"; printf '\n\034'; done > "$T/g.src"
  "$TL0C" build0 < "$T/g.src" > "$2" 2> "$T/g.err" || return 1
  chmod +x "$2"
}

# mk GEN0 PROGRAM PREFIX DRIVER OUT: the program's module over the stub
mk() {
  "$1" "$ROOT/$2" "$3" > "$T/mod.tl" 2> /dev/null || return 1
  for f in $S/rt.tl $S/sys.tl $S/exec/word.tl $S/node/pc_lg.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl "$T/mod.tl" $D/stub_fp.tl $D/fz.tl $D/$4.tl; do cat "$f"; echo; done > "$T/t.src"
  "$TL0C" build0 < "$T/t.src" > "$5" 2> "$T/t.err" || return 1
  chmod +x "$5"
}

# check GEN0 TAG: golden and fuzz of the three programs; 0 when all hold
check() {
  : > "$T/got"
  ok=0
  for p in fp:tests/gen0/fp.tl:tlfp:drive_fp fp2:tests/gen0/fp2.tl:tlf2:drive_fp2 tip20_core:examples/tip20_core.tl:tlg_tip20_core:drive_tip20c; do
    n=$(echo "$p" | cut -d: -f1); prog=$(echo "$p" | cut -d: -f2); pre=$(echo "$p" | cut -d: -f3); drv=$(echo "$p" | cut -d: -f4)
    if ! mk "$1" "$prog" "$pre" "$drv" "$T/t.$n"; then
      echo "$2 $n: build failed: $(head -c 200 "$T/t.err" 2> /dev/null)"; ok=1; continue
    fi
    echo "== $n" >> "$T/got"
    "$T/t.$n" g >> "$T/got" || ok=1
    if [ "$n" = tip20_core ]; then
      echo "== $n keys" >> "$T/got"
      "$T/t.$n" k >> "$T/got" || ok=1
    fi
    if "$T/t.$n" f "$FZ_SEED" "$FZ_N" > "$T/fz.$n" 2>&1; then
      line=$(tail -n 1 "$T/fz.$n")
      cov=$(echo "$line" | cut -d' ' -f3); win=$(echo "$line" | cut -d' ' -f5); com=$(echo "$line" | cut -d' ' -f7)
      if [ "$cov" -eq 0 ] || [ "$win" -eq 0 ] || [ "$com" -eq 0 ]; then echo "$2 $n: a check never ran: $line"; ok=1; fi
      echo "$n: $line" >> "$T/fzsum"
    else
      echo "$2 $n: fuzz failed: $(tr '\n' ' ' < "$T/fz.$n" | head -c 200)"; ok=1
    fi
  done
  if ! diff "$D/fp.golden" "$T/got" > "$T/gdiff"; then
    echo "$2: golden differs: $(head -n 6 "$T/gdiff" | tr '\n' ' ')"; ok=1
  fi
  return $ok
}

if [ -n "${GEN0:-}" ]; then cp "$GEN0" "$T/gen0"; elif ! mkgen0 $S/gen0.tl "$T/gen0"; then echo "FAIL gen0 fp: gen0 build: $(head -c 300 "$T/g.err")"; exit 1; fi
: > "$T/fzsum"
if check "$T/gen0" fp; then
  echo "PASS gen0 fp: footprints' flags, depths and tip20_core's slots as fp.golden; fuzz $(tr '\n' ';' < "$T/fzsum")"
else
  echo "FAIL gen0 fp"; fail=1
fi
if [ "${FP_MUT:-0}" = 1 ]; then
  # each mutant: a replacement in gen0.tl (old, new) and the rule it breaks
  cat > "$T/muts.py" << 'EOF'
M = [
 ("eq_add", "a write by = counted additive", "            let u = G0_FPU_WS;", "            let u = G0_FPU_WD;"),
 ("val_add", "a value read of a written cell ignored", "if (u & (G0_FPU_WS | G0_FPU_RO)) == 0 && g0_sw[s] == 0", "if (u & G0_FPU_WS) == 0 && g0_sw[s] == 0"),
 ("ne_mono", "an equality require counted monotone", "    if l == 0 && r == 0 {\n        return 0;\n    }\n    return 3;\n}", "    if l == 0 && r == 0 {\n        return 0;\n    }\n    return 1;\n}"),
 ("neg_id", "a difference's direction not inverted", "    if a == 1 {\n        return 2;\n    }", "    if a == 1 {\n        return 1;\n    }"),
 ("le_flip", "a <= require's window the wrong way", "    if op == 0 || op == 1 {\n        return g0_fpcomb(g0_fpneg(l), r);", "    if op == 0 || op == 1 {\n        return g0_fpcomb(l, g0_fpneg(r));"),
 ("dir3_guard", "a non-monotone require read as a guard", "        } else {\n            u = G0_FPU_RO;\n        }", "        } else {\n            u = G0_FPU_RG;\n        }"),
 ("if_guard", "an if's condition read as a require", "g0_fpatoms(g0_at_s_a(s), g0_at_s_b(s), G0_FPU_RO);", "g0_fpatoms(g0_at_s_a(s), g0_at_s_b(s), 0);"),
 ("const_key", "a constant key printed as none", "        return g0_loc(G0_C0 + k - KEY_CONST);", "        return g0_loc(0);"),
 ("acct_self", "an account cell's entry at the program's account", "hd_copy(out + 32, out + 76, 20);", "hd_zero(out + 32, 20);"),
 ("depth_node", "a key read from a cell counted at depth 0", "    if d == NIL || d >= ASM_MAX_DEPTH {\n        return NIL;\n    }\n    return d + 1;\n}", "    if d == NIL || d >= ASM_MAX_DEPTH {\n        return NIL;\n    }\n    return d;\n}"),
 ("no_entry", "an op's last access left out", "    g0_fpn = g0_fpn + 1;\n    return 0;\n}", "    if g0_fpn < 2 {\n        g0_fpn = g0_fpn + 1;\n    }\n    return 0;\n}"),
]
EOF
  cat > "$T/mut.py" << 'EOF'
import sys
exec(open(sys.argv[1]).read())
i = int(sys.argv[2])
src = open(sys.argv[3]).read()
name, why, old, new = M[i]
if src.count(old) != 1:
    sys.exit(3)
open(sys.argv[4], "w").write(src.replace(old, new))
print(name + ": " + why)
EOF
  nm=$(python3 -c "exec(open('$T/muts.py').read()); print(len(M))")
  i=0; killed=0
  while [ "$i" -lt "$nm" ]; do
    if ! w=$(python3 "$T/mut.py" "$T/muts.py" "$i" "$S/gen0.tl" "$T/gen0m.tl"); then
      echo "FAIL gen0 fp mutant $i: its site is not in gen0.tl"; fail=1; i=$((i + 1)); continue
    fi
    if ! mkgen0 "$T/gen0m.tl" "$T/gen0m"; then
      echo "FAIL gen0 fp mutant $w: does not build"; fail=1
    elif check "$T/gen0m" mutant > "$T/mout" 2>&1; then
      echo "FAIL gen0 fp mutant $w: survived"; fail=1
    else
      killed=$((killed + 1))
      echo "killed $w ($(head -n 1 "$T/mout" | head -c 160))"
    fi
    i=$((i + 1))
  done
  [ "$fail" = 1 ] || echo "PASS gen0 fp mutants: $killed of $nm killed"
fi
exit $fail
