// tlc in tl0: one executable for the tl-ledger compiler's subcommands,
// built by stage0 from the files src-tl/tlc.files lists, in order (this one
// last):
//
//   tlc check FILE         check; diagnostics as tempolang::diag's Display
//   tlc run FILE           the tl0 interpreter (drivers/interp.tl's commands
//                          on stdin, the program from FILE)
//   tlc build0             tl0c (tl0c/compile.tl): a tl0 program on stdin,
//                          its static x86-64 ELF on stdout
//   tlc build0 syms        the same program's function addresses, one
//                          "<hex address> <name>" line each
//   tlc build0 sums        per function, its + sums the checker proved
//                          cannot carry (compiled without the jb trap)
//                          and the rest
//   tlc check0             the same program's safety report (tl0c/safety.tl:
//                          cost bounds, trap sites, allocation in run)
//   tlc meter0             one tl0 file's function lines checked, @trusted
//                          and @legacy (tl0c/checked.tl, scripts/meter.sh)
//   tlc mem0               the same program's memory bound: per kind, as a
//                          form in its @mem_input inputs, what has none and
//                          its largest sites (tl0c/mem.tl)
//   tlc infer0             the same program's functions: checked, @trusted,
//                          inferred checked or not (tl0c/infer.tl)
//   tlc cost FILE          check, then each op's worst-path storage operations
//   tlc facts FILE         check, then each op's footprint, cell algebra, cost
//                          and the states' widths (docs/HILLCLIMB.md,
//                          "Implemented: facts")
//   tlc bench              not yet (exit 2)
//
// check prints what src/main.rs printed, byte for byte. A parse
// error's message comes from the id, token and operand parse.tl's fail_m
// records (pe_full), formatted as src/parse.rs's Diag text (tlc_pm), which
// also has the tl-only bounds' and lang2/lang3 forms' messages (ids 27 on).
// Diagnostic messages come from
// the parts check.tl records with ck_rec set (ck_record).

const TS_OK = 0;
const TS_OPS = 7;
const TS_ALIAS = 14;
const TS_PATHS = 29;
const TS_OBL = 38;
const TS_ERR = 69;
const TS_ERR2 = 78;
const TS_K0 = 82;
const TS_K1 = 92;
const TS_K2 = 101;
const TS_K3 = 111;
const TS_K4 = 124;
const TS_K5 = 145;
const TS_K6 = 153;
const TS_PK0 = 159;
const TS_PK1 = 166;
const TS_PK2 = 171;
const TS_PK3 = 176;
const TS_OPQ = 182;
const TS_CP = 187;
const TS_UIN = 205;
const TS_USTMT = 231;
const TS_OIN = 313;
const TS_OSTMT = 343;
const TS_MAY = 368;
const TS_BRK = 392;
const TS_SUM = 413;
const TS_CHG = 421;
const TS_BUT = 435;
const TS_CHG2 = 441;
const TS_QCQ = 454;
const TS_RAE = 459;
const TS_INVQ = 566;
const TS_QP = 578;
const TS_GEN = 582;
const TS_QC = 628;
const TS_LIM = 632;
const TS_W0 = 665;
const TS_W1 = 679;
const TS_W2 = 709;
const TS_W3 = 739;
const TS_W4 = 765;
const TS_W5 = 798;
const TS_ALI = 810;
const TS_PATH = 826;
const TS_REJ = 838;
const TS_REJ2 = 851;
const TS_ARROW = 863;
const TS_THEN = 868;
const TS_ELSE = 873;
const TS_EQ = 878;
const TS_NE = 883;
const TS_PW = 888;
const TS_M256 = 900;
const TS_M128 = 909;
const TS_PLUS = 918;
const TS_MINUS = 922;
const TS_COMMA = 1028;
const TS_COLON = 1043;
const TS_NOREAD = 1101;
const TS_USAGE = 1205;
const TS_BUILD0 = 1341;
const TS_BENCH = 1405;
const TS_PERR = 1450;
const TS_C_CHECK = 1465;
const TS_C_RUN = 1475;
const TS_C_BENCH = 1483;
const TS_C_BUILD0 = 1489;
var tlc_strs: [u8; 1557] = ": ok: \0 ops, \0 alias cases, \0 paths, \0 proof obligations discharged\n\0: error[\0]: \0underflow\0overflow\0invariant\0conservation\0require_after_effect\0genesis\0limit\0syntax\0name\0type\0limit\0op `\0`: cannot prove `\0` does not underflow in `\0` does not underflow (no require implies the amount is at most the current value)\0` does not overflow u256 in `\0` does not overflow u256\0` may break invariant `\0` breaks invariant `\0): sum(\0) changes by \0 but \0 changes by \0`: `\0` follows a state write; every check must come before the first write so a revert leaves no partial writes\0invariant `\0` (\0) does not hold in the all-zero genesis state\0`: \0 exceeds the tl checker's bounds\0a coefficient\0the number of symbolic values\0the number of facts on a path\0the number of map entries\0the number of branches on a path\0a condition\0\n    aliasing: \0\n    path: \0: rejected (\0 error(s))\n\0 -> \0then\0else\0 == \0 != \0 (pairwise)\0max_u256\0max_u128\0 + \0 - \0 bytes of x86-64 (SysV: rdi = cell pointers, rsi = args, rax = 0 or error index)\n\0 bytes  \0  cells: [\0, \0]\n\0  error \0: \0`: line \0` follows a state write\0`: more than 64 cells\0: cannot read: No such file or directory (os error 2)\n\0: cannot write: Permission denied (os error 13)\n\0usage: tlc check <file.tl> | tlc gen <file.tl> <out.bin> | tlc run <file.tl> | tlc dst <file.tl> [seed [n_seeds [n_ops]]] | tlc build0\n\0build0: not yet (needs the tl0 compiler in tl0, lane fixpoint)\n\0bench: not yet (port of src/bin/tlbench.rs)\n\0: parse error\n\0check\0gen\0run\0dst\0bench\0build0\0`: the native backend does not compile for loops (gen0 does)\0";

// ---- output helpers ----

// TLC_UWORDS: guard bounds as named consts (check0 reads a const, not an expression, in a condition).
const TLC_UWORDS = U_LIMBS / 4;

// String TS_x of tlc_strs (NUL-terminated).
@total fn tlc_s(o: u64) -> u64 {
    let i = o;
    let k = 0;
    while k < 4096 fuel 4096 {
        if i >= 1557 {
            fail(K_LIMIT, 0);
        }
        let c = tlc_strs[i];
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
        k = k + 1;
    }
    return 0;
}

// The NUL-terminated string at addr.
fn tlc_z(a: u64) -> u64 {
    let i = 0;
    if a > 140737488355328 {
        fail(K_LIMIT, 0);
    }
    while i < 4096 && load8(a + i) != 0 fuel 4096 {
        put(load8(a + i));
        i = i + 1;
    }
    return 0;
}

// Whether the NUL-terminated string at a equals string TS_x.
fn tlc_is(a: u64, o: u64) -> u64 {
    let i = 0;
    if o >= 1557 {
        fail(K_LIMIT, 0);
    }
    while i < 4096 fuel 4096 {
        let q = o + i;
        if q >= 1557 {
            fail(K_LIMIT, 0);
        }
        if load8(a + i) != tlc_strs[q] {
            return 0;
        }
        if load8(a + i) == 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// rt.tl's out buffer to stderr instead of stdout.
@total fn tlc_eflush() -> u64 {
    sys_write_part(2, bufaddr(out), 0, n_out);
    n_out = 0;
    return 0;
}

@total fn tlc_param(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let b = op_p0[op];
    if b >= MAX_ALL_PARAMS || k >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let q = b + k;
    if q >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    put_src(pa_s[q], pa_e[q]);
    return 0;
}

// ---- diagnostics as tempolang::diag's Display ----

var tlc_ri: u64;

// Field off of diagnostic record tlc_ri (check.tl's ck_rec_at).
fn tlc_f(off: u64) -> u64 {
    if off > CK_REC_WORDS * 8 - 8 {
        fail(K_LIMIT, 0);
    }
    return load64(ck_rec_at(tlc_ri) + off);
}

// The name of state st.
@total fn tlc_put_st(st: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    put_src(st_s[st], st_e[st]);
    return 0;
}

// Program::render of expression id in op.
@total fn tlc_render(op: u64, id: u64) -> u64 {
    return tlc_render_d(ASM_MAX_DEPTH, op, id);
}

// tlc_render with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) @total fn tlc_render_d(dep: u64, op: u64, id: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 0 {
        if id >= TLC_UWORDS {
            fail(K_LIMIT, 0);
        }
        if limb[id * 4] == U64_ALL && limb[id * 4 + 1] == U64_ALL && limb[id * 4 + 2] == U64_ALL && limb[id * 4 + 3] == U64_ALL {
            return tlc_s(TS_M256);
        }
        if limb[id * 4] == U64_ALL && limb[id * 4 + 1] == U64_ALL && limb[id * 4 + 2] == 0 && limb[id * 4 + 3] == 0 {
            return tlc_s(TS_M128);
        }
        return u_put_dec(id);
    }
    if k == 1 {
        return tlc_param(op, e_a[id]);
    }
    if k == 2 {
        if id >= MAX_EXPRS || op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        let lb = op_l0[op];
        let lk = e_a[id];
        if lb >= MAX_ALL_LOCALS || lk >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        let lq = lb + lk;
        if lq >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        put_src(la_s[lq], la_e[lq]);
        return 0;
    }
    if k == 3 || k == 4 || k == 13 || k == 14 {
        // A scalar or cell read; 13 and 14 read the pre-state (parse.tl
        // add_expr, in old() or a when condition), as written: old(x)
        // inside old(), x in a when condition.
        let old = (k == 13 || k == 14) && e_old[id] != 0;
        if old {
            put('o');
            put('l');
            put('d');
            put('(');
        }
        tlc_put_st(e_a[id]);
        if k == 4 || k == 14 {
            put('[');
            put_keyref(op, e_b[id]);
            put(']');
            if e_c[id] != NO_KEY {
                put('[');
                put_keyref(op, e_c[id]);
                put(']');
            }
        }
        if old {
            put(')');
        }
        return 0;
    }
    if k == 7 || k == 8 {
        // sum(m) (Sum) or sum(m[k]) (KSum).
        put('s');
        put('u');
        put('m');
        put('(');
        tlc_put_st(e_a[id]);
        if k == 8 {
            put('[');
            put_keyref(op, e_b[id]);
            put(']');
        }
        put(')');
        return 0;
    }
    if k == 11 || k == 12 {
        // lang3 a * b, a / b: either side in parentheses when it is an
        // operation (the left only for + and -, as left-associative).
        let l = e_a[id];
        if l >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        if ek[l] == 5 || ek[l] == 6 {
            put('(');
            tlc_render_d(dep - 1, op, l);
            put(')');
        } else {
            tlc_render_d(dep - 1, op, l);
        }
        put(' ');
        if k == 11 {
            put('*');
        } else {
            put('/');
        }
        put(' ');
        let r = e_b[id];
        if r >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        if ek[r] == 5 || ek[r] == 6 || ek[r] >= 9 {
            put('(');
            tlc_render_d(dep - 1, op, r);
            put(')');
            return 0;
        }
        return tlc_render_d(dep - 1, op, r);
    }
    if k == 9 || k == 10 {
        // a * C, a / D: the left side in parentheses when it is a + or -.
        let l = e_a[id];
        if l >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        if ek[l] == 5 || ek[l] == 6 {
            put('(');
            tlc_render_d(dep - 1, op, l);
            put(')');
        } else {
            tlc_render_d(dep - 1, op, l);
        }
        put(' ');
        if k == 9 {
            put('*');
        } else {
            put('/');
        }
        put(' ');
        return tlc_render_d(dep - 1, op, e_b[id]);
    }
    tlc_render_d(dep - 1, op, e_a[id]);
    if k == 5 {
        tlc_s(TS_PLUS);
    } else {
        tlc_s(TS_MINUS);
    }
    let r = e_b[id];
    if r >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    if ek[r] == 5 || ek[r] == 6 {
        put('(');
        tlc_render_d(dep - 1, op, r);
        put(')');
    } else {
        tlc_render_d(dep - 1, op, r);
    }
    return 0;
}

@total fn tlc_stmt_text(s: u64) -> u64 {
    if s >= MAX_STMTS {
        fail(K_LIMIT, 0);
    }
    put_src(s_ts[s], s_te[s]);
    return 0;
}

@total fn tlc_inv_text(i: u64) -> u64 {
    if i >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    put_src(inv_ts[i], inv_te[i]);
    return 0;
}

// Atom a of the record's Ctx, as Checker::atom_name.
fn tlc_atom(op: u64, a: u64) -> u64 {
    let k = tlc_f(CK_R_ATK + 8 * a);
    let x = tlc_f(CK_R_ATX + 8 * a);
    if k == 0 {
        return tlc_param(op, x);
    }
    if k == 4 || k == 5 || k == 6 {
        // A Div quotient, or (lang3) a MulV product or DivV quotient: x is
        // its expression.
        return tlc_render(op, x);
    }
    if k == 3 {
        put('s');
        put('u');
        put('m');
        put('(');
        if x >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        put_src(st_s[x], st_e[x]);
        put(')');
        return 0;
    }
    if x >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    put_src(st_s[x], st_e[x]);
    if k == 1 {
        return 0;
    }
    let e = 0;
    while e < tlc_f(216) && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        if tlc_f(CK_R_AT + 8 * e) == a {
            put('[');
            put_term(op, tlc_f(CK_R_K0 + 8 * e));
            put(']');
            if tlc_f(CK_R_K1 + 8 * e) != NO_KEY {
                put('[');
                put_term(op, tlc_f(CK_R_K1 + 8 * e));
                put(']');
            }
            return 0;
        }
        e = e + 1;
    }
    return 0;
}

// Value j of the record's Lin at byte offset lo into num.tl's slot I_T4.
fn tlc_lv(lo: u64, j: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        w[I_T4 * 8 + k] = tlc_f(lo + 64 * j + 8 * k);
        k = k + 1;
    }
    return 0;
}

// |I_T4| in decimal.
@total fn tlc_abs_dec() -> u64 {
    i_mag(I_T5, I_T4);
    i_put_dec(I_T5);
    return 0;
}

// Checker::render_lin.
fn tlc_lin(op: u64, lo: u64) -> u64 {
    let any = 0;
    let i = 0;
    let na = tlc_f(208);
    if na > CK_MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    while i < na fuel CK_MAX_ATOMS {
        tlc_lv(lo, i + 1);
        if !i_is_zero(I_T4) {
            let neg = i_is_neg(I_T4);
            if !any {
                if neg {
                    put('-');
                }
            } else if neg {
                tlc_s(TS_MINUS);
            } else {
                tlc_s(TS_PLUS);
            }
            any = 1;
            i_mag(I_T5, I_T4);
            if !(i_len(I_T5) <= 1 && w[I_T5 * 8] == 1) {
                i_put_dec(I_T5);
                put('*');
            }
            tlc_atom(op, i);
        }
        i = i + 1;
    }
    tlc_lv(lo, 0);
    if !any {
        i_put_dec(I_T4);
    } else if !i_is_zero(I_T4) {
        put(' ');
        if i_is_neg(I_T4) {
            put('-');
        } else {
            put('+');
        }
        put(' ');
        tlc_abs_dec();
    }
    return 0;
}

// The record's aliasing text (check.tl's put_alias over its key terms).
fn tlc_alias(op: u64, r: u64) -> u64 {
    ck_alias_load(r);
    put_alias();
    return 0;
}

// Pieces of the guard and cell-key limit messages, NUL-separated.
var tlc_gs: [u8; 192] = "guard\0` writes `\0` in `\0` on a path that does not establish guard `\0` (\0key `\0` is read after a write to `\0` on this path; tl reads cell keys at their pre-state value\0";

fn tlc_g(n: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < n fuel 8 {
        while i < 192 && tlc_gs[i] != 0 fuel 192 {
            i = i + 1;
        }
        if i >= 192 {
            fail(K_LIMIT, 0);
        }
        i = i + 1;
        k = k + 1;
    }
    while i < 192 && tlc_gs[i] != 0 fuel 192 {
        put(tlc_gs[i]);
        i = i + 1;
    }
    return 0;
}

@total fn tlc_opq(op: u64) -> u64 {
    tlc_s(TS_OPQ);
    if op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    put_src(op_s[op], op_e[op]);
    return 0;
}

@total fn tlc_inv_named(inv: u64) -> u64 {
    if inv >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    put_src(inv_s[inv], inv_e[inv]);
    tlc_s(TS_QP);
    tlc_inv_text(inv);
    return 0;
}

// lang3 message pieces, NUL-separated: kind names (division_by_zero,
// cost), then the division and cost texts, the counterexample's, and tlc
// cost's.
var tlc_l3s: [u8; 448] = "division_by_zero\0cost\0` is nonzero in `\0`: the worst path does \0 storage operations (\0 reads, \0 writes) but the op declares cost \0\n    counterexample: \0 = \0, \0 storage operations on the worst path (\0 writes)\0; declared cost \0 (incomplete: the op is rejected)\0ensures\0modifies\0 may break `ensures \0 may change `\0`, which its modifies clause does not list\0completes\0 may revert here, against `\0 may complete, against `\0";

// tl's own capacity limits (check.tl's CK_LIM_STACK.. as ck_mwhat 6..11),
// then the texts of the dropped diagnostics' and a failed parse's limit
// lines, NUL-separated.
var tlc_caps: [u8; 320] = "the depth of its expressions\0a key reference\0the number of prover rows\0the nesting of branches\0an expression kind\0the prover's row count\0: error[limit]: \0 more diagnostics exceed the tl checker's bounds\n\0parse error (the parser stopped on signal \0parse error (the parser exited with status \0";

@total fn tlc_cap(n: u64) -> u64 {
    let i = 0;
    let k = 0;
    if n > 16 {
        fail(K_LIMIT, 0);
    }
    while k < n fuel 16 {
        while i < 320 && tlc_caps[i] != 0 fuel 320 {
            i = i + 1;
        }
        if i >= 320 {
            fail(K_LIMIT, 0);
        }
        i = i + 1;
        k = k + 1;
    }
    while i < 320 && tlc_caps[i] != 0 fuel 320 {
        put(tlc_caps[i]);
        i = i + 1;
    }
    return 0;
}

// The diagnostics ck_record could not keep (past 8192), as one limit line;
// their count.
fn tlc_lost(path: u64) -> u64 {
    if ck_nlost == 0 {
        return 0;
    }
    tlc_z(path);
    tlc_cap(6);
    put_num(ck_nlost);
    tlc_cap(7);
    tlc_eflush();
    return ck_nlost;
}

@total fn tlc_l3(n: u64) -> u64 {
    let i = 0;
    let k = 0;
    if n > 24 {
        fail(K_LIMIT, 0);
    }
    while k < n fuel 24 {
        while i < 448 && tlc_l3s[i] != 0 fuel 448 {
            i = i + 1;
        }
        if i >= 448 {
            fail(K_LIMIT, 0);
        }
        i = i + 1;
        k = k + 1;
    }
    while i < 448 && tlc_l3s[i] != 0 fuel 448 {
        put(tlc_l3s[i]);
        i = i + 1;
    }
    return 0;
}

// Record value at byte offset lo (8 words) in decimal, or max_u256 /
// max_u128 by name.
@total fn tlc_cxv(lo: u64) -> u64 {
    let k = 0;
    let m256 = 1;
    let m128 = 1;
    while k < 8 fuel 8 {
        let x = tlc_f(lo + 8 * k);
        w[I_T4 * 8 + k] = x;
        if (k < 4 && x != U64_ALL) || (k >= 4 && x != 0) {
            m256 = 0;
        }
        if (k < 2 && x != U64_ALL) || (k >= 2 && x != 0) {
            m128 = 0;
        }
        k = k + 1;
    }
    if m256 {
        return tlc_s(TS_M256);
    }
    if m128 {
        return tlc_s(TS_M128);
    }
    return i_put_dec(I_T4);
}

// The record's counterexample line, if any: each expression = its value.
@total fn tlc_cx(op: u64) -> u64 {
    let k = tlc_f(CK_R_CX);
    if k != 1 && k != 2 {
        return 0;
    }
    tlc_l3(7);
    put(96);
    tlc_render(op, tlc_f(CK_R_CX + 8));
    put(96);
    tlc_l3(8);
    tlc_cxv(CK_R_CX + 32);
    if k == 1 {
        tlc_l3(9);
        put(96);
        tlc_render(op, tlc_f(CK_R_CX + 16));
        put(96);
        tlc_l3(8);
        tlc_cxv(CK_R_CX + 96);
    }
    return 0;
}

// Diagnostic record i (check.tl's ck_record) as PATH:LINE: error[kind]: ...
fn tlc_diag(path: u64, i: u64) -> u64 {
    tlc_ri = i;
    let r = ck_rec_at(i);
    let kind = tlc_f(0);
    let op = tlc_f(16);
    let inv = tlc_f(24);
    let s = tlc_f(32);
    let f48 = tlc_f(48);
    let f200 = tlc_f(200);
    let ex = tlc_f(40);
    tlc_z(path);
    put(':');
    put_num(tlc_f(8));
    tlc_s(TS_ERR);
    // tlc_strs lists the kinds without guard (check.tl's DK_GUARD).
    let kk = kind;
    if kind > DK_GUARD {
        kk = kind - 1;
    }
    let names = TS_K0;
    let k = 0;
    if kk > 8 {
        kk = 0;
    }
    while k < kk fuel 8 {
        while names < 1557 && tlc_strs[names] != 0 fuel 1557 {
            names = names + 1;
        }
        if names < 1557 {
            names = names + 1;
        }
        k = k + 1;
    }
    if kind == DK_GUARD {
        tlc_g(0);
    } else if kind == DK_ENSURES {
        tlc_l3(14);
    } else if kind == DK_MODIFIES {
        tlc_l3(15);
    } else if kind == DK_COMPLETES {
        tlc_l3(19);
    } else if kind >= DK_DIVZERO {
        tlc_l3(kind - DK_DIVZERO);
    } else {
        tlc_s(names);
    }
    tlc_s(TS_ERR2);
    if kind == DK_GENESIS {
        tlc_s(TS_INVQ);
        tlc_inv_named(inv);
        tlc_s(TS_GEN);
        put('\n');
        return tlc_eflush();
    }
    tlc_opq(op);
    if kind == DK_OVERFLOW && f48 == 3000 {
        ck_put_u128(r);
    } else if kind == DK_OVERFLOW && f48 >= 2000 {
        ck_put_kfit(r);
    } else if kind == DK_UNDERFLOW || kind == DK_OVERFLOW {
        tlc_s(TS_CP);
        if ex != 0 {
            tlc_render(op, ex - 1);
            if kind == DK_UNDERFLOW {
                tlc_s(TS_UIN);
            } else {
                tlc_s(TS_OIN);
            }
            tlc_stmt_text(s);
            put(96);
        } else {
            tlc_stmt_text(s);
            if kind == DK_UNDERFLOW {
                tlc_s(TS_USTMT);
            } else {
                tlc_s(TS_OSTMT);
            }
        }
    } else if kind == DK_INVARIANT {
        tlc_s(TS_MAY);
        tlc_inv_named(inv);
        put(')');
    } else if kind == DK_CONSERVATION {
        tlc_s(TS_BRK);
        tlc_inv_named(inv);
        tlc_s(TS_SUM);
        if inv >= MAX_INVS {
            fail(K_LIMIT, 0);
        }
        tlc_put_st(inv_a[inv]);
        tlc_s(TS_CHG);
        tlc_lin(op, CK_R_ML1);
        tlc_s(TS_BUT);
        tlc_put_st(inv_b[inv]);
        tlc_s(TS_CHG2);
        tlc_lin(op, CK_R_ML2);
    } else if kind == DK_GUARD {
        tlc_g(1);
        if s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        tlc_put_st(s_b[s]);
        tlc_g(2);
        tlc_stmt_text(s);
        tlc_g(3);
        if inv >= MAX_GUARDS {
            fail(K_LIMIT, 0);
        }
        put_src(gd_s[inv], gd_e[inv]);
        tlc_g(4);
        put_src(gd_ts[inv], gd_te[inv]);
        put(')');
    } else if kind == DK_LIMIT && f48 >= 1000 {
        tlc_s(TS_QC);
        tlc_g(5);
        put_keyref(op, f48 - 1000);
        tlc_g(6);
        let ks = keyref_state(f48 - 1000);
        if ks != NIL {
            if ks >= MAX_STATES {
                fail(K_LIMIT, 0);
            }
            put_src(st_s[ks], st_e[ks]);
        }
        tlc_g(7);
    } else if kind == DK_RAE {
        tlc_s(TS_QCQ);
        tlc_stmt_text(s);
        tlc_s(TS_RAE);
    } else if kind == DK_DIVZERO {
        tlc_s(TS_CP);
        if ex == 0 {
            fail(K_LIMIT, 0);
        }
        tlc_render(op, ex - 1);
        tlc_l3(2);
        tlc_stmt_text(s);
        put(96);
    } else if kind == DK_COST {
        tlc_l3(3);
        let cx1 = tlc_f(CK_R_CX + 8);
        let cx2 = tlc_f(CK_R_CX + 16);
        if cx1 > U64_ALL - cx2 {
            fail(K_LIMIT, 0);
        }
        put_num(cx1 + cx2);
        tlc_l3(4);
        put_num(tlc_f(CK_R_CX + 8));
        tlc_l3(5);
        put_num(tlc_f(CK_R_CX + 16));
        tlc_l3(6);
        put_num(tlc_f(CK_R_CX + 24));
    } else if kind == DK_ENSURES {
        // op `o` may break `ensures C [when P]`
        put(96);
        tlc_l3(16);
        if inv >= MAX_ENS {
            fail(K_LIMIT, 0);
        }
        put_src(prp_ts[inv], prp_te[inv]);
        put(96);
    } else if kind == DK_MODIFIES {
        // op `o` may change `s`, which its modifies clause does not list
        put(96);
        tlc_l3(17);
        tlc_put_st(inv);
        tlc_l3(18);
    } else if kind == DK_COMPLETES {
        // op `o` may revert here, against `completes when P`, or may
        // complete, against `reverts when P`
        put(96);
        if inv >= MAX_ENS {
            fail(K_LIMIT, 0);
        }
        if prp_cmp[inv] == 2 {
            tlc_l3(21);
        } else {
            tlc_l3(20);
        }
        put_src(prp_ts[inv], prp_te[inv]);
        put(96);
    } else if kind == DK_LIMIT && f48 >= CK_LIM_STACK {
        tlc_s(TS_QC);
        tlc_cap(f48 - CK_LIM_STACK);
        tlc_s(TS_LIM);
    } else {
        tlc_s(TS_QC);
        let wo = TS_W0;
        k = 0;
        if f48 > 8 {
            fail(K_LIMIT, 0);
        }
        while k < f48 fuel 8 {
            while wo < 1557 && tlc_strs[wo] != 0 fuel 1557 {
                wo = wo + 1;
            }
            if wo < 1557 {
                wo = wo + 1;
            }
            k = k + 1;
        }
        tlc_s(wo);
        tlc_s(TS_LIM);
    }
    tlc_cx(op);
    if tlc_f(64) >= 2 {
        tlc_s(TS_ALI);
        tlc_alias(op, r);
    }
    if tlc_f(56) != NIL && f200 > 0 {
        tlc_s(TS_PATH);
        let i = 0;
        if f200 > 16 {
            fail(K_LIMIT, 0);
        }
        while i < f200 fuel 16 {
            if i > 0 {
                put(';');
                put(' ');
            }
            tlc_stmt_text(tlc_f(224 + 8 * i));
            tlc_s(TS_ARROW);
            if tlc_f(352 + 8 * i) {
                tlc_s(TS_THEN);
            } else {
                tlc_s(TS_ELSE);
            }
            i = i + 1;
        }
    }
    put('\n');
    return tlc_eflush();
}

// ---- subcommands ----

// The usage line. (The DST is a program of its own, src-tl/tests/dst.files,
// which runs gen0's module of the program.)
var tlc_usage_s: [u8; 256] = "usage: tlc check <file.tl> | tlc run <file.tl> | tlc cost <file.tl> | tlc facts <file.tl> | tlc build0\n";

@total fn tlc_usage() -> ! {
    let i = 0;
    while i < 256 && tlc_usage_s[i] != 0 fuel 256 {
        put(tlc_usage_s[i]);
        i = i + 1;
    }
    tlc_eflush();
    rt_fatal(2);
    return 0;
}

// src/parse.rs's parse error messages by parse.tl's pe_msg: '$' is the
// failing token's text, '@' the name of the expected tag (pe_x), '&' the
// expected word (pe_x, a parse.tl word id) and '^' the character at byte pe_t
// (the lexer's error).
var tlc_pm: [u8; 3428] = "parse error\0expected @, found '$'\0expected '&', found '$'\0'$' is reserved\0'$' is already declared\0expected 'state', 'invariant' or 'op', found '$'\0more than 64 state variables\0invariant '$': != is not a linear invariant\0unknown state '$'\0sum() needs a map, '$' is a scalar\0'$' is not a scalar\0expected 'address' or 'u256', found '$'\0op '$': more than 12 parameters\0more than 8 let bindings\0cannot assign to '$': only state is mutable\0expected =, += or -=, found '$'\0map key '$' must be an address parameter\0map key '$' must be an address\0addresses compare only with == or !=\0'$' is not an address parameter\0expected a comparison, found '$'\0bad u256 literal '$'\0address '$' used as a number\0map '$' in an invariant: use sum($)\0unknown name '$'\0expected an expression, found '$'\0unexpected character '^'\0more than 65536 expressions\0expression nested more than 256 deep\0more than 65536 conditions\0more than 65536 statements\0'$' values in this map need lang2\0expected 'address', 'bytes32' or 'u64', found '$'\0expected 'address', 'bytes32', 'u64' or 'u256', found '$'\0constant '$' does not fit in u64\0constant '$' does not fit in an address\0more than 16 constants\0guard '$': expected 'before' and the states it guards\0guard on extern '$': no op writes an extern\0more than 256 guards\0more than 65536 guard checks\0more than 4096 invariants\0sum() needs a numeric map, '$' is a bool map\0more than 4096 ops\0cost '$' must be less than 4294967295\0cannot assign to '$': an extern is read-only\0'$' is a bool: assign true or false with =\0'$' does not apply to an address or bytes32: use =\0expected a name of the target's type (address or bytes32), found '$'\0more than 16 map keys in one op\0map key '$' does not have the key's type\0map key '$': a state key is only allowed in an op\0map cell '$' cannot key this map\0map keys nested more than 3 deep\0more than 176 distinct map cell keys\0map '$' read in an invariant without a key variable\0'!' needs a bool state, found '$'\0addresses and bytes32 compare only with == or !=, found '$'\0'$' does not have the left side's type (or is not 0)\0* and / in an invariant need a numeric constant, found '$'\0'$' is not a numeric constant\0constant factor '$' is 0 or does not fit in u64\0sum(m[k]) is only allowed in an invariant\0sum(m[k]) needs a numeric map2, '$' is not one\0'$' is an address or bytes32 constant, not a number\0'$' is a bool, address or bytes32 state, not a number\0more than 32 zones\0zone '$': an op belongs to at most one zone\0more than 1048576 tokens\0for loops are only allowed at an op's top level, not nested\0a for loop that writes state must be the op's last statement and cannot require\0array '$': expected address, u256 or bytes32 elements and a length from 1 to 1048576\0op '$': a cost bound does not cover for loops\0'$': old() inside old()\0old() of a sum is not supported\0op '$': ensures and modifies do not cover for loops yet\0'$': more than 64 ensures clauses or modifies entries in the program\0'$': read() of an extern (an input, not storage)\0'$': read() is an ensures goal, not inside old() or a when condition\0invariant '$': two bound variables only in a step invariant (old() or when)\0invariant '$': with two bound variables every state it reads is a cell m[a][b] of them, in that order\0walk: expected 'walk V from CELL next MAP { .. }' (lang2), CELL a u128 state cell and MAP a map[u128] u128 or u128 scalar state, at '$'\0op '$': its facts { ... } clause has no closing '}'\0";
// src/parse.rs's Tag::name by lex.tl tag.
var tlc_tags: [u8; 121] = "identifier\0number\0'('\0')'\0'{'\0'}'\0'['\0']'\0':'\0';'\0','\0'='\0'+='\0'-='\0'+'\0'-'\0'=='\0'!='\0'<='\0'<'\0'>='\0'>'\0'&&'\0end of file\0";

// The offset of the k-th NUL-terminated string of the n-byte table at a.
@span(a, n) @total fn tlc_nth(a: u64, n: u64, k: u64) -> u64 {
    let i = 0;
    let c = 0;
    if k > 4096 || n > 4096 {
        fail(K_LIMIT, 0);
    }
    while c < k && i < n fuel 4096 {
        if load8(a + i) == 0 {
            c = c + 1;
        }
        i = i + 1;
    }
    if c < k {
        fail(K_LIMIT, 0);
    }
    return i;
}

// String o of tlc_tags (an offset from tlc_nth).
@total fn tlc_tag(o: u64) -> u64 {
    let i = o;
    while i < 121 && tlc_tags[i] != 0 fuel 121 {
        put(tlc_tags[i]);
        i = i + 1;
    }
    return 0;
}

// The decimal at buf[tlc_ni..n] (after one leading space), leaving tlc_ni
// after it.
var tlc_ni: u64;
fn tlc_num(buf: u64, n: u64) -> u64 {
    let p = tlc_ni;
    if buf > 140737488355328 || n > 1099511627776 {
        fail(K_LIMIT, 0);
    }
    if p < n && load8(buf + p) == ' ' {
        p = p + 1;
    }
    let v = 0;
    let it = 0;
    while p < n && it < 32 fuel 32 {
        let c = load8(buf + p);
        if c < '0' || c > '9' {
            break;
        }
        it = it + 1;
        if v > 1844674407370955160 {
            fail(K_LIMIT, 0);
        }
        v = v * 10 + (c - '0');
        p = p + 1;
    }
    tlc_ni = p;
    return v;
}

// Message msg (tlc_pm) with token t and operand x, over the tokens lex() made.
@total fn tlc_pmsg(msg: u64, t: u64, x: u64) -> u64 {
    let o = tlc_nth(tlc_pm, 3428, msg);
    let i = 0;
    if o > 3428 {
        fail(K_LIMIT, 0);
    }
    while i < 4096 fuel 4096 {
        let q = o + i;
        if q >= 3428 {
            fail(K_LIMIT, 0);
        }
        let c = tlc_pm[q];
        if c == 0 {
            break;
        }
        if c == '$' {
            if t >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            let j = tk_s[t];
            while j < tk_e[t] && j < MAX_SRC fuel MAX_SRC {
                put(src[j]);
                j = j + 1;
            }
        } else if c == '@' {
            tlc_tag(tlc_nth(tlc_tags, 121, x));
        } else if c == '&' {
            put_word(x);
        } else if c == '^' {
            // One UTF-8 character.
            if t >= MAX_SRC {
                fail(K_LIMIT, 0);
            }
            let b = src[t];
            let k = 1;
            if b >= 0xf0 {
                k = 4;
            } else if b >= 0xe0 {
                k = 3;
            } else if b >= 0xc0 {
                k = 2;
            }
            let j = 0;
            while j < k && t + j < len fuel 4 {
                let p = t + j;
                if p >= MAX_SRC {
                    fail(K_LIMIT, 0);
                }
                put(src[p]);
                j = j + 1;
            }
        } else {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

// 1 when the forked parser's n bytes at buf hold its "error <kind> <line>"
// report: "error " and a nonempty kind.
fn tlc_perr(buf: u64, n: u64) -> u64 {
    if n < 8 {
        return 0;
    }
    let i = 0;
    while i < 6 fuel 6 {
        if load8(buf + i) != tlc_errw[i] {
            return 0;
        }
        i = i + 1;
    }
    return load8(buf + 6) != ' ' && load8(buf + 6) != '\n';
}

var tlc_errw: [u8; 8] = "error ";

// Load and parse the file at path; a parse error is reported from a
// forked child (parse.tl exits from fail), so it costs one fork.
fn tlc_load(path: u64) -> u64 {
    if sys_load_src(path) != 0 {
        tlc_z(path);
        tlc_s(TS_NOREAD);
        tlc_eflush();
        rt_fatal(1);
    }
    let buf = rt_alloc(256);
    let pid = sys_fork_capture();
    if pid == 0 {
        pe_full = 1;
        if lex() != 0 {
            if lex_full {
                fail_m(K_LIMIT, lex_line, 68, 0, 0);
            }
            fail_m(K_SYNTAX, lex_line, 26, lex_pos, 0);
        }
        program();
        flush();
        rt_fatal(0);
    }
    let n = sys_collect(buf, 255);
    if n > 255 {
        rt_fatal(1);
    }
    let st = sys_wait(pid);
    if st != 0 && !tlc_perr(buf, n) {
        // The child died (a trap or a signal: a parser bound tl does not
        // check, such as the stack) or exited without its "error" line: a
        // limit, with no line to report.
        tlc_z(path);
        if st > 128 {
            tlc_cap(6);
            tlc_cap(8);
            put_num(st - 128);
        } else {
            tlc_cap(6);
            tlc_cap(9);
            put_num(st);
        }
        put(')');
        put('\n');
        tlc_eflush();
        rt_fatal(1);
    }
    if st != 0 {
        // "error <kind> <line>": the kind and line, with no message text.
        let i = 6;
        while i < n && i < 256 && load8(buf + i) != ' ' fuel 256 {
            i = i + 1;
        }
        tlc_z(path);
        put(':');
        let j = i + 1;
        while j < n && j < 256 && load8(buf + j) != '\n' && load8(buf + j) != ' ' fuel 256 {
            put(load8(buf + j));
            j = j + 1;
        }
        tlc_ni = j;
        tlc_s(TS_ERR);
        j = 6;
        while j < i && j < 256 fuel 256 {
            put(load8(buf + j));
            j = j + 1;
        }
        tlc_s(TS_ERR2);
        // "error <kind> <line> <msg> <token> <operand>" (pe_full): the
        // message from the parent's own tokens.
        let msg = tlc_num(buf, n);
        let t = tlc_num(buf, n);
        let x = tlc_num(buf, n);
        lex();
        tlc_pmsg(msg, t, x);
        put('\n');
        tlc_eflush();
        rt_fatal(1);
    }
    if lex() != 0 {
        rt_fatal(1);
    }
    program();
    return 0;
}

// Each recorded diagnostic of check(), in order.
fn tlc_diags(path: u64) -> u64 {
    let i = 0;
    while i < ck_nrec fuel 8192 {
        tlc_diag(path, i);
        i = i + 1;
    }
    return 0;
}

fn tlc_check() -> u64 {
    let path = sys_argv(2);
    tlc_load(path);
    ck_rec = 1;
    // A program with a facts clause records its facts as it checks.
    fx_on = fx_any();
    check();
    tlc_diags(path);
    let lost = tlc_lost(path);
    // flow.tl's information-flow pass (nothing, 0, without labels).
    let nf = flow_check(path);
    // aara.tl: every stated cost vector clause (nothing without one).
    let na = aara_check(path);
    let nr = ck_nrec;
    // The facts clauses (docs/HILLCLIMB.md, "Implemented: facts").
    let nx = 0;
    if fx_on {
        nx = fx_clauses(path);
    }
    if nr >= SF_INF || lost >= SF_INF || nf >= SF_INF || na >= SF_INF || nx >= SF_INF {
        fail(K_LIMIT, 0);
    }
    let nerr = nr + lost + nf + na + nx;
    if nerr > 0 {
        tlc_z(path);
        tlc_s(TS_REJ);
        put_num(nerr);
        tlc_s(TS_REJ2);
        tlc_eflush();
        rt_fatal(1);
    }
    tlc_z(path);
    tlc_s(TS_OK);
    put_num(st_ops);
    tlc_s(TS_OPS);
    put_num(st_cases);
    tlc_s(TS_ALIAS);
    put_num(st_paths);
    tlc_s(TS_PATHS);
    put_num(st_obl);
    tlc_s(TS_OBL);
    flush();
    return 0;
}

// tlc cost FILE (lang3): check FILE, print its diagnostics, then each op's
// storage operations on its worst path (reads, writes) and its declared
// cost; exit 1 when any diagnostic.
fn tlc_cost() -> u64 {
    let path = sys_argv(2);
    tlc_load(path);
    ck_rec = 1;
    check();
    tlc_diags(path);
    tlc_lost(path);
    let o = 0;
    while o < n_ops fuel MAX_OPS {
        tlc_z(path);
        put(':');
        put(' ');
        tlc_opq(o);
        put(96);
        put(':');
        put(' ');
        let wr = ck_wrd[o];
        let ww = ck_wwr[o];
        if wr >= SF_INF || ww >= SF_INF {
            fail(K_LIMIT, 0);
        }
        put_num(wr + ww);
        tlc_l3(10);
        put_num(ck_wrd[o]);
        tlc_l3(5);
        put_num(ck_wwr[o]);
        tlc_l3(11);
        if op_cost[o] != NIL {
            tlc_l3(12);
            put_num(op_cost[o]);
        }
        if ck_oprej[o] || !ck_wset[o] {
            tlc_l3(13);
        }
        put('\n');
        // aara.tl: the op's cost vector over its sizes, and its stated clause
        aara_op_line(path, o, ck_wrd[o], ck_wwr[o], ck_wset[o] && !ck_oprej[o]);
        o = o + 1;
    }
    flush();
    if ck_nrec != 0 || ck_nlost != 0 || aa_nerr != 0 {
        rt_fatal(1);
    }
    return 0;
}

// ---- hillclimb facts (docs/HILLCLIMB.md, "Implemented: facts") ----
//
//   tlc facts FILE   check FILE (its diagnostics as tlc check prints them),
//                    then print each op's facts in the facts clause syntax,
//                    the program's widths and a summary; exit 1 when FILE is
//                    rejected or a facts clause does not hold.
//
// check.tl records the accesses (fx_*); here they become each term's class
// and windows, the op's depth and cost, and the states' widths, and an op's
// 'facts { ... }' clause (parse.tl keeps its tokens) is read and checked
// against them: error[facts].

const FX_SL = 1263;
var fx_strs: [u8; FX_SL] = ": facts: \0 ops, \0 with every key a function of calldata (depth 0)\n\0op \0 facts {\n\0    footprint depth \0unbounded\0: \0, \0;\n\0    algebra \0read\0delta\0order\0exact\0 window \0 cap \0    cost sload \0, sstore \0, keccak \0    width \0u64\0u128\0u256\0}\n\0    // incomplete: the op is rejected\n\0    // incomplete: more cells or windows than the facts tables hold\n\0    // cost: not derived for an op with a loop (tlc cost does not cover loops)\n\0: widths: \0 (never written)\0unknown (the program is rejected)\0: (op, state) pairs: read \0, delta \0, order \0, exact \0\n\0: error[facts]: op `\0`: \0 is \0 (\0 at line \0), stated \0used as a key\0value read\0guard read\0written with =\0written with = of a literal\0written with += or -= of an expression\0written with += or -= of a literal\0 is not in the stated footprint\0footprint depth \0, stated depth \0 is not accessed by the op\0 has windows {\0}, stated {\0}\0the worst path does \0 storage reads\0 storage writes\0 slot hashes\0, stated \0cannot read the fact at `\0`\0width \0 is not \0: the write at line \0 in op `\0` is not proven to fit\0cost is not derived for an op with a loop\0`\0 is not a numeric state\0    // ghost (a word of the module, not storage): \0 (\0)\0    footprint depth \0 (line \0    // not reached on any path the checker finds feasible: \0";
var fx_words: [u8; 160] = "footprint\0depth\0unbounded\0algebra\0read\0delta\0order\0exact\0window\0cap\0cost\0sload\0sstore\0keccak\0width\0u64\0u128\0u256\0max_u256\0max_u128\0";
const FXW_FOOT = 0;
const FXW_DEPTH = 1;
const FXW_UNB = 2;
const FXW_ALG = 3;
const FXW_READ = 4;
const FXW_WIN = 8;
const FXW_CAP = 9;
const FXW_COST = 10;
const FXW_SLOAD = 11;
const FXW_WIDTH = 14;
const FXW_U64 = 15;
const FXW_M256 = 18;
const FXW_M128 = 19;
const FX_INF = 1000;

var fx_nerr: u64;
// Canonical text (no spaces, constants as values) of one window, and the
// stated windows of the algebra fact being checked.
const FX_CB = 512;
var fx_cb: [u8; FX_CB];
@capacity(FX_CB, drop) var fx_cn: u64;
var fx_canon: u64;
var fx_sw: [u8; 8192];
var fx_swn: [u64; 16];
var fx_swk: [u64; 16];
var fx_swm: [u64; 16];
@capacity(16, drop) var fx_nsw: u64;
// Stated footprint terms.
var fx_fs: [u64; 128];
var fx_f0: [u64; 128];
var fx_f1: [u64; 128];
@capacity(128, drop) var fx_nfs: u64;
// A parsed cell (fx_pcell): state, keys, and fx_pres 1 when the program
// has such a cell (0 when it names a key no op uses, such as a node the
// parser never interned).
var fx_pst: u64;
var fx_pk0: u64;
var fx_pk1: u64;
var fx_pres: u64;
var fx_pkv: u64;

// String i of fx_strs.
fn fx_say(i: u64) -> u64 {
    let o = 0;
    let c = 0;
    while c < i && o < FX_SL fuel FX_SL {
        if fx_strs[o] == 0 {
            c = c + 1;
        }
        o = o + 1;
    }
    while o < FX_SL && fx_strs[o] != 0 fuel FX_SL {
        put(fx_strs[o]);
        o = o + 1;
    }
    return 0;
}

// The offset of word w in fx_words.
fn fx_woff(w: u64) -> u64 {
    let o = 0;
    let c = 0;
    while c < w && o < 160 fuel 160 {
        if fx_words[o] == 0 {
            c = c + 1;
        }
        o = o + 1;
    }
    return o;
}

// 1 if token t is the identifier fx_words[w].
fn fx_tw(t: u64, w: u64) -> u64 {
    if t >= MAX_TOKS || tk_tag[t] != T_IDENT {
        return 0;
    }
    let o = fx_woff(w);
    let s = tk_s[t];
    let e = tk_e[t];
    if e < s || s > MAX_SRC || e > MAX_SRC || o >= 160 {
        return 0;
    }
    let n = e - s;
    let i = 0;
    while i < n && i < 160 fuel 160 {
        let p = s + i;
        let q = o + i;
        if p >= MAX_SRC || q >= 160 {
            return 0;
        }
        if src[p] != fx_words[q] {
            return 0;
        }
        i = i + 1;
    }
    let q = o + i;
    return i == n && q < 160 && fx_words[q] == 0;
}

// Output: put, or (fx_canon) the canonical buffer, without spaces.
fn fx_emit(c: u64) -> u64 {
    if !fx_canon {
        return put(c);
    }
    if c == ' ' {
        return 0;
    }
    if fx_cn < FX_CB {
        fx_cb[fx_cn] = c;
        fx_cn = fx_cn + 1;
    }
    return 0;
}

fn fx_esrc(s: u64, e: u64) -> u64 {
    let i = s;
    while i < e && i < MAX_SRC fuel MAX_SRC {
        fx_emit(src[i]);
        i = i + 1;
    }
    return 0;
}

var fx_nd: [u8; 20];
fn fx_enum(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        fx_nd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let i = 20 - n;
    while i < 20 fuel 20 {
        fx_emit(fx_nd[i]);
        i = i + 1;
    }
    return 0;
}

fn fx_ehex(v: u64, pad: u64) -> u64 {
    let sh = 64;
    let started = pad;
    while sh >= 4 fuel 16 {
        sh = sh - 4;
        let n = (v >> sh) & 15;
        if n != 0 || started {
            started = 1;
            if n < 10 {
                fx_emit('0' + n);
            } else {
                fx_emit('a' + n - 10);
            }
        }
    }
    return 0;
}

// fx_words[w] through fx_emit.
fn fx_eword(w: u64) -> u64 {
    let o = fx_woff(w);
    while o < 160 && fx_words[o] != 0 fuel 160 {
        fx_emit(fx_words[o]);
        o = o + 1;
    }
    return 0;
}

// The literal in limb slot d: max_u256, max_u128, decimal below 2^64, else hex.
fn fx_rlit(d: u64) -> u64 {
    if d >= U_LIMBS / 4 {
        fail(K_LIMIT, 0);
    }
    let l0 = limb[d * 4];
    let l1 = limb[d * 4 + 1];
    let l2 = limb[d * 4 + 2];
    let l3 = limb[d * 4 + 3];
    if l0 == U64_MAX && l1 == U64_MAX && l2 == U64_MAX && l3 == U64_MAX {
        return fx_eword(FXW_M256);
    }
    if l0 == U64_MAX && l1 == U64_MAX && l2 == 0 && l3 == 0 {
        return fx_eword(FXW_M128);
    }
    if l1 == 0 && l2 == 0 && l3 == 0 {
        return fx_enum(l0);
    }
    fx_emit('0');
    fx_emit('x');
    let started = 0;
    let k = 4;
    while k > 0 fuel 4 {
        k = k - 1;
        let v = limb[d * 4 + k];
        if started {
            fx_ehex(v, 1);
        } else if v != 0 {
            fx_ehex(v, 0);
            started = 1;
        }
    }
    return 0;
}

// Parameter k of op o by name.
fn fx_eparam(o: u64, k: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let p0 = op_p0[o];
    if p0 >= MAX_ALL_PARAMS || k >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let p = p0 + k;
    if p >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    return fx_esrc(pa_s[p], pa_e[p]);
}

// KeyRef k of op o: parameters and states by name, constants by name
// (pretty) or by value (canonical, as the clause's constants are read).
fn fx_rkey(o: u64, k: u64) -> u64 {
    return fx_rkey_d(CK_REC, o, k);
}

// fx_rkey with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_rkey_d(dep: u64, o: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY {
        return 0;
    }
    if k < KEY_CONST {
        return fx_eparam(o, k);
    }
    if k < KEY_CELL {
        let c = k - KEY_CONST;
        if c >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        if fx_canon {
            return fx_rlit(CN_SLOT + c);
        }
        return fx_esrc(cn_s[c], cn_e[c]);
    }
    if k < KEY_SCALAR {
        let st = (k - KEY_CELL) >> 3;
        if st >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        fx_esrc(st_s[st], st_e[st]);
        fx_emit('[');
        fx_eparam(o, (k - KEY_CELL) & 7);
        return fx_emit(']');
    }
    if k < KEY_NODE {
        let st = k - KEY_SCALAR;
        if st >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        return fx_esrc(st_s[st], st_e[st]);
    }
    let n = k - KEY_NODE;
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    return fx_rcell_d(dep - 1, o, kn_st[n], kn_k0[n], kn_k1[n]);
}

// Cell (st, k0, k1) of op o in tl syntax.
fn fx_rcell(o: u64, st: u64, k0: u64, k1: u64) -> u64 {
    return fx_rcell_d(CK_REC, o, st, k0, k1);
}

// fx_rcell with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_rcell_d(dep: u64, o: u64, st: u64, k0: u64, k1: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    fx_esrc(st_s[st], st_e[st]);
    if k0 != NO_KEY {
        fx_emit('[');
        fx_rkey_d(dep - 1, o, k0);
        fx_emit(']');
    }
    if k1 != NO_KEY {
        fx_emit('[');
        fx_rkey_d(dep - 1, o, k1);
        fx_emit(']');
    }
    return 0;
}

// 1 if expression e is a + or - (it is parenthesized as a right operand).
fn fx_isadd(e: u64) -> u64 {
    if e >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    return ek[e] == 5 || ek[e] == 6;
}

// Expression e of op o, in parentheses when paren.
fn fx_rxp(o: u64, e: u64, paren: u64) -> u64 {
    return fx_rxp_d(CK_REC, o, e, paren);
}

// fx_rxp with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_rxp_d(dep: u64, o: u64, e: u64, paren: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if paren {
        fx_emit('(');
        fx_rx_d(dep - 1, o, e);
        return fx_emit(')');
    }
    return fx_rx_d(dep - 1, o, e);
}

fn fx_ebin(c: u64) -> u64 {
    fx_emit(' ');
    fx_emit(c);
    return fx_emit(' ');
}

// Expression e of op o in tl syntax.
fn fx_rx(o: u64, e: u64) -> u64 {
    return fx_rx_d(CK_REC, o, e);
}

// fx_rx with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_rx_d(dep: u64, o: u64, e: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if e >= MAX_EXPRS || o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let k = ek[e];
    if k == 0 {
        return fx_rlit(e);
    }
    if k == 1 {
        return fx_eparam(o, e_a[e]);
    }
    if k == 2 {
        let l0 = op_l0[o];
        let la = e_a[e];
        if l0 >= MAX_ALL_LOCALS || la >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        let l = l0 + la;
        if l >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        return fx_esrc(la_s[l], la_e[l]);
    }
    if k == 3 {
        return fx_rcell(o, e_a[e], NO_KEY, NO_KEY);
    }
    if k == 4 {
        return fx_rcell(o, e_a[e], e_b[e], e_c[e]);
    }
    if k == 5 || k == 6 {
        fx_rx_d(dep - 1, o, e_a[e]);
        if k == 5 {
            fx_ebin('+');
        } else {
            fx_ebin('-');
        }
        return fx_rxp_d(dep - 1, o, e_b[e], fx_isadd(e_b[e]));
    }
    if k >= 9 && k <= 12 {
        fx_rxp_d(dep - 1, o, e_a[e], fx_isadd(e_a[e]));
        if k == 9 || k == 11 {
            fx_ebin('*');
        } else {
            fx_ebin('/');
        }
        let r = e_b[e];
        if r >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        return fx_rxp_d(dep - 1, o, r, ek[r] == 5 || ek[r] == 6 || (ek[r] >= 9 && ek[r] <= 12));
    }
    return fx_emit('?');
}

// Window q of term j: 0 a window (the cell must stay at least its bound),
// 1 a cap (at most its bound).
fn fx_wkind(j: u64, q: u64) -> u64 {
    if j >= FX_MAXT || q >= FX_NW {
        fail(K_LIMIT, 0);
    }
    return (fx_t_wk[j * FX_NW + q] >> 1) != 1;
}

// Window q of term j (op o): its bound, from the guard atom and the shape
// check.tl's fx_atom recorded (small <= big normalized).
fn fx_rwin(o: u64, j: u64, q: u64) -> u64 {
    if j >= FX_MAXT || q >= FX_NW {
        fail(K_LIMIT, 0);
    }
    let a = fx_t_wa[j * FX_NW + q];
    let wk = fx_t_wk[j * FX_NW + q];
    if a >= MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    let shape = wk >> 1;
    let strict = wk & 1;
    let small = a_y[a];
    let big = a_z[a];
    if a_x[a] >= 2 {
        small = a_z[a];
        big = a_y[a];
    }
    if small >= MAX_EXPRS || big >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    // A strict bound on a literal is the literal one past it.
    if strict && (shape == 1 || shape == 2) {
        let lit = small;
        if shape == 2 {
            lit = big;
        }
        if ek[lit] == 0 && limb[lit * 4 + 1] == 0 && limb[lit * 4 + 2] == 0 && limb[lit * 4 + 3] == 0 {
            let v = limb[lit * 4];
            if shape == 1 && v < U64_MAX {
                return fx_enum(v + 1);
            }
            if shape == 2 && v > 0 {
                return fx_enum(v - 1);
            }
        }
    }
    if shape == 1 {
        fx_rx(o, small);
        if strict {
            fx_ebin('+');
            fx_emit('1');
        }
        return 0;
    }
    if shape == 2 {
        fx_rx(o, big);
    } else if shape == 3 {
        fx_rx(o, e_a[big]);
        fx_ebin('-');
        fx_rxp(o, small, fx_isadd(small));
    } else {
        let ee = e_b[small];
        if shape == 5 {
            ee = e_a[small];
        }
        fx_rx(o, big);
        fx_ebin('-');
        fx_rxp(o, ee, fx_isadd(ee));
    }
    if strict {
        fx_ebin('-');
        fx_emit('1');
    }
    return 0;
}

// Term j's class: 0 read, 1 delta, 2 order, 3 exact (docs/HILLCLIMB.md 3.2).
fn fx_class(j: u64) -> u64 {
    if j >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    let fl = fx_t_fl[j];
    let w = fl & (FX_SET | FX_LIT | FX_ADD | FX_BUMP);
    if w == 0 {
        return 0;
    }
    if fl & FX_SET {
        return 3;
    }
    if fl & (FX_KEY | FX_VAL) {
        if (w & FX_ADD) == 0 && (w & FX_BUMP) != 0 {
            return 2;
        }
        return 3;
    }
    if fl & FX_LIT {
        return 3;
    }
    return 1;
}

// The access kind (flag bit) that makes term j class c.
fn fx_why(j: u64, c: u64) -> u64 {
    if j >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    let fl = fx_t_fl[j];
    if c == 3 && (fl & FX_SET) {
        return 3;
    }
    if c >= 2 && (fl & FX_VAL) {
        return 1;
    }
    if c >= 2 && (fl & FX_KEY) {
        return 0;
    }
    if c == 3 {
        return 4;
    }
    if c == 1 {
        if fl & FX_ADD {
            return 5;
        }
        return 6;
    }
    if fl & FX_VAL {
        return 1;
    }
    if fl & FX_KEY {
        return 0;
    }
    return 2;
}

// 1 if parameter p of op o is a walk's cursor (read from state, unboundedly).
fn fx_walkp(o: u64, p: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let s = op_body[o];
    let fk = 0;
    while fk < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        if sk[s] == 4 && s_b[s] == NIL && s_a[s] == p {
            return 1;
        }
        s = s_next[s];
        fk = fk + 1;
    }
    return 0;
}

// The footprint depth of KeyRef k (3.1): 0 for parameters (calldata) and
// constants; a stored cell's own key depth plus one (an extern is an input:
// its key's depth); unbounded (FX_INF) for a walk's cursor.
fn fx_kdepth(o: u64, k: u64) -> u64 {
    return fx_kdepth_d(CK_REC, o, k);
}

// fx_kdepth with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_kdepth_d(dep: u64, o: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY {
        return 0;
    }
    if k < KEY_CONST {
        if fx_walkp(o, k) {
            return FX_INF;
        }
        return 0;
    }
    if k < KEY_CELL {
        return 0;
    }
    if k < KEY_SCALAR {
        let st = (k - KEY_CELL) >> 3;
        if st >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        if fx_walkp(o, (k - KEY_CELL) & 7) {
            return FX_INF;
        }
        return !st_ext[st];
    }
    if k < KEY_NODE {
        let ss = k - KEY_SCALAR;
        if ss >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        return !st_ext[ss];
    }
    let n = k - KEY_NODE;
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    let a = fx_kdepth_d(dep - 1, o, kn_k0[n]);
    let b = fx_kdepth_d(dep - 1, o, kn_k1[n]);
    if b > a {
        a = b;
    }
    if a >= FX_INF {
        return FX_INF;
    }
    let sn = kn_st[n];
    if sn >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    return a + !st_ext[sn];
}

fn fx_tdepth(o: u64, j: u64) -> u64 {
    if j >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    let a = fx_kdepth(o, fx_t_k0[j]);
    let b = fx_kdepth(o, fx_t_k1[j]);
    if b > a {
        return b;
    }
    return a;
}

// 1 if term j is accessed on some path the checker finds feasible (a
// term only on paths it proves infeasible is not in the footprint).
fn fx_live(j: u64) -> u64 {
    if j >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    return fx_t_fl[j] != 0;
}

// Op o's depth (the deepest of its live terms, fx_dj).
var fx_dj: u64;
fn fx_odepth(o: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let d = 0;
    fx_dj = NIL;
    let i = 0;
    while i < fx_op_n[o] && i < FX_OPT fuel FX_OPT {
        let j = fx_op_t0[o] + i;
        let x = fx_tdepth(o, j);
        if fx_live(j) && (fx_dj == NIL || x > d) {
            fx_dj = j;
            d = x;
        }
        i = i + 1;
    }
    return d;
}

fn fx_edepth(d: u64) -> u64 {
    if d >= FX_INF {
        return fx_say(6);
    }
    return put_num(d);
}

// 1 if state st is numeric storage (not an extern, bool, opaque or ghost).
fn fx_numeric(st: u64) -> u64 {
    if st >= MAX_STATES {
        return 0;
    }
    return !st_ext[st] && !st_bool[st] && st_opaque(st) == NIL && !fx_ghost[st];
}

// 1 if every op checked, so the widths hold.
fn fx_prog_ok() -> u64 {
    return ck_nrec == 0 && ck_nlost == 0;
}

// 1 if op o writes state st (a term of st with a write).
fn fx_writes(o: u64, st: u64) -> u64 {
    let i = 0;
    while i < fx_op_n[o] && i < FX_OPT fuel FX_OPT {
        let j = fx_op_t0[o] + i;
        if j >= FX_MAXT {
            fail(K_LIMIT, 0);
        }
        if fx_t_st[j] == st && (fx_t_fl[j] & (FX_SET | FX_LIT | FX_ADD | FX_BUMP)) != 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// 1 if statement list s (nested ones too) names state g.
@rec(PS_DEPTH) fn fx_stmts_name(dep: u64, s: u64, g: u64) -> u64 {
    if dep == 0 {
        fail(K_LIMIT, 0);
    }
    let fk = 0;
    while fk < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        let t = sk[s];
        if t == 2 {
            if s_b[s] == g || fx_reads(s_f[s], g) {
                return 1;
            }
            if s_a[s] != 0 && (fx_kreads(s_c[s], g) || fx_kreads(s_d[s], g)) {
                return 1;
            }
        }
        if t == 1 && fx_reads(s_b[s], g) {
            return 1;
        }
        if t == 0 || t == 3 {
            let k = s_a[s];
            let kend = ck_add(s_a[s], s_b[s]);
            while k < kend && k < MAX_ATOMS fuel MAX_ATOMS {
                if ak[k] == 0 && (fx_reads(a_y[k], g) || fx_reads(a_z[k], g)) {
                    return 1;
                }
                k = k + 1;
            }
        }
        if t == 3 && (fx_stmts_name(dep - 1, s_c[s], g) || fx_stmts_name(dep - 1, s_d[s], g)) {
            return 1;
        }
        if t == 4 && fx_stmts_name(dep - 1, s_c[s], g) {
            return 1;
        }
        s = s_next[s];
        fk = fk + 1;
    }
    return 0;
}

// ---- tlc facts: the printout ----

fn fx_put_term(o: u64, j: u64) -> u64 {
    if j >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    fx_canon = 0;
    return fx_rcell(o, fx_t_st[j], fx_t_k0[j], fx_t_k1[j]);
}

fn fx_qterm(o: u64, j: u64) -> u64 {
    put(96);
    fx_put_term(o, j);
    return put(96);
}

fn fx_print_op(o: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    fx_say(3);
    put_src(op_s[o], op_e[o]);
    fx_say(4);
    if ck_oprej[o] {
        fx_say(25);
    }
    if fx_op_lim[o] {
        fx_say(26);
    }
    let t0 = fx_op_t0[o];
    let n = fx_op_n[o];
    if t0 >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    let nl = 0;
    let i = 0;
    while i < n && i < FX_OPT fuel FX_OPT {
        nl = ck_add(nl, fx_live(t0 + i));
        i = i + 1;
    }
    fx_say(5);
    fx_edepth(fx_odepth(o));
    if nl == 0 {
        fx_say(9);
    } else {
        fx_say(7);
    }
    let first = 1;
    i = 0;
    while i < n && i < FX_OPT fuel FX_OPT {
        if fx_live(t0 + i) {
            if !first {
                fx_say(8);
            }
            first = 0;
            fx_put_term(o, t0 + i);
        }
        i = i + 1;
    }
    if nl != 0 {
        fx_say(9);
    }
    if nl < n {
        fx_say(76);
        first = 1;
        i = 0;
        while i < n && i < FX_OPT fuel FX_OPT {
            if !fx_live(t0 + i) {
                if !first {
                    fx_say(8);
                }
                first = 0;
                fx_put_term(o, t0 + i);
            }
            i = i + 1;
        }
        put('\n');
    }
    i = 0;
    while i < n && i < FX_OPT fuel FX_OPT {
        let j = t0 + i;
        if j >= FX_MAXT {
            fail(K_LIMIT, 0);
        }
        if !st_ext[fx_t_st[j]] && fx_live(j) {
            fx_say(10);
            fx_put_term(o, j);
            put(' ');
            let c = fx_class(j);
            fx_say(11 + c);
            if c <= 1 && (fx_t_fl[j] & (FX_KEY | FX_VAL)) == 0 {
                let q = 0;
                while q < fx_t_nw[j] && q < FX_NW fuel FX_NW {
                    if q > 0 {
                        put(',');
                    }
                    fx_say(15 + fx_wkind(j, q));
                    fx_canon = 0;
                    fx_rwin(o, j, q);
                    q = q + 1;
                }
            }
            fx_say(9);
        }
        i = i + 1;
    }
    if has_for(op_body[o]) {
        fx_say(27);
    } else if fx_op_end[o] {
        fx_say(17);
        put_num(fx_op_rd[o]);
        fx_say(18);
        put_num(fx_op_wr[o]);
        fx_say(19);
        put_num(fx_op_kc[o]);
        fx_say(9);
    }
    if fx_prog_ok() {
        let st = 0;
        while st < n_states && st < MAX_STATES fuel MAX_STATES {
            if fx_numeric(st) && fx_writes(o, st) {
                fx_say(20);
                put_src(st_s[st], st_e[st]);
                put(' ');
                fx_say(21 + fx_wd[st]);
                fx_say(9);
            }
            st = st + 1;
        }
    }
    let g = 0;
    while g < n_states && g < MAX_STATES fuel MAX_STATES {
        if fx_ghost[g] && fx_stmts_name(PS_DEPTH, op_body[o], g) {
            fx_say(71);
            put_src(st_s[g], st_e[g]);
            put('\n');
        }
        g = g + 1;
    }
    fx_say(24);
    return 0;
}

fn fx_print(path: u64) -> u64 {
    let o = 0;
    let n0 = 0;
    let pr = 0;
    let pd = 0;
    let po = 0;
    let pe = 0;
    while o < n_ops fuel MAX_OPS {
        fx_print_op(o);
        if fx_odepth(o) == 0 {
            n0 = ck_add(n0, 1);
        }
        let st = 0;
        while st < n_states && st < MAX_STATES fuel MAX_STATES {
            let c = NIL;
            let i = 0;
            while i < fx_op_n[o] && i < FX_OPT fuel FX_OPT {
                let j = fx_op_t0[o] + i;
                if j >= FX_MAXT {
                    fail(K_LIMIT, 0);
                }
                if fx_t_st[j] == st && !st_ext[st] && fx_live(j) {
                    let x = fx_class(j);
                    if c == NIL || x > c {
                        c = x;
                    }
                }
                i = i + 1;
            }
            if c == 0 {
                pr = ck_add(pr, 1);
            } else if c == 1 {
                pd = ck_add(pd, 1);
            } else if c == 2 {
                po = ck_add(po, 1);
            } else if c == 3 {
                pe = ck_add(pe, 1);
            }
            st = st + 1;
        }
        o = o + 1;
    }
    tlc_z(path);
    fx_say(28);
    if !fx_prog_ok() {
        fx_say(30);
    } else {
        let st = 0;
        let first = 1;
        while st < n_states && st < MAX_STATES fuel MAX_STATES {
            if fx_numeric(st) {
                if !first {
                    fx_say(8);
                }
                first = 0;
                put_src(st_s[st], st_e[st]);
                put(' ');
                fx_say(21 + fx_wd[st]);
                if fx_wn[st] == 0 {
                    fx_say(29);
                }
            }
            st = st + 1;
        }
    }
    fx_say(35);
    tlc_z(path);
    fx_say(0);
    put_num(n_ops);
    fx_say(1);
    put_num(n0);
    fx_say(2);
    tlc_z(path);
    fx_say(31);
    put_num(pr);
    fx_say(32);
    put_num(pd);
    fx_say(33);
    put_num(po);
    fx_say(34);
    put_num(pe);
    fx_say(35);
    return 0;
}

// ---- facts clauses: reading and checking them ----

// The program's path, kept for the error[facts] lines (fx_putpath).
var fx_pb: [u8; 4097];

// Keep the NUL-terminated path at a (at most 4096 bytes, as tlc_z prints).
fn fx_setpath(a: u64) -> u64 {
    if a > 140737488355328 {
        fail(K_LIMIT, 0);
    }
    let i = 0;
    while i < 4096 && load8(a + i) != 0 fuel 4096 {
        fx_pb[i] = load8(a + i);
        i = i + 1;
    }
    fx_pb[i] = 0;
    return 0;
}

// The kept path, as tlc_z prints it.
fn fx_putpath() -> u64 {
    let i = 0;
    while i < 4096 && fx_pb[i] != 0 fuel 4096 {
        put(fx_pb[i]);
        i = i + 1;
    }
    return 0;
}

// An error[facts] line's head: the path, the line, the op's name.
fn fx_head(o: u64, line: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    if fx_nerr < 1000000 {
        fx_nerr = fx_nerr + 1;
    }
    fx_putpath();
    put(':');
    put_num(line);
    fx_say(36);
    put_src(op_s[o], op_e[o]);
    return fx_say(37);
}

fn fx_end() -> u64 {
    put('\n');
    return tlc_eflush();
}

// The source of tokens a until b (exclusive), in backquotes.
fn fx_toks(a: u64, b: u64) -> u64 {
    put(96);
    if a < MAX_TOKS && b <= MAX_TOKS && a < b {
        put_src(tk_s[a], tk_e[b - 1]);
    }
    return put(96);
}

// A clause item at token t that cannot be read: report it, skip past ';'.
fn fx_bad(o: u64, t: u64, end: u64) -> u64 {
    let e = t;
    while e < end && e < MAX_TOKS && tk_tag[e] != T_SEMI fuel MAX_TOKS {
        e = e + 1;
    }
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    fx_head(o, tk_line[t]);
    fx_say(61);
    if e > t && e <= MAX_TOKS {
        put_src(tk_s[t], tk_e[e - 1]);
    }
    fx_say(62);
    fx_end();
    if e < end {
        return e + 1;
    }
    return end;
}

// A number token's value (below 2^32), else NIL.
fn fx_tnum(t: u64) -> u64 {
    if t >= MAX_TOKS || tk_tag[t] != T_NUMBER || n_exprs >= MAX_EXPRS {
        return NIL;
    }
    let d = n_exprs;
    if !parse_lit(d, tk_s[t], tk_e[t]) {
        return NIL;
    }
    if limb[d * 4 + 1] != 0 || limb[d * 4 + 2] != 0 || limb[d * 4 + 3] != 0 || limb[d * 4] >= NIL {
        return NIL;
    }
    return limb[d * 4];
}

// The parameter of op o named by token t (an array's element, never the
// array itself), else NIL.
fn fx_findp(o: u64, t: u64) -> u64 {
    if o >= MAX_OPS || t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let i = 0;
    while i < op_np[o] && i < MAX_PARAMS fuel MAX_PARAMS {
        let p = op_p0[o] + i;
        if p >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        if pa_role[p] != 1 && src_eq(pa_s[p], pa_e[p], tk_s[t], tk_e[t]) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// A key at token t, of key type ty, for op o, encoded as the parser
// encodes it (into fx_pkv; fx_pres 0 when the program has no such key):
// the next token, or NIL when it cannot be read.
fn fx_pkey(o: u64, t: u64, ty: u64, dep: u64) -> u64 {
    return fx_pkey_d(CK_REC, o, t, ty, dep);
}

// fx_pkey with a depth budget rd, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_pkey_d(rd: u64, o: u64, t: u64, ty: u64, dep: u64) -> u64 {
    if rd == 0 {
        rt_fatal(2);
    }
    if t >= PA_TOKS1 || tk_tag[t] != T_IDENT || dep > MAX_KDEPTH {
        return NIL;
    }
    if tk_tag[t + 1] == T_LBRACKET {
        let st = find_state(tk_s[t], tk_e[t]);
        if st == NIL || st >= MAX_STATES || st_kind[st] == 0 {
            return NIL;
        }
        let n = fx_pkeys_d(rd - 1, o, t + 1, st, dep + 1);
        if n == NIL {
            return NIL;
        }
        let k0 = fx_pk0;
        let k1 = fx_pk1;
        if st_kind[st] == 1 && st_opaque(st) == ty && k0 < 8 {
            fx_pkv = KEY_CELL + st * 8 + k0;
            return n;
        }
        fx_pkv = NIL;
        let i = 0;
        while i < n_kn && i < MAX_KNODES fuel MAX_KNODES {
            if kn_st[i] == st && kn_k0[i] == k0 && kn_k1[i] == k1 {
                fx_pkv = KEY_NODE + i;
            }
            i = i + 1;
        }
        if fx_pkv == NIL {
            fx_pres = 0;
            fx_pkv = KEY_NODE + MAX_KNODES;
        }
        return n;
    }
    let p = fx_findp(o, t);
    if p != NIL {
        fx_pkv = p;
        return t + 1;
    }
    let c = find_const(tk_s[t], tk_e[t]);
    if c != NIL {
        fx_pkv = KEY_CONST + c;
        return t + 1;
    }
    let st = find_state(tk_s[t], tk_e[t]);
    if st != NIL && st < MAX_STATES && st_kind[st] == 0 {
        fx_pkv = KEY_SCALAR + st;
        return t + 1;
    }
    return NIL;
}

// '[' key ']' for each key of map st at token t (keys into fx_pk0,
// fx_pk1): the next token, or NIL.
fn fx_pkeys(o: u64, t0: u64, st: u64, dep: u64) -> u64 {
    return fx_pkeys_d(CK_REC, o, t0, st, dep);
}

// fx_pkeys with a depth budget rd, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_pkeys_d(rd: u64, o: u64, t0: u64, st: u64, dep: u64) -> u64 {
    if rd == 0 {
        rt_fatal(2);
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    let t = t0;
    let k0 = NO_KEY;
    let k1 = NO_KEY;
    if st_kind[st] != 0 {
        if t >= MAX_TOKS || tk_tag[t] != T_LBRACKET {
            return NIL;
        }
        t = fx_pkey_d(rd - 1, o, t + 1, st_k0ty[st], dep);
        if t == NIL || t >= MAX_TOKS || tk_tag[t] != T_RBRACKET {
            return NIL;
        }
        k0 = fx_pkv;
        t = t + 1;
        if st_kind[st] == 2 {
            if t >= MAX_TOKS || tk_tag[t] != T_LBRACKET {
                return NIL;
            }
            t = fx_pkey_d(rd - 1, o, t + 1, st_k1ty[st], dep);
            if t == NIL || t >= MAX_TOKS || tk_tag[t] != T_RBRACKET {
                return NIL;
            }
            k1 = fx_pkv;
            t = t + 1;
        }
    }
    fx_pk0 = k0;
    fx_pk1 = k1;
    return t;
}

// A cell at token t (into fx_pst, fx_pk0, fx_pk1, fx_pres): the next
// token, or NIL.
fn fx_pcell(o: u64, t: u64) -> u64 {
    if t >= MAX_TOKS || tk_tag[t] != T_IDENT {
        return NIL;
    }
    let st = find_state(tk_s[t], tk_e[t]);
    if st == NIL || st >= MAX_STATES {
        return NIL;
    }
    fx_pres = 1;
    let n = fx_pkeys(o, t + 1, st, 0);
    fx_pst = st;
    return n;
}

// Op o's term (st, k0, k1), else NIL.
fn fx_find(o: u64, st: u64, k0: u64, k1: u64) -> u64 {
    let i = 0;
    while i < fx_op_n[o] && i < FX_OPT fuel FX_OPT {
        let j = fx_op_t0[o] + i;
        if j >= FX_MAXT {
            fail(K_LIMIT, 0);
        }
        if fx_t_st[j] == st && fx_t_k0[j] == k0 && fx_t_k1[j] == k1 {
            return j;
        }
        i = i + 1;
    }
    return NIL;
}

// 'footprint [depth N|unbounded] [: CELL, ...];' at token t0: every term
// of the op is a stated cell, and the op is no deeper than stated.
fn fx_cfoot(o: u64, t0: u64, end: u64) -> u64 {
    if t0 >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let t = t0 + 1;
    let sd = NIL;
    if fx_tw(t, FXW_DEPTH) {
        t = t + 1;
        if fx_tw(t, FXW_UNB) {
            sd = FX_INF;
        } else {
            sd = fx_tnum(t);
            if sd == NIL {
                return fx_bad(o, t0, end);
            }
        }
        t = t + 1;
    }
    fx_nfs = 0;
    if t < end && t < MAX_TOKS && tk_tag[t] == T_COLON {
        t = t + 1;
        let fk = 0;
        while t < end && t < MAX_TOKS && tk_tag[t] != T_SEMI && fk < 128 fuel 128 {
            let n = fx_pcell(o, t);
            if n == NIL || n > end {
                return fx_bad(o, t0, end);
            }
            if fx_nfs < 128 {
                fx_fs[fx_nfs] = fx_pst;
                fx_f0[fx_nfs] = fx_pk0;
                fx_f1[fx_nfs] = fx_pk1;
                fx_nfs = fx_nfs + 1;
            }
            t = n;
            if t < end && t < MAX_TOKS && tk_tag[t] == T_COMMA {
                t = t + 1;
            }
            fk = fk + 1;
        }
    }
    if t >= end || t >= MAX_TOKS || tk_tag[t] != T_SEMI {
        return fx_bad(o, t0, end);
    }
    let i = 0;
    while i < fx_op_n[o] && i < FX_OPT fuel FX_OPT {
        let j = fx_op_t0[o] + i;
        if j >= FX_MAXT {
            fail(K_LIMIT, 0);
        }
        let q = 0;
        let found = !fx_live(j);
        while q < fx_nfs && q < 128 fuel 128 {
            if fx_fs[q] == fx_t_st[j] && fx_f0[q] == fx_t_k0[j] && fx_f1[q] == fx_t_k1[j] {
                found = 1;
            }
            q = q + 1;
        }
        if !found {
            fx_head(o, tk_line[t0]);
            fx_qterm(o, j);
            fx_say(75);
            put_num(fx_t_line[j]);
            fx_say(73);
            fx_say(49);
            fx_end();
        }
        i = i + 1;
    }
    if sd != NIL {
        let d = fx_odepth(o);
        let dj = fx_dj;
        if d > sd && dj != NIL {
            if dj >= FX_MAXT {
                fail(K_LIMIT, 0);
            }
            fx_head(o, tk_line[t0]);
            fx_say(50);
            fx_edepth(d);
            fx_say(39);
            fx_qterm(o, dj);
            fx_say(40);
            put_num(fx_t_line[dj]);
            fx_say(73);
            fx_say(51);
            fx_edepth(sd);
            fx_end();
        }
    }
    return t + 1;
}

// The canonical text of stated tokens a until b into fx_cb (constants and
// numbers as values, no spaces).
fn fx_scanon(a: u64, b: u64) -> u64 {
    fx_canon = 1;
    fx_cn = 0;
    let t = a;
    while t < b && t < MAX_TOKS fuel MAX_TOKS {
        let c = NIL;
        if tk_tag[t] == T_IDENT {
            c = find_const(tk_s[t], tk_e[t]);
        }
        if c != NIL && c < MAX_CONSTS {
            fx_rlit(CN_SLOT + c);
        } else if tk_tag[t] == T_NUMBER && n_exprs < MAX_EXPRS && parse_lit(n_exprs, tk_s[t], tk_e[t]) {
            fx_rlit(n_exprs);
        } else {
            fx_esrc(tk_s[t], tk_e[t]);
        }
        t = t + 1;
    }
    fx_canon = 0;
    return fx_cn;
}

// 1 if stated window q's text equals fx_cb[0..fx_cn].
fn fx_sweq(q: u64) -> u64 {
    if q >= 16 {
        fail(K_LIMIT, 0);
    }
    if fx_swn[q] != fx_cn {
        return 0;
    }
    let i = 0;
    while i < fx_cn && i < 512 fuel 512 {
        if fx_sw[q * 512 + i] != fx_cb[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn fx_wname(k: u64) -> u64 {
    fx_canon = 0;
    if k {
        fx_eword(FXW_CAP);
    } else {
        fx_eword(FXW_WIN);
    }
    return put(' ');
}

// 'algebra CELL CLASS [window E | cap E]...;' at token t0: the cell's class
// is at most the stated one, and a delta's windows are exactly the stated.
fn fx_calg(o: u64, t0: u64, end: u64) -> u64 {
    if t0 >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let t = fx_pcell(o, t0 + 1);
    if t == NIL || t >= end {
        return fx_bad(o, t0, end);
    }
    let cst = fx_pst;
    let ck0 = fx_pk0;
    let ck1 = fx_pk1;
    let cres = fx_pres;
    let ce = t;
    let sc = NIL;
    let w = 0;
    while w < 4 fuel 4 {
        if fx_tw(t, FXW_READ + w) {
            sc = w;
        }
        w = w + 1;
    }
    if sc == NIL {
        return fx_bad(o, t0, end);
    }
    t = t + 1;
    fx_nsw = 0;
    let fk = 0;
    while t < end && t < MAX_TOKS && tk_tag[t] != T_SEMI && fk < 16 fuel 16 {
        let kind = NIL;
        if fx_tw(t, FXW_WIN) {
            kind = 0;
        } else if fx_tw(t, FXW_CAP) {
            kind = 1;
        }
        if kind == NIL || fx_nsw >= 16 {
            return fx_bad(o, t0, end);
        }
        // The bound runs to the next ',' (another window) or the ';'.
        let a = t + 1;
        let b = a;
        while b < end && b < MAX_TOKS && tk_tag[b] != T_SEMI && tk_tag[b] != T_COMMA fuel MAX_TOKS {
            b = b + 1;
        }
        if b == a || b >= MAX_TOKS {
            return fx_bad(o, t0, end);
        }
        fx_scanon(a, b);
        let q = fx_nsw;
        fx_swk[q] = kind;
        fx_swm[q] = 0;
        let i = 0;
        while i < fx_cn && i < 512 fuel 512 {
            fx_sw[q * 512 + i] = fx_cb[i];
            i = i + 1;
        }
        fx_swn[q] = i;
        fx_nsw = q + 1;
        t = b;
        if tk_tag[b] == T_COMMA {
            t = b + 1;
        }
        fk = fk + 1;
    }
    if t >= end || t >= MAX_TOKS || tk_tag[t] != T_SEMI {
        return fx_bad(o, t0, end);
    }
    let j = NIL;
    if cres {
        j = fx_find(o, cst, ck0, ck1);
    }
    if j != NIL && !fx_live(j) {
        j = NIL;
    }
    if j == NIL {
        fx_head(o, tk_line[t0]);
        fx_toks(t0 + 1, ce);
        fx_say(52);
        fx_end();
        return t + 1;
    }
    if j >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    let c = fx_class(j);
    let valr = (fx_t_fl[j] & (FX_KEY | FX_VAL)) != 0;
    // A value read commutes with no write of the cell: a stated delta (or
    // a stated read with windows) needs a read cell read in guards alone.
    let bad = c > sc;
    if c == 0 && valr && (sc == 1 || (sc == 0 && fx_nsw > 0)) {
        bad = 1;
    }
    if bad {
        let b = fx_why(j, c);
        if b >= FX_NF {
            fail(K_LIMIT, 0);
        }
        fx_head(o, tk_line[t0]);
        fx_qterm(o, j);
        fx_say(38);
        fx_say(11 + c);
        fx_say(39);
        fx_say(42 + b);
        fx_say(40);
        put_num(fx_t_wl[j * FX_NF + b]);
        fx_say(41);
        fx_say(11 + sc);
        fx_end();
        return t + 1;
    }
    if (c <= 1 && sc == 1) || (c == 0 && sc == 0 && fx_nsw > 0) {
        // The windows must be the derived ones exactly: a missing one would
        // let the committer skip a check the op needs.
        let ok = 1;
        let q = 0;
        while q < fx_t_nw[j] && q < FX_NW fuel FX_NW {
            fx_canon = 1;
            fx_cn = 0;
            fx_rwin(o, j, q);
            fx_canon = 0;
            let k = fx_wkind(j, q);
            let hit = 0;
            let r = 0;
            while r < fx_nsw && r < 16 fuel 16 {
                if fx_swk[r] == k && fx_sweq(r) {
                    fx_swm[r] = 1;
                    hit = 1;
                }
                r = r + 1;
            }
            if !hit {
                ok = 0;
            }
            q = q + 1;
        }
        let r = 0;
        while r < fx_nsw && r < 16 fuel 16 {
            if !fx_swm[r] {
                ok = 0;
            }
            r = r + 1;
        }
        if !ok {
            fx_head(o, tk_line[t0]);
            fx_qterm(o, j);
            fx_say(53);
            let q2 = 0;
            while q2 < fx_t_nw[j] && q2 < FX_NW fuel FX_NW {
                if q2 > 0 {
                    fx_say(8);
                }
                fx_wname(fx_wkind(j, q2));
                fx_rwin(o, j, q2);
                q2 = q2 + 1;
            }
            fx_say(54);
            if ce + 1 < t {
                put_src(tk_s[ce + 1], tk_e[t - 1]);
            }
            fx_say(55);
            fx_end();
        }
    }
    return t + 1;
}

// 'cost sload N, sstore N, keccak N;' (any of them): bounds on the worst path.
fn fx_ccost(o: u64, t0: u64, end: u64) -> u64 {
    if t0 >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let t = t0 + 1;
    if has_for(op_body[o]) {
        fx_head(o, tk_line[t0]);
        fx_say(68);
        fx_end();
        while t < end && t < MAX_TOKS && tk_tag[t] != T_SEMI fuel MAX_TOKS {
            t = t + 1;
        }
        return t + 1;
    }
    let fk = 0;
    while t < end && t < MAX_TOKS && tk_tag[t] != T_SEMI && fk < 8 fuel 8 {
        let which = NIL;
        let w = 0;
        while w < 3 fuel 3 {
            if fx_tw(t, FXW_SLOAD + w) {
                which = w;
            }
            w = w + 1;
        }
        let n = fx_tnum(t + 1);
        if which == NIL || n == NIL {
            return fx_bad(o, t0, end);
        }
        let got = fx_op_rd[o];
        if which == 1 {
            got = fx_op_wr[o];
        } else if which == 2 {
            got = fx_op_kc[o];
        }
        if got > n {
            fx_head(o, tk_line[t0]);
            fx_say(56);
            put_num(got);
            fx_say(57 + which);
            fx_say(60);
            put_num(n);
            fx_end();
        }
        t = t + 2;
        if t < end && t < MAX_TOKS && tk_tag[t] == T_COMMA {
            t = t + 1;
        }
        fk = fk + 1;
    }
    if t >= end || t >= MAX_TOKS || tk_tag[t] != T_SEMI {
        return fx_bad(o, t0, end);
    }
    return t + 1;
}

// 'width STATE u64|u128|u256;': every write of STATE in every op fits.
fn fx_cwidth(o: u64, t0: u64, end: u64) -> u64 {
    if t0 >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let t = t0 + 1;
    if t + 2 >= end || t + 2 >= MAX_TOKS || tk_tag[t] != T_IDENT || tk_tag[t + 2] != T_SEMI {
        return fx_bad(o, t0, end);
    }
    let st = find_state(tk_s[t], tk_e[t]);
    let sw = NIL;
    let w = 0;
    while w < 3 fuel 3 {
        if fx_tw(t + 1, FXW_U64 + w) {
            sw = w;
        }
        w = w + 1;
    }
    if st == NIL || sw == NIL {
        return fx_bad(o, t0, end);
    }
    if !fx_numeric(st) {
        fx_head(o, tk_line[t0]);
        fx_toks(t, t + 1);
        fx_say(70);
        fx_end();
        return t + 3;
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if fx_prog_ok() && fx_wd[st] > sw && sw < 2 {
        let q = st * 2 + sw;
        fx_head(o, tk_line[t0]);
        fx_say(63);
        put_src(st_s[st], st_e[st]);
        fx_say(64);
        fx_say(21 + sw);
        fx_say(65);
        put_num(fx_wdl[q]);
        fx_say(66);
        let wo = fx_wdo[q];
        if wo < MAX_OPS {
            put_src(op_s[wo], op_e[wo]);
        }
        fx_say(67);
        fx_end();
    }
    return t + 3;
}

// Op o's facts clause, item by item.
fn fx_clause(o: u64) -> u64 {
    let t = op_fx0[o] + 2;
    let end = op_fx1[o];
    let fk = 0;
    while t < end && fk < MAX_TOKS fuel MAX_TOKS {
        let n = t;
        if fx_tw(t, FXW_FOOT) {
            n = fx_cfoot(o, t, end);
        } else if fx_tw(t, FXW_ALG) {
            n = fx_calg(o, t, end);
        } else if fx_tw(t, FXW_COST) {
            n = fx_ccost(o, t, end);
        } else if fx_tw(t, FXW_WIDTH) {
            n = fx_cwidth(o, t, end);
        } else {
            n = fx_bad(o, t, end);
        }
        if n <= t {
            n = end;
        }
        t = n;
        fk = fk + 1;
    }
    return 0;
}

// 1 if any op has a facts clause (tlc check then records the facts).
fn fx_any() -> u64 {
    let o = 0;
    while o < n_ops && o < MAX_OPS fuel MAX_OPS {
        if op_fx0[o] != NIL {
            return 1;
        }
        o = o + 1;
    }
    return 0;
}

// Every facts clause of an op that checked: the number of error[facts].
fn fx_clauses(path: u64) -> u64 {
    fx_setpath(path);
    fx_nerr = 0;
    let o = 0;
    while o < n_ops && o < MAX_OPS fuel MAX_OPS {
        if op_fx0[o] != NIL && !ck_oprej[o] {
            fx_clause(o);
        }
        o = o + 1;
    }
    return fx_nerr;
}

// tlc facts FILE.
fn tlc_facts() -> u64 {
    let path = sys_argv(2);
    tlc_load(path);
    fx_on = 1;
    ck_rec = 1;
    check();
    tlc_diags(path);
    let lost = tlc_lost(path);
    let nf = flow_check(path);
    let nfx = fx_clauses(path);
    fx_print(path);
    flush();
    if ck_nrec != 0 || lost != 0 || nf != 0 || nfx != 0 {
        rt_fatal(1);
    }
    return 0;
}

// 1 if argument string a is "facts".
fn tlc_facts_cmd(a: u64) -> u64 {
    return load8(a) == 'f' && load8(a + 1) == 'a' && load8(a + 2) == 'c' && load8(a + 3) == 't' && load8(a + 4) == 's' && load8(a + 5) == 0;
}

// tlc desugar0: the plain tl0 of the program on stdin (what tl0c compiles).
fn ds0_is_cmd(a: u64) -> u64 {
    return load8(a) == 'd' && load8(a + 1) == 'e' && load8(a + 2) == 's' && load8(a + 3) == 'u' && load8(a + 4) == 'g' && load8(a + 5) == 'a' && load8(a + 6) == 'r' && load8(a + 7) == '0' && load8(a + 8) == 0;
}

fn ds0_main() -> u64 {
    read_all();
    ds0_run();
    let i = 0;
    while i < len fuel MAX_SRC {
        if n_out == OUT_CAP {
            flush();
        }
        put(src[i]);
        i = i + 1;
    }
    flush();
    return 0;
}


// 1 if argument string a is "desugar".
fn dsl_is_cmd(a: u64) -> u64 {
    return load8(a) == 'd' && load8(a + 1) == 'e' && load8(a + 2) == 's' && load8(a + 3) == 'u' && load8(a + 4) == 'g' && load8(a + 5) == 'a' && load8(a + 6) == 'r' && load8(a + 7) == 0;
}

// tlc desugar FILE: the plain program FILE's sugar forms stand for
// (lex.tl dsl_run), what every other command reads.
fn tlc_desugar() -> u64 {
    if sys_load_src(sys_argv(2)) != 0 {
        tlc_z(sys_argv(2));
        tlc_s(TS_NOREAD);
        tlc_eflush();
        rt_fatal(1);
    }
    dsl_run();
    let i = 0;
    while i < len fuel MAX_SRC {
        put(src[i]);
        i = i + 1;
    }
    flush();
    return 0;
}

// tlc run FILE: drivers/interp.tl's commands on stdin, the program from FILE.
fn tlc_run() -> u64 {
    if sys_load_src(sys_argv(2)) != 0 {
        tlc_z(sys_argv(2));
        tlc_s(TS_NOREAD);
        tlc_eflush();
        rt_fatal(1);
    }
    let l = len;
    if l >= MAX_SRC {
        fail(K_LIMIT, 0);
    }
    src[l] = 0;
    len = l + 1;
    read_all();
    return ir_go();
}

// 1 if argument string a is "syms" (tlc build0 syms: tl0c/compile.tl's
// tl0c_syms, the function addresses instead of the ELF).
fn tlc_syms_arg(a: u64) -> u64 {
    return load8(a) == 's' && load8(a + 1) == 'y' && load8(a + 2) == 'm' && load8(a + 3) == 's' && load8(a + 4) == 0;
}

// 1 if argument string a is "sums" (tlc build0 sums: tl0c_sums).
fn tlc_sums_arg(a: u64) -> u64 {
    return load8(a) == 's' && load8(a + 1) == 'u' && load8(a + 2) == 'm' && load8(a + 3) == 's' && load8(a + 4) == 0;
}

// 1 if argument string a is "insns" (tlc build0 insns: tl0c/cost.tl's
// tl0c_insns, every function's instruction bound instead of the ELF).
fn tlc_insns_arg(a: u64) -> u64 {
    return load8(a) == 'i' && load8(a + 1) == 'n' && load8(a + 2) == 's' && load8(a + 3) == 'n' && load8(a + 4) == 's' && load8(a + 5) == 0;
}

// 1 if argument string a is "insnsck" (tlc build0 insnsck: the bound
// walk's self-check, tl0c/cost.tl's tl0c_insnsck).
fn tlc_insnsck_arg(a: u64) -> u64 {
    return load8(a) == 'i' && load8(a + 1) == 'n' && load8(a + 2) == 's' && load8(a + 3) == 'n' && load8(a + 4) == 's' && load8(a + 5) == 'c' && load8(a + 6) == 'k' && load8(a + 7) == 0;
}

// 1 if argument string a is "cost".
fn tlc_cost_cmd(a: u64) -> u64 {
    return load8(a) == 'c' && load8(a + 1) == 'o' && load8(a + 2) == 's' && load8(a + 3) == 't' && load8(a + 4) == 0;
}

// tlc build0's layout options (tl0c/gen.tl t0_lay_set, target_zen4.tl
// "code layout"): TL_ALIGN_FN, TL_ALIGN_LOOP and TL_TEXT_PAD from the
// environment, read from /proc/self/environ (a tl0 program has no envp);
// unset, or no /proc, leaves the target's defaults, so the ELF is the same
// as without them. A value gen does not take is an error (exit 2).
var tlc_env_p: [u8; 24] = "/proc/self/environ\0";
var tlc_env_b: [u8; 4096];
var tlc_env_e: [u8; 64];
var tlc_lay_s: [u8; 48] = "TL_ALIGN_FN=\0TL_ALIGN_LOOP=\0TL_TEXT_PAD=\0";
var tlc_lay_m: [u8; 104] = "tlc build0: TL_ALIGN_FN and TL_ALIGN_LOOP take 0 or 2..4096 (a power of two), TL_TEXT_PAD 0..65536\n";

// 1 when the environment entry in tlc_env_e (n bytes) starts with
// tlc_lay_s[o..o + l), an option's name.
fn tlc_lay_pre(n: u64, o: u64, l: u64) -> u64 {
    if l > n || l > 16 || o > 32 {
        return 0;
    }
    let i = 0;
    while i < l fuel 16 {
        if tlc_env_e[i] != tlc_lay_s[o + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The decimal number in tlc_env_e[l..n), 1 to 6 digits; U64_ALL when it
// is not one.
fn tlc_lay_val(n: u64, l: u64) -> u64 {
    if n <= l || n > 64 || n - l > 6 {
        return U64_ALL;
    }
    let v = 0;
    let j = l;
    while j < n fuel 64 {
        let c = tlc_env_e[j];
        if c < '0' || c > '9' || v >= 100000000 {
            return U64_ALL;
        }
        v = v * 10 + (c - '0');
        j = j + 1;
    }
    return v;
}

// The environment entry in tlc_env_e (n bytes, the first 64 kept): when it
// is TL_ALIGN_FN=, TL_ALIGN_LOOP= or TL_TEXT_PAD= its value is set (exit 2
// when gen does not take it) and 1, else 0.
fn tlc_lay_entry(n: u64) -> u64 {
    let k = 3;
    let l = 0;
    if tlc_lay_pre(n, 0, 12) {
        k = T0_LAY_FN;
        l = 12;
    } else if tlc_lay_pre(n, 13, 14) {
        k = T0_LAY_LOOP;
        l = 14;
    } else if tlc_lay_pre(n, 28, 12) {
        k = T0_LAY_PAD;
        l = 12;
    }
    if k == 3 {
        return 0;
    }
    let v = tlc_lay_val(n, l);
    if v == U64_ALL || t0_lay_set(k, v) == 0 {
        write(2, tlc_lay_m, 0, 99);
        rt_fatal(2);
    }
    return 1;
}

// tlc build0 wasm / wasm-tf (tl0c/wasm.tl): 1 for "wasm", 2 for
// "wasm-tf", else 0.
fn tlc_wasm_arg(a: u64) -> u64 {
    if load8(a) != 'w' || load8(a + 1) != 'a' || load8(a + 2) != 's' || load8(a + 3) != 'm' {
        return 0;
    }
    if load8(a + 4) == 0 {
        return 1;
    }
    if load8(a + 4) == '-' && load8(a + 5) == 't' && load8(a + 6) == 'f' && load8(a + 7) == 0 {
        return 2;
    }
    return 0;
}

// The wasm backend's sizes from the environment: TL_WASM_MEM (the
// memory, MiB) and TL_WASM_ARENA (the default arena, MiB), 1..4096.
var tlc_wenv_s: [u8; 32] = "TL_WASM_MEM=\0TL_WASM_ARENA=\0";
var tlc_wenv_m: [u8; 64] = "tlc build0: TL_WASM_MEM and TL_WASM_ARENA take 1..4096 (MiB)\n";

fn tlc_wenv_pre(n: u64, o: u64, l: u64) -> u64 {
    if l > n || l > 16 || o > 16 {
        return 0;
    }
    let i = 0;
    while i < l fuel 16 {
        if tlc_env_e[i] != tlc_wenv_s[o + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn tlc_wenv_entry(n: u64) -> u64 {
    let k = 0;
    let l = 0;
    if tlc_wenv_pre(n, 0, 12) {
        k = 1;
        l = 12;
    } else if tlc_wenv_pre(n, 13, 14) {
        k = 2;
        l = 14;
    }
    if k == 0 {
        return 0;
    }
    let v = tlc_lay_val(n, l);
    if v == U64_ALL || v == 0 || v > 4096 {
        write(2, tlc_wenv_m, 0, 61);
        rt_fatal(2);
    }
    if k == 1 {
        w_mem_mb = v;
    } else {
        w_arena_mb = v;
    }
    return 1;
}

fn tlc_env_layout() -> u64 {
    let fd = sys_open(bufaddr(tlc_env_p), 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let n = 0;
    let it = 0;
    while it < 65536 fuel 65536 {
        it = it + 1;
        let r = syscall6(SYS_READ, fd, bufaddr(tlc_env_b), 4096, 0, 0, 0);
        if r == 0 || slt(r, 0) == 1 || r > 4096 {
            break;
        }
        let i = 0;
        while i < r fuel 4096 {
            let c = tlc_env_b[i];
            if c == 0 {
                if tlc_lay_entry(n) == 0 {
                    tlc_wenv_entry(n);
                }
                n = 0;
            } else {
                if n < 64 {
                    tlc_env_e[n] = c;
                }
                n = n + 1;
                if n > 65536 {
                    n = 65536;
                }
            }
            i = i + 1;
        }
    }
    sys_close(fd);
    return 0;
}

fn main() -> u64 {
    init_words();
    if argc() < 2 {
        return tlc_usage();
    }
    let cmd = sys_argv(1);
    if tlc_is(cmd, TS_C_BUILD0) {
        tlc_env_layout();
    }
    if tlc_is(cmd, TS_C_BUILD0) && argc() == 2 {
        return tl0c_main();
    }
    if tlc_is(cmd, TS_C_BUILD0) && argc() == 3 && tlc_wasm_arg(sys_argv(2)) != 0 {
        let wk = tlc_wasm_arg(sys_argv(2));
        if wk == 0 {
            return 2;
        }
        return tl0c_wasm(wk - 1);
    }
    if tlc_is(cmd, TS_C_BUILD0) && argc() == 3 && tlc_syms_arg(sys_argv(2)) {
        return tl0c_syms();
    }
    if tlc_is(cmd, TS_C_BUILD0) && argc() == 3 && tlc_sums_arg(sys_argv(2)) {
        return tl0c_sums();
    }
    if tlc_is(cmd, TS_C_BUILD0) && argc() == 3 && tlc_insns_arg(sys_argv(2)) {
        return tl0c_insns();
    }
    if tlc_is(cmd, TS_C_BUILD0) && argc() == 3 && tlc_insnsck_arg(sys_argv(2)) {
        return tl0c_insnsck();
    }
    if sf_is_check0(cmd) && argc() == 2 {
        return tl0c_check0();
    }
    if ds0_is_cmd(cmd) && argc() == 2 {
        return ds0_main();
    }
    if mt_is_meter0(cmd) && argc() == 2 {
        return tl0c_meter0();
    }
    if mm_is_mem0(cmd) && (argc() == 2 || argc() == 3) {
        mm_verb = argc() == 3;
        return tl0c_mem0();
    }
    if in_is_infer0(cmd) && argc() == 2 {
        return tl0c_infer0();
    }
    if tlc_is(cmd, TS_C_BENCH) {
        tlc_s(TS_BENCH);
        tlc_eflush();
        rt_fatal(2);
    }
    if argc() < 3 {
        return tlc_usage();
    }
    if tlc_is(cmd, TS_C_CHECK) && argc() == 3 {
        return tlc_check();
    }
    if tlc_is(cmd, TS_C_RUN) && argc() == 3 {
        return tlc_run();
    }
    if tlc_cost_cmd(cmd) && argc() == 3 {
        return tlc_cost();
    }
    if dsl_is_cmd(cmd) && argc() == 3 {
        return tlc_desugar();
    }
    if tlc_facts_cmd(cmd) && argc() == 3 {
        return tlc_facts();
    }
    return tlc_usage();
}
@halts("the compiler: a bad program or a full table stops it with its error code");
