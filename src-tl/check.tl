// The tl-ledger checker (src/check.rs) in tl0, over parse.tl's flat AST
// and prover.tl's Fourier-Motzkin prover. Build after rt.tl u256.tl lex.tl
// parse.tl num.tl prover.tl; a driver (drivers/check.tl) parses stdin and
// calls check(). It prints one line per diagnostic,
//   diag <kind> <line> <op>|<invariant>|<aliasing>|<path>
// then "stats <ops> <alias_cases> <paths> <obligations>", the same text
// tests/selfhost_check.rs renders from tempolang::check::check.
//
// Linear forms (prover::Lin, c then 24 coefficients, each an I512 of 8
// limbs: 200 words) live in ck_lw. Rust clones the checker's Ctx at each
// branch; here a Ctx is a depth d in 0..CK_DEPTHS (the number of branches
// on the path), each depth with its own facts, scalars, entries, locals and
// condition comparisons, and a fork copies depth d to d + 1. A rejection
// (Rust's Err(Rejected)) is a return value of 1, propagated up to check_op.

const CK_MAX_FACTS = 256;
const CK_MAX_ENTRIES = 32;
const CK_MAX_PATH = 16;
const CK_MAX_CMPS = 8;
const CK_MAX_ATOMS = 64;
// Slots of a Lin: its constant, then CK_MAX_ATOMS coefficients.
const CK_LS = 65;
const CK_DEPTHS = 18;
// Recursion depth budget of the checker's recursive walks (eval, entry, mark_expr, ...):
// the call-depth trap (10,000 frames, x86.tl's ASM_MAX_DEPTH) stops them first.
const CK_REC = 10000;
// Past any read or write count a path reaches (a limit, not a wrap).
const CK_BIG = 4294967296;
const CK_LW = 520;
// Lins of one depth: 256 facts, 64 scalars (MAX_STATES), 32 entry values, 8 locals, 8
// comparison pairs, 8 opaque disequality pairs, (lang3) CK_NQ quotient
// guards' divisors and numerators, and 8 number disequality pairs.
const CK_NQ = 4;
const CK_PER = 416;
const CK_SC = 256;
const CK_EN = 320;
const CK_LO = 352;
const CK_CM = 360;
const CK_NE = 376;
const CK_MAX_NE = 8;
const CK_QD = 392;
const CK_QN = 396;
// A path's number disequalities (a != b with neither side opaque), which
// have no linear fact: when conditions (ck_ensures) use them to see that a
// path contradicts the condition.
const CK_NN = 400;
const CK_MAX_NN = 8;
// Temporaries after the depths, used as a stack by eval; the last is
// max_u256.
const CK_T0 = 7488;
const CK_NT = 1022;
// The end of the term stack (ck_tsp's capacity).
const CK_TEND = CK_T0 + CK_NT;
// The stack's spare slot: ck_push's answer once the stack is full.
const CK_TSPARE = 8510;
const CK_MAXL = 8511;
const CK_NLINS = 8512;
const CK_WORDS = 4426240;
// Key terms of one operation (check.rs N_TERMS): its parameters
// 0..MAX_PARAMS, then its constant, scalar, cell and node keys
// (op_t0/op_nt into tm_k).
const CK_NTERMS = 28;
const CK_KST = 4096;
// The diagnostics ck_recs keeps (more are counted in ck_nlost), the key terms
// key_rep searches (an op has at most MAX_TERMS) and the rows ck_rows gives
// the prover (prover.tl's MAX_ROWS). scripts/test.sh builds tlc_caps with
// these, CK_NT and CK_KST lowered, to reach each limit diagnostic.
const CK_NREC = 8192;
const CK_KEYS = 16;
const CK_ROWS = 4096;

// Diagnostic kinds (diag::Kind).
const DK_UNDERFLOW = 0;
const DK_OVERFLOW = 1;
const DK_INVARIANT = 2;
const DK_GUARD = 3;
const DK_CONSERVATION = 4;
const DK_RAE = 5;
const DK_GENESIS = 6;
const DK_LIMIT = 7;
// lang3: a divisor not proved nonzero; a path over the op's cost bound.
const DK_DIVZERO = 8;
const DK_COST = 9;
// docs/PROPERTIES.md: an op's ensures clause (inv: the clause) or modifies
// clause (inv: the state it does not list) fails on a path.
const DK_ENSURES = 10;
const DK_MODIFIES = 11;
// An op's 'completes [when P]' clause (inv: the clause): a require on a
// path where P held may fail; or its 'reverts when P': a path where P held
// completes.
const DK_COMPLETES = 12;

var ck_names: [u8; 160] = "underflowoverflowinvariantguardconservationrequire_after_effectgenesislimitthenelsestats diag division_by_zerocostensuresmodifiescompletes";
var ck_no: [u64; 17];
var ck_nl: [u64; 17];

var ck_lw: [u64; CK_WORDS];
@capacity(CK_TEND, drop) var ck_tsp: u64;

// tl's own capacity limits (Rust's checker has none): when one is reached
// the op is rejected with a limit diagnostic whose subject (ck_mwhat) is
// ck_lim, CK_LIM_STACK..CK_LIM_TABLES, and checking goes on without exiting.
// Past a full stack, ck_push answers CK_TSPARE and ck_ovf counts the pushes
// ck_pop owes; the op's later arithmetic is meaningless but stays in
// bounds, and every diagnostic it reports becomes the limit (ck_fail).
const CK_LIM_STACK = 6;
const CK_LIM_KEY = 7;
const CK_LIM_ROWS = 8;
const CK_LIM_BRANCH = 9;
const CK_LIM_KIND = 10;
const CK_LIM_TABLES = 11;
var ck_lim: u64;
var ck_limline: u64;
var ck_ovf: u64;

// The first limit an op reaches: its subject and line.
@total fn ck_hit(what: u64) -> u64 {
    if ck_lim == 0 {
        ck_lim = what;
        ck_limline = ck_line;
    }
    return 0;
}

// Diagnostics past ck_recs' CK_NREC records: counted, not kept.
var ck_nlost: u64;

// Per depth.
@range(CK_MAX_ATOMS) var c_natoms: [u64; CK_DEPTHS];
var c_atk: [u64; 1152];
var c_atx: [u64; 1152];
@range(CK_MAX_FACTS) var c_nfacts: [u64; CK_DEPTHS];
// 1 for a fact a property clause assumed (its when, a step invariant's
// pre-state): ck_restore drops those and keeps the facts that define the
// atoms and entries a clause read first (their bounds), which stay
// registered. ck_asm is 1 while such an assumption is added.
var c_fas: [u8; 4608];
var ck_asm: u64;
var c_patom: [u64; 216];
var c_satom: [u64; 1152];
// The atom of sum(m)'s pre-state value for each map m an invariant sums,
// else NIL (Ctx::sum_atom).
var c_sumat: [u64; 1152];
// Bit s: state s was written on this path.
var c_wr: [u64; CK_DEPTHS];
@range(CK_MAX_ENTRIES) var c_nent: [u64; CK_DEPTHS];
var c_est: [u64; 576];
var c_ek0: [u64; 576];
var c_ek1: [u64; 576];
var c_eat: [u64; 576];
var c_eff: [u64; CK_DEPTHS];
var c_npath: [u64; CK_DEPTHS];
var c_pst: [u64; 288];
var c_ptk: [u64; 288];
var c_ncmp: [u64; CK_DEPTHS];
var c_cop: [u64; 144];
var c_sfalse: [u64; CK_DEPTHS];
// Per comparison: 1 if its operands are bytes32/address values.
var c_copq: [u64; 144];
// Opaque disequalities l != r of the path (Lins at CK_NE, pairs), and
// whether the path is dead (its opaque facts contradict).
@range(CK_MAX_NE) var c_nne: [u64; CK_DEPTHS];
@range(CK_MAX_NN) var c_nnn: [u64; CK_DEPTHS];
// Reads of an op whose ensures uses read() (docs/PROPERTIES.md): scalars
// read on the path (a bit per state) and, per entry, 1 if the path read
// its cell, as cost_stmt counts reads.
var c_rds: [u64; CK_DEPTHS];
var c_erd: [u64; 576];
// Keyed invariants (lang2 d), per depth: keyed-sum pre-state atoms (state,
// key rep, atom) and the instances (invariant, key rep) already assumed.
var c_ksn: [u64; CK_DEPTHS];
var c_kss: [u64; 288];
var c_ksr: [u64; 288];
var c_ksa: [u64; 288];
@range(32) var c_kin: [u64; CK_DEPTHS];
var c_kii: [u64; 576];
var c_kir: [u64; 576];
var c_dead: [u64; CK_DEPTHS];

var ck_kst: [u64; CK_KST];
var ck_ktop: u64;
var ck_scs: [u64; 8];
var ck_sce: [u64; 8];

// The operation being checked and its alias case.
var ck_op: u64;
var ck_line: u64;
// A syntactically certified, zero-based counter of the current for entry,
// or NIL for an ordinary entry. Set only by run_case, never by the source.
var ck_lcount: u64;
var ck_lcap: u64;
// Each key term's class representative, and the constant (an index into
// cn_*) of each representative's class, or NIL.
@range(CK_NTERMS - 1) var ck_rep: [u64; CK_NTERMS];
var ck_cval: [u64; CK_NTERMS];
// The alias case's key terms: id (a parameter index, or 6 plus an index
// into the op's terms), type (pa_ty codes), constant or NIL, and class.
@range(CK_NTERMS) var ck_nt: u64;
@range(CK_NTERMS - 1) var ck_tid: [u64; CK_NTERMS];
var ck_tty: [u64; CK_NTERMS];
var ck_tcv: [u64; CK_NTERMS];
var ck_cls: [u64; CK_NTERMS];
@range(CK_MAX_ATOMS) var ck_out: u64;

// Message parts for tlc check's rendered diagnostics (src-tl/tlc.tl): with
// ck_rec set, ck_fail and check_genesis append a record (tlc_rec_* layout)
// instead of printing, and check() prints no stats line. ck_mstmt is the
// statement being executed, ck_mexpr the failing expression plus one (0 for
// a statement), ck_mwhat the limit's subject (0 a coefficient), ck_ml1 and
// ck_ml2 a conservation diagnostic's sum and scalar deltas.
// Byte offsets in a record: header words 0..9, path 224.. and 352..,
// entries' keys and atoms, atoms' kinds and payloads, the two conservation
// Lins, then the alias case (CK_NTERMS words each), then a key-fit
// diagnostic's map (state, k0, k1).
const CK_R_K0 = 480;
const CK_R_K1 = 736;
const CK_R_AT = 992;
const CK_R_ATK = 1248;
const CK_R_ATX = 1760;
const CK_R_ML1 = 2272;
const CK_R_ML2 = 6432;
const CK_R_NT = 10592;
const CK_R_CLS = 10600;
const CK_R_TID = 10824;
const CK_R_TTY = 11048;
const CK_R_MAP = 11272;
// lang3 (CK_R_CX): a counterexample or cost report: kind (0 none, 1 two
// expressions' values, 2 one expression's value, 3 cost: reads, writes,
// declared), expression a, expression b, spare, value a (8 words), value b.
const CK_R_CX = 11328;
const CK_REC_WORDS = 1436;
var ck_rec: u64;
var ck_recs: [u64; CK_NREC];
@capacity(CK_NREC, drop) var ck_nrec: u64;

// Diagnostic record i: ck_record allocates each with CK_REC_WORDS words.
@trusted("ck_record allocates every kept record with CK_REC_WORDS words") @span(return, CK_REC_WORDS * 8) fn ck_rec_at(i: u64) -> u64 {
    if i >= CK_NREC || ck_recs[i] == 0 {
        fail(K_LIMIT, 0);
    }
    return ck_recs[i];
}
var ck_mstmt: u64;
var ck_mexpr: u64;
var ck_mwhat: u64;
var ck_ml1: u64;
var ck_ml2: u64;
// A key-fit diagnostic's map (record words 605..607).
var ck_mst: u64;
var ck_mk0: u64;
var ck_mk1: u64;

var st_ops: u64;
var st_cases: u64;
var st_paths: u64;
var st_obl: u64;

// ---- hillclimb facts (docs/HILLCLIMB.md, "Implemented: facts") ----
// With fx_on set (tlc facts, and tlc check of a program with a facts
// clause) the checker also records, on every live path of every alias
// case, what each storage access does to its cell; tlc.tl prints the facts
// and verifies the clauses. Without it nothing here runs, so every other
// build and command checks exactly as before.
//
// A term is one syntactic cell an op accesses (state, k0, k1: KeyRef codes,
// NO_KEY for a scalar's or map1's missing keys), the op's footprint. An
// access at keys whose alias-case representatives equal a term's marks
// that term (so a value read of balance[to] marks balance[from] exact in
// the case from == to); a monotone guard's window is kept only on the term
// it names (the committer joins windows per runtime key).
const FX_MAXT = 16384;
const FX_OPT = 128;
const FX_NW = 8;
const FX_NF = 7;
const FX_TW = 131072;
const FX_TF = 114688;
// Access kinds (a term's flags): used as a key, a value read (an
// expression, an if, a non-monotone require), a monotone require guard
// before any write of its state, written with = (an expression, or a
// literal), with += or -= of an expression, with += or -= of a literal.
const FX_KEY = 1;
const FX_VAL = 2;
const FX_GRD = 4;
const FX_SET = 8;
const FX_LIT = 16;
const FX_ADD = 32;
const FX_BUMP = 64;
var fx_on: u64;
var fx_t_st: [u64; FX_MAXT];
var fx_t_k0: [u64; FX_MAXT];
var fx_t_k1: [u64; FX_MAXT];
var fx_t_fl: [u64; FX_MAXT];
var fx_t_line: [u64; FX_MAXT];
var fx_t_nw: [u64; FX_MAXT];
// The current alias case's key representatives of each term of the op
// (fx_case), so an access compares, not recomputes, them.
var fx_t_r0: [u64; FX_MAXT];
var fx_t_r1: [u64; FX_MAXT];
// Per term and flag bit: the line and statement of its first access.
var fx_t_wl: [u64; FX_TF];
var fx_t_ws: [u64; FX_TF];
// Per term: its windows, each a guard atom and its shape (tlc.tl fx_rwin).
var fx_t_wa: [u64; FX_TW];
var fx_t_wk: [u64; FX_TW];
@capacity(FX_MAXT, drop) var fx_nt: u64;
// Per op: its terms, worst-path reads, writes and slot hashes, whether a
// path ended, and 1 when its facts are incomplete (a table filled).
var fx_op_t0: [u64; MAX_OPS];
var fx_op_n: [u64; MAX_OPS];
var fx_op_rd: [u64; MAX_OPS];
var fx_op_wr: [u64; MAX_OPS];
var fx_op_kc: [u64; MAX_OPS];
var fx_op_end: [u64; MAX_OPS];
var fx_op_lim: [u64; MAX_OPS];
var fx_t0: u64;
@capacity(FX_OPT, drop) var fx_n: u64;
var fx_o: u64;
// Per depth: the map terms (bits of term index - fx_t0) the path touched.
var c_fxk0: [u64; CK_DEPTHS];
var c_fxk1: [u64; CK_DEPTHS];
// Per depth: the path's storage reads and writes as tlc cost counts them,
// without ghosts (module words, not storage).
var c_fxr: [u64; CK_DEPTHS];
var c_fxw: [u64; CK_DEPTHS];
// 1 while a loop body runs as its own entry, and the states it writes.
var fx_inloop: u64;
var fx_loopwr: u64;
// Widths: per state the narrowest of u64 (0), u128 (1), u256 (2) that every
// write so far was proven to fit, the op and line of the first write not
// proven to fit u64 (2 s) and u128 (2 s + 1), and the write count.
var fx_wd: [u64; MAX_STATES];
var fx_wdo: [u64; 128];
var fx_wdl: [u64; 128];
var fx_wn: [u64; MAX_STATES];
// 1 for a state the program's node declarations make a ghost (a word of
// the generated module, not storage).
var fx_ghost: [u64; MAX_STATES];

@total fn ck_init() -> u64 {
    // underflow overflow invariant guard conservation require_after_effect genesis limit then else "stats " "diag "
    ck_nl[0] = 9;
    ck_nl[1] = 8;
    ck_nl[2] = 9;
    ck_nl[3] = 5;
    ck_nl[4] = 12;
    ck_nl[5] = 20;
    ck_nl[6] = 7;
    ck_nl[7] = 5;
    ck_nl[8] = 4;
    ck_nl[9] = 4;
    ck_nl[10] = 6;
    ck_nl[11] = 5;
    ck_nl[12] = 16;
    ck_nl[13] = 4;
    ck_nl[14] = 7;
    ck_nl[15] = 8;
    ck_nl[16] = 9;
    let i = 0;
    let o = 0;
    while i < 17 fuel 17 {
        ck_no[i] = o;
        o = wadd(o, ck_nl[i]);
        i = i + 1;
    }
    // max_u256 as a constant Lin.
    l_zero(CK_MAXL);
    let k = 0;
    while k < 4 fuel 4 {
        ck_lw[CK_MAXL * CK_LW + k] = U64_MAX;
        k = k + 1;
    }
    ck_tsp = CK_T0;
    return 0;
}

@total fn ck_word(n: u64) -> u64 {
    let i = 0;
    if n >= 17 {
        fail(K_LIMIT, 0);
    }
    let len = ck_nl[n];
    let b = ck_no[n];
    if len > 32 || b >= 160 {
        fail(K_LIMIT, 0);
    }
    while i < len fuel 32 {
        let ix = b + i;
        if ix >= 160 {
            fail(K_LIMIT, 0);
        }
        put(ck_names[ix]);
        i = i + 1;
    }
    return 0;
}

// ---- I512 values in ck_lw: slot s holds limbs ck_lw[s * 8 .. s * 8 + 8] ----

@total fn v_neg_sign(s: u64) -> u64 {
    if s >= CK_WORDS / 8 {
        fail(K_LIMIT, 0);
    }
    return ck_lw[s * 8 + 7] >> 63;
}

@total fn v_is_zero(s: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        if s >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        if ck_lw[s * 8 + k] != 0 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// d = a + b; 1 on I512 overflow (I512::checked_add is None).
@total fn v_add(d: u64, a: u64, b: u64) -> u64 {
    let sa = v_neg_sign(a);
    let sb = v_neg_sign(b);
    let c = 0;
    let k = 0;
    while k < 8 fuel 8 {
        if a >= CK_WORDS / 8 || b >= CK_WORDS / 8 || d >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * 8 + k] = add64(ck_lw[a * 8 + k], ck_lw[b * 8 + k], c);
        c = u_carry;
        k = k + 1;
    }
    if sa == sb && v_neg_sign(d) != sa {
        return 1;
    }
    return 0;
}

// d = a - b; 1 on overflow.
@total fn v_sub(d: u64, a: u64, b: u64) -> u64 {
    let sa = v_neg_sign(a);
    let sb = v_neg_sign(b);
    let c = 0;
    let k = 0;
    while k < 8 fuel 8 {
        if a >= CK_WORDS / 8 || b >= CK_WORDS / 8 || d >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * 8 + k] = sub64(ck_lw[a * 8 + k], ck_lw[b * 8 + k], c);
        c = u_carry;
        k = k + 1;
    }
    if sa != sb && v_neg_sign(d) != sa {
        return 1;
    }
    return 0;
}

// 0 if a < b, 1 if equal, 2 if a > b, as signed values.
@total fn v_cmp(a: u64, b: u64) -> u64 {
    let sa = v_neg_sign(a);
    let sb = v_neg_sign(b);
    if sa != sb {
        if sa == 1 {
            return 0;
        }
        return 2;
    }
    let i = 0;
    while i < 8 fuel 8 {
        let k = 7 - i;
        i = i + 1;
        if a >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        let x = ck_lw[a * 8 + k];
        if b >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        let y = ck_lw[b * 8 + k];
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
    }
    return 1;
}

// ---- Lins: Lin L's value j (0 the constant, 1 + i coefficient i) is slot L * CK_LS + j ----

@total fn l_zero(d: u64) -> u64 {
    let i = 0;
    while i < CK_LW fuel CK_LW {
        if d >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * CK_LW + i] = 0;
        i = i + 1;
    }
    return 0;
}

@total fn l_copy(d: u64, a: u64) -> u64 {
    if d == a {
        return 0;
    }
    let i = 0;
    while i < CK_LW fuel CK_LW {
        if a >= CK_WORDS / CK_LW || d >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * CK_LW + i] = ck_lw[a * CK_LW + i];
        i = i + 1;
    }
    return 0;
}

@total fn l_var(d: u64, v: u64) -> u64 {
    l_zero(d);
    if d >= CK_NLINS || v >= CK_WORDS {
        fail(K_LIMIT, 0);
    }
    let ix = (d * CK_LS + 1 + v) * 8;
    if ix >= CK_WORDS {
        fail(K_LIMIT, 0);
    }
    ck_lw[ix] = 1;
    return 0;
}

// Lin::constant of the literal of expression e (limb-pool slot e).
@total fn l_lit(d: u64, e: u64) -> u64 {
    l_zero(d);
    let k = 0;
    while k < 4 fuel 4 {
        if d >= CK_WORDS / CK_LW || e >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * CK_LW + k] = limb[e * 4 + k];
        k = k + 1;
    }
    return 0;
}

@total fn l_add(d: u64, a: u64, b: u64) -> u64 {
    if d >= CK_NLINS || a >= CK_NLINS || b >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    let j = 0;
    while j < CK_LS fuel CK_LS {
        if v_add(d * CK_LS + j, a * CK_LS + j, b * CK_LS + j) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

@total fn l_sub(d: u64, a: u64, b: u64) -> u64 {
    if d >= CK_NLINS || a >= CK_NLINS || b >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    let j = 0;
    while j < CK_LS fuel CK_LS {
        if v_sub(d * CK_LS + j, a * CK_LS + j, b * CK_LS + j) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// d = a * -1 (Lin::scale by -1: checked_mul overflows only for MIN, as
// does 0 - v).
@total fn l_negate(d: u64, a: u64) -> u64 {
    let t = ck_push();
    l_zero(t);
    let r = l_sub(d, t, a);
    ck_pop();
    return r;
}

// d = a - 1 (Lin::add_const(-1)).
fn l_dec(d: u64, a: u64) -> u64 {
    l_copy(d, a);
    let t = ck_push();
    l_zero(t);
    if t >= CK_WORDS / CK_LW {
        fail(K_LIMIT, 0);
    }
    ck_lw[t * CK_LW] = 1;
    let r = v_sub(d * CK_LS, d * CK_LS, t * CK_LS);
    ck_pop();
    return r;
}

@total fn l_is_constant(a: u64) -> u64 {
    if a >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    let j = 1;
    while j < CK_LS fuel CK_LS {
        if !v_is_zero(a * CK_LS + j) {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// v + 1 for a statistics or overflow counter (past u64 is a limit).
// a + b, or a limit failure past u64.
@total fn ck_add(a: u64, b: u64) -> u64 {
    if b > U64_MAX - a {
        fail(K_LIMIT, 0);
    }
    return a + b;
}

// Lin slot of scalar x (a state, < MAX_STATES) on Ctx d.
@total fn ck_sc(d: u64, x: u64) -> u64 {
    if d >= CK_DEPTHS || x >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    return d * CK_PER + CK_SC + x;
}

// Lin slot of local x (< MAX_LOCALS) on Ctx d.
@total fn ck_lo(d: u64, x: u64) -> u64 {
    if d >= CK_DEPTHS || x >= MAX_LOCALS {
        fail(K_LIMIT, 0);
    }
    return d * CK_PER + CK_LO + x;
}

// The scalar atom of state x on Ctx d.
@total fn ck_satom(d: u64, x: u64) -> u64 {
    if d >= CK_DEPTHS || x >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    return c_satom[d * MAX_STATES + x];
}

// The sum atom of state x on Ctx d.
@total fn ck_sumat(d: u64, x: u64) -> u64 {
    if d >= CK_DEPTHS || x >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    return c_sumat[d * MAX_STATES + x];
}

@total fn ck_inc(v: u64) -> u64 {
    if v >= U64_MAX {
        fail(K_LIMIT, 0);
    }
    return v + 1;
}

// The low limb of expression id's u256 literal (e_b is its limb slot).
@total fn ck_elimb(id: u64) -> u64 {
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let b = e_b[id];
    if b >= U_LIMBS / 4 {
        fail(K_LIMIT, 0);
    }
    return limb[b * 4];
}

@total fn ck_push() -> u64 {
    if ck_tsp >= CK_TEND {
        ck_hit(CK_LIM_STACK);
        ck_ovf = ck_inc(ck_ovf);
        return CK_TSPARE;
    }
    ck_tsp = ck_tsp + 1;
    return ck_tsp - 1;
}

@total fn ck_pop() -> u64 {
    if ck_ovf > 0 {
        ck_ovf = ck_ovf - 1;
        return 0;
    }
    if ck_tsp < 1 {
        fail(K_LIMIT, 0);
    }
    ck_tsp = ck_tsp - 1;
    return 0;
}

@total fn fact(d: u64, i: u64) -> u64 {
    if d >= CK_NLINS || i >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    return d * CK_PER + i;
}

// ---- diagnostics ----

@total fn put_name(s: u64, e: u64) -> u64 {
    put_src(s, e);
    return 0;
}

// Key term id of operation op by name (Checker::term_name): a parameter,
// a constant, or a cell state[param].
fn put_term(op: u64, id: u64) -> u64 {
    if id < MAX_PARAMS {
        return ck_put_key(op, id);
    }
    if op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let b = op_t0[op];
    let k = id - MAX_PARAMS;
    if b >= 65536 || k >= 65536 {
        fail(K_LIMIT, 0);
    }
    let ix = b + k;
    if ix >= 65536 {
        fail(K_LIMIT, 0);
    }
    return ck_put_key(op, tm_k[ix]);
}

var ck_aty: [u64; 3];
var ck_seen: [u64; CK_NTERMS];

// Checker::alias_text: per key type (address, bytes32, u64) with at least
// two terms, its classes in order of first appearance joined by " != ",
// each class's names by " == ", " (pairwise)" past two classes; groups
// joined by "; ".
fn put_alias() -> u64 {
    ck_aty[0] = 0;
    ck_aty[1] = 3;
    ck_aty[2] = 2;
    let ng = 0;
    let t = 0;
    while t < 3 fuel 3 {
        let ty = ck_aty[t];
        let nm = 0;
        let nseen = 0;
        let j = 0;
        while j < ck_nt && j < CK_NTERMS fuel CK_NTERMS {
            if ck_tty[j] == ty && nm < CK_NTERMS {
                nm = nm + 1;


                let f = 0;
                let q = 0;
                while q < nseen && q < CK_NTERMS fuel CK_NTERMS {
                    if ck_seen[q] == ck_cls[j] {
                        f = 1;
                    }
                    q = q + 1;
                }
                if !f {
                    if j >= CK_NTERMS || nseen >= CK_NTERMS {
                        fail(K_LIMIT, 0);
                    }
                    ck_seen[nseen] = ck_cls[j];
                    nseen = nseen + 1;
                }
            }
            j = j + 1;
        }
        if nm >= 2 {
            if ng > 0 {
                put(';');
                put(' ');
            }
            if ng < 3 {
                ng = ng + 1;
            }
            let q = 0;
            while q < nseen && q < CK_NTERMS fuel CK_NTERMS {
                if q > 0 {
                    put(' ');
                    put('!');
                    put('=');
                    put(' ');
                }
                let first = 1;
                j = 0;
                while j < ck_nt && j < CK_NTERMS fuel CK_NTERMS {
                    if ck_tty[j] == ty && ck_cls[j] == ck_seen[q] {
                        if !first {
                            put(' ');
                            put('=');
                            put('=');
                            put(' ');
                        }
                        first = 0;
                        put_term(ck_op, ck_tid[j]);
                    }
                    j = j + 1;
                }
                q = q + 1;
            }
            if nseen > 2 {
                put(' ');
                put('(');
                put_src_word();
                put(')');
            }
        }
        t = t + 1;
    }
    return 0;
}

// 1 if the alias case has an aliasing text (a key type with two terms).
@total fn ck_alias_any() -> u64 {
    let t = 0;
    while t < 4 fuel 4 {
        let n = 0;
        let j = 0;
        while j < ck_nt && j < CK_NTERMS fuel CK_NTERMS {
            if ck_tty[j] == t && n < CK_NTERMS {
                n = n + 1;
            }


            j = j + 1;
        }
        if t != 1 && n >= 2 {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// KeyRef k of operation op in tl syntax (Program::key_text).
fn ck_put_key(op: u64, k: u64) -> u64 {
    return ck_put_key_d(CK_REC, op, k);
}

// ck_put_key with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn ck_put_key_d(dep: u64, op: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k < KEY_CONST {
        if op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        let p = op_p0[op] + k;
        if p >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        put_name(pa_s[p], pa_e[p]);
        return 0;
    }
    if k < KEY_CELL {
        if k - KEY_CONST >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        let ci = k - KEY_CONST;
        if ci >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        put_name(cn_s[ci], cn_e[ci]);
        return 0;
    }
    if k >= KEY_NODE {
        let n = k - KEY_NODE;
        if n >= MAX_KNODES {
            fail(K_LIMIT, 0);
        }
        if n >= MAX_KNODES {
            fail(K_LIMIT, 0);
        }
        put_name(st_s[kn_st[n]], st_e[kn_st[n]]);
        put('[');
        ck_put_key_d(dep - 1, op, kn_k0[n]);
        put(']');
        if kn_k1[n] != NO_KEY {
            put('[');
            ck_put_key_d(dep - 1, op, kn_k1[n]);
            put(']');
        }
        return 0;
    }
    if k >= KEY_SCALAR {
        put_name(st_s[k - KEY_SCALAR], st_e[k - KEY_SCALAR]);
        return 0;
    }
    let st = (k - KEY_CELL) >> 3;
    if op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let p = op_p0[op] + ((k - KEY_CELL) & 7);
    put_name(st_s[st], st_e[st]);
    put('[');
    if p >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    put_name(pa_s[p], pa_e[p]);
    put(']');
    return 0;
}

// Restore a record's alias case (ck_record's words 560..) for put_alias.
@span(r, CK_REC_WORDS * 8) fn ck_alias_load(r: u64) -> u64 {
    ck_op = load64(r + 16);
    let r_nt = load64(r + CK_R_NT);
    if r_nt > CK_NTERMS {
        r_nt = CK_NTERMS;
    }
    ck_nt = r_nt;
    let i = 0;
    while i < CK_NTERMS fuel CK_NTERMS {
        ck_cls[i] = load64(r + CK_R_CLS + 8 * i);
        let r_tid = load64(r + CK_R_TID + 8 * i);
        if r_tid >= CK_NTERMS {
            r_tid = CK_NTERMS - 1;
        }
        ck_tid[i] = r_tid;
        ck_tty[i] = load64(r + CK_R_TTY + 8 * i);
        i = i + 1;
    }
    return 0;
}

var ck_pw: [u8; 8] = "pairwise";

// tlc check's key-fit text (Rust bcc6a3a) after the op name: BQ ": cannot
// prove key " BQ k BQ " fits in u64 in " BQ m BQ, BQ a backquote (96).
var ck_kf: [u8; 64] = ": cannot prove key  fits in u64 in ";
// tlc check's u128 write text: BQ ": cannot prove " BQ target BQ " does not
// overflow u128 in " BQ stmt BQ.
var ck_u8: [u8; 48] = ": cannot prove  does not overflow u128 in ";
@span(r, CK_REC_WORDS * 8) fn ck_put_u128(r: u64) -> u64 {
    let op = load64(r + 16);
    let s = load64(r + 32);
    put(96);
    let i = 0;
    while i < 15 fuel 15 {
        put(ck_u8[i]);
        i = i + 1;
    }
    put(96);
    if s >= MAX_STMTS {
        fail(K_LIMIT, 0);
    }
    let st = s_b[s];
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    put_name(st_s[st], st_e[st]);
    if s_a[s] != 0 {
        put('[');
        ck_put_key(op, s_c[s]);
        put(']');
        if s_d[s] != NO_KEY {
            put('[');
            ck_put_key(op, s_d[s]);
            put(']');
        }
    }
    put(96);
    i = 0;
    while i < 27 fuel 27 {
        put(ck_u8[15 + i]);
        i = i + 1;
    }
    put(96);
    put_src(s_ts[s], s_te[s]);
    put(96);
    return 0;
}

@span(r, CK_REC_WORDS * 8) fn ck_put_kfit(r: u64) -> u64 {
    let op = load64(r + 16);
    put(96);
    let i = 0;
    while i < 19 fuel 19 {
        put(ck_kf[i]);
        i = i + 1;
    }
    put(96);
    let w = load64(r + 48);
    if w < 2000 {
        fail(K_LIMIT, 0);
    }
    ck_put_key(op, w - 2000);
    put(96);
    let st = load64(r + CK_R_MAP);
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    // " fits in u64 in ", or u128 for a u128 key
    i = 0;
    while i < 10 fuel 10 {
        put(ck_kf[19 + i]);
        i = i + 1;
    }
    if ck_kfit_ty(st, load64(r + CK_R_MAP + 8), load64(r + CK_R_MAP + 16), w - 2000) == 4 {
        put('1');
        put('2');
        put('8');
    } else {
        put('6');
        put('4');
    }
    i = 0;
    while i < 4 fuel 4 {
        put(ck_kf[31 + i]);
        i = i + 1;
    }
    put(96);
    put_name(st_s[st], st_e[st]);
    put('[');
    ck_put_key(op, load64(r + CK_R_MAP + 8));
    put(']');
    if load64(r + CK_R_MAP + 16) != NO_KEY {
        put('[');
        ck_put_key(op, load64(r + CK_R_MAP + 16));
        put(']');
    }
    put(96);
    return 0;
}

@total fn put_src_word() -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        put(ck_pw[i]);
        i = i + 1;
    }
    return 0;
}

// Record a diagnostic for the current operation and case; d is the Ctx
// whose path it reports, or NIL for none. Returns 1 (rejected).
fn ck_record(kind: u64, line: u64, op: u64, inv: u64, d: u64) -> u64 {
    if ck_nrec == CK_NREC {
        ck_nlost = ck_inc(ck_nlost);
        ck_cx[0] = 0;
        ck_mexpr = 0;
        ck_mwhat = 0;
        if op != NIL {
            if op >= MAX_OPS {
                fail(K_LIMIT, 0);
            }
            ck_oprej[op] = 1;
        }
        return 1;
    }
    let r = rt_alloc(CK_REC_WORDS * 8);
    ck_recs[ck_nrec] = r;
    ck_nrec = ck_nrec + 1;
    store64(r, kind);
    store64(r + 8, line);
    store64(r + 16, op);
    store64(r + 24, inv);
    store64(r + 32, ck_mstmt);
    store64(r + 40, ck_mexpr);
    store64(r + 48, ck_mwhat);
    store64(r + 56, d);
    store64(r + CK_R_MAP, ck_mst);
    store64(r + CK_R_MAP + 8, ck_mk0);
    store64(r + CK_R_MAP + 16, ck_mk1);
    let ci = 0;
    while ci < 20 fuel 20 {
        store64(r + CK_R_CX + 8 * ci, ck_cx[ci]);
        ci = ci + 1;
    }
    ck_cx[0] = 0;
    if op != NIL {
        if op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        ck_oprej[op] = 1;
    }
    ck_mexpr = 0;
    ck_mwhat = 0;
    if op == NIL {
        return 1;
    }
    // Word 8 holds 2 when the case has an aliasing text (tlc.tl prints it).
    store64(r + 64, 2 * ck_alias_any());
    store64(r + CK_R_NT, ck_nt);
    let i = 0;
    while i < CK_NTERMS fuel CK_NTERMS {
        store64(r + CK_R_CLS + 8 * i, ck_cls[i]);
        store64(r + CK_R_TID + 8 * i, ck_tid[i]);
        store64(r + CK_R_TTY + 8 * i, ck_tty[i]);
        i = i + 1;
    }
    if d == NIL {
        return 1;
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    store64(r + 200, c_npath[d]);
    store64(r + 208, c_natoms[d]);
    store64(r + 216, c_nent[d]);
    i = 0;
    while i < CK_MAX_PATH fuel CK_MAX_PATH {
        if d >= 288 / 16 {
            fail(K_LIMIT, 0);
        }
        store64(r + 224 + 8 * i, c_pst[d * 16 + i]);
        store64(r + 352 + 8 * i, c_ptk[d * 16 + i]);
        i = i + 1;
    }
    i = 0;
    while i < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        if d >= 576 / CK_MAX_ENTRIES {
            fail(K_LIMIT, 0);
        }
        store64(r + CK_R_K0 + 8 * i, c_ek0[d * CK_MAX_ENTRIES + i]);
        store64(r + CK_R_K1 + 8 * i, c_ek1[d * CK_MAX_ENTRIES + i]);
        store64(r + CK_R_AT + 8 * i, c_eat[d * CK_MAX_ENTRIES + i]);
        i = i + 1;
    }
    i = 0;
    while i < CK_MAX_ATOMS fuel CK_MAX_ATOMS {
        if d >= 1152 / CK_MAX_ATOMS {
            fail(K_LIMIT, 0);
        }
        store64(r + CK_R_ATK + 8 * i, c_atk[d * CK_MAX_ATOMS + i]);
        store64(r + CK_R_ATX + 8 * i, c_atx[d * CK_MAX_ATOMS + i]);
        i = i + 1;
    }
    if kind == DK_CONSERVATION {
        i = 0;
        while i < CK_LW fuel CK_LW {
            store64(r + CK_R_ML1 + 8 * i, ck_lw[ck_ml1 * CK_LW + i]);
            store64(r + CK_R_ML2 + 8 * i, ck_lw[ck_ml2 * CK_LW + i]);
            i = i + 1;
        }
    }
    return 1;
}

fn ck_fail(kind: u64, inv: u64, d: u64) -> u64 {
    if ck_lim != 0 {
        kind = DK_LIMIT;
        inv = NIL;
        ck_mwhat = ck_lim;
        ck_mexpr = 0;
        ck_cx[0] = 0;
    }
    if ck_rec {
        return ck_record(kind, ck_line, ck_op, inv, d);
    }
    ck_cx[0] = 0;
    ck_word(11);
    if kind >= DK_DIVZERO {
        if kind >= U64_MAX - 4 {
            fail(K_LIMIT, 0);
        }
        ck_word(kind + 4);
    } else {
        ck_word(kind);
    }
    put(' ');
    put_num(ck_line);
    put(' ');
    let o = ck_op;
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    put_name(op_s[o], op_e[o]);
    put('|');
    if kind == DK_GUARD {
        if inv >= MAX_GUARDS {
            fail(K_LIMIT, 0);
        }
        put_name(gd_s[inv], gd_e[inv]);
    } else if kind == DK_MODIFIES {
        if inv >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        put_name(st_s[inv], st_e[inv]);
    } else if kind == DK_ENSURES || kind == DK_COMPLETES {
        if inv >= MAX_ENS {
            fail(K_LIMIT, 0);
        }
        put_src(prp_ts[inv], prp_te[inv]);
    } else if inv != NIL {
        if inv >= MAX_INVS {
            fail(K_LIMIT, 0);
        }
        put_name(inv_s[inv], inv_e[inv]);
    }
    put('|');
    put_alias();
    put('|');
    if d != NIL {
        let i = 0;
        if d >= CK_DEPTHS {
            fail(K_LIMIT, 0);
        }
        while i < c_npath[d] && i < CK_MAX_PATH fuel CK_MAX_PATH {
            if i > 0 {
                put(';');
                put(' ');
            }
            if d >= 288 / 16 {
                fail(K_LIMIT, 0);
            }
            let s = c_pst[d * 16 + i];
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            put_src(s_ts[s], s_te[s]);
            put(' ');
            put('-');
            put('>');
            put(' ');
            ck_word(9 - c_ptk[d * 16 + i]);
            i = i + 1;
        }
    }
    put('\n');
    return 1;
}

fn ck_limit(d: u64) -> u64 {
    return ck_fail(DK_LIMIT, NIL, d);
}

// ---- genesis ----

// An invariant expression in the all-zero state into Lin d's constant: 1
// when Rust's eval_const is None.
fn eval_const(id: u64, d: u64) -> u64 {
    return eval_const_d(CK_REC, id, d);
}

// eval_const with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn eval_const_d(dep: u64, id: u64, d: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_WORDS / CK_LW {
        fail(K_LIMIT, 0);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 0 {
        l_lit(d, id);
        return 0;
    }
    if k == 3 || k == 4 || k == 7 || k == 8 {
        // The all-zero state: scalars, cells and sums are 0.
        l_zero(d);
        return 0;
    }
    if k == 9 || k == 10 {
        let t9 = ck_push();
        let r9 = eval_const_d(dep - 1, e_a[id], t9);
        if !r9 {
            l_zero(d);
            if k == 9 {
                if id >= MAX_EXPRS {
                    fail(K_LIMIT, 0);
                }
                r9 = v_mul64(d * CK_LS, t9 * CK_LS, ck_elimb(id));
            } else {
                if id >= MAX_EXPRS {
                    fail(K_LIMIT, 0);
                }
                if id >= MAX_EXPRS {
                    fail(K_LIMIT, 0);
                }
                r9 = v_div64(d * CK_LS, t9 * CK_LS, ck_elimb(id));
            }
        }
        ck_pop();
        return r9;
    }
    let t = ck_push();
    let u = ck_push();
    let r = 0;
    if eval_const_d(dep - 1, e_a[id], t) {
        r = 1;
    } else if eval_const_d(dep - 1, e_b[id], u) {
        r = 1;
    } else {
        l_zero(d);
        if k == 5 {
            r = v_add(d * CK_LS, t * CK_LS, u * CK_LS);
        } else {
            r = v_sub(d * CK_LS, t * CK_LS, u * CK_LS);
        }
    }
    ck_pop();
    ck_pop();
    return r;
}

// CmpOp::holds on the constants of Lins l and r (0 Le 1 Lt 2 Ge 3 Gt 4 Eq 5 Ne).
fn cmp_holds(op: u64, l: u64, r: u64) -> u64 {
    let c = v_cmp(l * CK_LS, r * CK_LS);
    if op == 0 {
        return c != 2;
    }
    if op == 1 {
        return c == 0;
    }
    if op == 2 {
        return c != 0;
    }
    if op == 3 {
        return c == 2;
    }
    if op == 4 {
        return c == 1;
    }
    return c != 1;
}

fn check_genesis() -> u64 {
    let i = 0;
    while i < n_invs fuel MAX_INVS {
        if inv_kind[i] == 0 || inv_kind[i] == 2 {
            let k = inv_a[i];
            while k < ck_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
                if ak[k] == 0 {
                    ck_lim = 0;
                    let l = ck_push();
                    let r = ck_push();
                    let holds = 0;
                    if !eval_const(a_y[k], l) {
                        if !eval_const(a_z[k], r) {
                            holds = cmp_holds(a_x[k], l, r);
                        }
                    }
                    ck_pop();
                    ck_pop();
                    // Past a capacity limit the values mean nothing: the
                    // invariant is not shown to hold.
                    if ck_lim != 0 {
                        holds = 0;
                        ck_lim = 0;
                    }
                    if !holds && ck_rec {
                        ck_record(DK_GENESIS, inv_line[i], NIL, i, NIL);
                    } else if !holds {
                        ck_word(11);
                        ck_word(DK_GENESIS);
                        put(' ');
                        put_num(inv_line[i]);
                        put(' ');
                        put('|');
                        put_name(inv_s[i], inv_e[i]);
                        put('|');
                        put('|');
                        put('\n');
                    }
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// ---- facts, atoms, entries ----

fn add_fact(d: u64, f: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let n = c_nfacts[d];
    if n >= CK_MAX_FACTS {
        ck_mwhat = 2;
        return ck_limit(d);
    }
    l_copy(fact(d, n), f);
    c_fas[d * CK_MAX_FACTS + n] = ck_asm != 0;
    c_nfacts[d] = n + 1;
    return 0;
}

// A new symbolic value of kind k (0 param, 1 scalar, 2 map entry, 4 a
// quotient; 3 is a sum atom) into
// ck_out; facts 0 <= a <= max_u256.
fn new_atom(d: u64, k: u64, x: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let a = c_natoms[d];
    if a >= CK_MAX_ATOMS {
        ck_mwhat = 1;
        return ck_limit(d);
    }
    if d >= 1152 / CK_MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    c_atk[d * CK_MAX_ATOMS + a] = k;
    c_atx[d * CK_MAX_ATOMS + a] = x;
    c_natoms[d] = a + 1;
    let t = ck_push();
    l_var(t, a);
    if add_fact(d, t) {
        ck_pop();
        return 1;
    }
    // Every value is a u256; a bool cell is 0 or 1, a u64 parameter at
    // most 2^64 - 1.
    let u = ck_push();
    let tp = ck_push();
    let top = CK_MAXL;
    let sbool = 0;
    let su128 = 0;
    if k == 1 || k == 2 {
        if x >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        sbool = st_bool[x];
        su128 = st_u128[x];
    }
    if (k == 1 || k == 2) && sbool {
        l_zero(tp);
        if tp >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[tp * CK_LW] = 1;
        top = tp;
    } else if k == 0 && ck_pa_ty_at(ck_op, x) == 2 {
        l_zero(tp);
        if tp >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[tp * CK_LW] = U64_MAX;
        top = tp;
    } else if (k == 1 || k == 2) && su128 == 2 {
        // lang2: a u64 extern cell is at most max_u64.
        l_zero(tp);
        if tp >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[tp * CK_LW] = U64_MAX;
        top = tp;
    } else if ((k == 1 || k == 2) && su128) || (k == 0 && ck_pa_ty_at(ck_op, x) == 4) {
        // lang2 (e): a u128 cell or parameter is at most max_u128.
        l_zero(tp);
        if tp >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[tp * CK_LW] = U64_MAX;
        ck_lw[tp * CK_LW + 1] = U64_MAX;
        top = tp;
    }
    let r = 0;
    if l_sub(u, top, t) {
        r = ck_limit(d);
    } else {
        r = add_fact(d, u);
    }
    ck_pop();
    ck_pop();
    ck_pop();
    ck_out = a;
    return r;
}

// The representative term of KeyRef k (Checker::key_rep), or NO_KEY.
@total fn key_rep(k: u64) -> u64 {
    if k == NO_KEY {
        return NO_KEY;
    }
    if k < KEY_CONST {
        if k >= CK_NTERMS {
            fail(K_LIMIT, 0);
        }
        return ck_rep[k];
    }
    let i = 0;
    if ck_op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    while i < op_nt[ck_op] && i < CK_KEYS fuel MAX_TERMS {
        if ck_op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        if ck_tm_k_at(ck_op, i) == k {
            return ck_rep[MAX_PARAMS + i];
        }
        i = i + 1;
    }
    ck_hit(CK_LIM_KEY);
    return ck_rep[0];
}

// A key's type (pa_ty codes): a scalar key's is its state's opaque type,
// else u64 (Program::key_ty).
@total fn key_ty(k: u64) -> u64 {
    if k < KEY_CONST {
        if ck_op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        return ck_pa_ty_at(ck_op, k);
    }
    if k < KEY_CELL {
        if k - KEY_CONST >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        let ci = k - KEY_CONST;
        if ci >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        return cn_ty[ci];
    }
    if k >= KEY_SCALAR {
        let o = st_opaque(keyref_state(k));
        if o == NIL {
            return 2;
        }
        return o;
    }
    // A cell of a map[..] address keys an address, else a bytes32.
    if st_addr[(k - KEY_CELL) >> 3] {
        return 0;
    }
    return 3;
}

// The key type (2 u64, 4 u128) map state st takes numeric key k at: its
// first key's when k is k0 (the narrower when k keys both), else its
// second's.
@total fn ck_kfit_ty(st: u64, k0: u64, k1: u64, k: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if k == k0 && (st_k0ty[st] != 4 || (k == k1 && st_kind[st] == 2 && st_k1ty[st] == 2)) {
        return 2;
    }
    if k != k0 && st_k1ty[st] != 4 {
        return 2;
    }
    return 4;
}

// A u256 scalar keying a u64 (u128) map must fit (Rust bcc6a3a): prove
// value <= max_u64 (max_u128) on Ctx d, else an overflow diagnostic
// (ck_mwhat 2000 + the key, the map in ck_mst/ck_mk0/ck_mk1).
fn ck_key_fits(d: u64, st: u64, k0: u64, k1: u64, k: u64) -> u64 {
    return ck_key_fits_d(CK_REC, d, st, k0, k1, k);
}

// ck_key_fits with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn ck_key_fits_d(dep: u64, d: u64, st: u64, k0: u64, k1: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if k == NO_KEY || k < KEY_SCALAR || key_ty(k) != 2 {
        return 0;
    }
    let wide = ck_kfit_ty(st, k0, k1, k) == 4;
    let val = 0;
    if k < KEY_NODE {
        val = d * CK_PER + CK_SC + (k - KEY_SCALAR);
    }
    if k >= KEY_NODE {
        // A node's value: its cell's entry (inner keys checked first).
        if k >= KEY_NODE + MAX_KNODES {
            fail(K_LIMIT, 0);
        }
        let n = k - KEY_NODE;
        if n >= MAX_KNODES {
            fail(K_LIMIT, 0);
        }
        if entry_d(dep - 1, d, kn_st[n], kn_k0[n], kn_k1[n]) {
            return 1;
        }
        val = d * CK_PER + CK_EN + ck_out;
    }
    let t = ck_push();
    let g = ck_push();
    l_zero(t);
    if t >= CK_WORDS / CK_LW {
        fail(K_LIMIT, 0);
    }
    ck_lw[t * CK_LW] = U64_MAX;
    if wide {
        ck_lw[t * CK_LW + 1] = U64_MAX;
    }
    let res = 0;
    if l_sub(g, t, val) {
        res = ck_limit(d);
    } else if !prove(d, g) {
        ck_mwhat = ck_add(2000, k);
        ck_mst = st;
        ck_mk0 = k0;
        ck_mk1 = k1;
        res = ck_fail(DK_OVERFLOW, NIL, d);
    }
    ck_pop();
    ck_pop();
    return res;
}

// 1 if KeyRef k is a cell or scalar key whose state Ctx d has written.
fn cell_written(d: u64, k: u64) -> u64 {
    return cell_written_d(CK_REC, d, k);
}

// cell_written with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn cell_written_d(dep: u64, d: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY || k < KEY_CELL {
        return 0;
    }
    if k >= KEY_NODE {
        // lang2 (b): every level of a key node is read at its pre-state.
        let n = k - KEY_NODE;
        if d >= CK_DEPTHS || n >= MAX_KNODES {
            fail(K_LIMIT, 0);
        }
        let sh = kn_st[n];
        if sh >= 64 {
            fail(K_LIMIT, 0);
        }
        return ((c_wr[d] >> sh) & 1) || cell_written_d(dep - 1, d, kn_k0[n]) || cell_written_d(dep - 1, d, kn_k1[n]);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let s = keyref_state(k);
    if s >= 64 {
        fail(K_LIMIT, 0);
    }
    return (c_wr[d] >> s) & 1;
}

// The entry for map state st at KeyRefs k0, k1 into ck_out. A cell key read
// after a write to its state on this path is a limit (ck_mwhat 1000 + the
// key).
fn entry(d: u64, st: u64, k0: u64, k1: u64) -> u64 {
    return entry_d(CK_REC, d, st, k0, k1);
}

// entry with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn entry_d(dep: u64, d: u64, st: u64, k0: u64, k1: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if cell_written(d, k0) {
        if k0 > U64_MAX - 1000 {
            fail(K_LIMIT, 0);
        }
        ck_mwhat = 1000 + k0;
        return ck_limit(d);
    }
    if cell_written(d, k1) {
        if k1 > U64_MAX - 1000 {
            fail(K_LIMIT, 0);
        }
        ck_mwhat = 1000 + k1;
        return ck_limit(d);
    }
    if ck_key_fits_d(dep - 1, d, st, k0, k1, k0) {
        return 1;
    }
    if ck_key_fits_d(dep - 1, d, st, k0, k1, k1) {
        return 1;
    }
    return entry_r(d, st, key_rep(k0), key_rep(k1));
}

// The entry for map state st at key representatives r0, r1 into ck_out;
// a new entry's pre-state atom gets the per-entry bounds of the keyed
// invariants (lang2 d).
fn entry_r(d: u64, st: u64, r0: u64, r1: u64) -> u64 {
    return entry_r_d(CK_REC, d, st, r0, r1);
}

// entry_r with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn entry_r_d(dep: u64, d: u64, st: u64, r0: u64, r1: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let i = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    while i < c_nent[d] && i < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        let b = d * CK_MAX_ENTRIES + i;
        if c_est[b] == st && c_ek0[b] == r0 && c_ek1[b] == r1 {
            ck_out = i;
            return 0;
        }
        i = i + 1;
    }
    if c_nent[d] >= CK_MAX_ENTRIES {
        ck_mwhat = 3;
        return ck_limit(d);
    }
    if new_atom(d, 2, st) {
        return 1;
    }
    let a = ck_out;
    let n = c_nent[d];
    if n >= CK_MAX_ENTRIES {
        ck_mwhat = 3;
        return ck_limit(d);
    }
    let b = d * CK_MAX_ENTRIES + n;
    if b >= 576 {
        fail(K_LIMIT, 0);
    }
    c_est[b] = st;
    if b >= 576 {
        fail(K_LIMIT, 0);
    }
    c_ek0[b] = r0;
    if b >= 576 {
        fail(K_LIMIT, 0);
    }
    c_ek1[b] = r1;
    c_erd[b] = 0;
    if b >= 576 {
        fail(K_LIMIT, 0);
    }
    c_eat[b] = a;
    l_var(d * CK_PER + CK_EN + n, a);
    c_nent[d] = n + 1;
    if entry_bounds_d(dep - 1, d, st, r0, r1) {
        return 1;
    }
    if kinst_on_entry_d(dep - 1, d, st, r0, r1) {
        return 1;
    }
    ck_out = n;
    return 0;
}

fn assume_cmp(d: u64, op: u64, l: u64, r: u64) -> u64 {
    let rl = ck_push();
    let lr = ck_push();
    let t = ck_push();
    let res = 0;
    if l_sub(rl, r, l) {
        res = ck_limit(d);
    } else if l_sub(lr, l, r) {
        res = ck_limit(d);
    } else if op == 0 {
        res = add_fact(d, rl);
    } else if op == 1 {
        if l_dec(t, rl) {
            res = ck_limit(d);
        } else {
            res = add_fact(d, t);
        }
    } else if op == 2 {
        res = add_fact(d, lr);
    } else if op == 3 {
        if l_dec(t, lr) {
            res = ck_limit(d);
        } else {
            res = add_fact(d, t);
        }
    } else if op == 4 {
        res = add_fact(d, rl);
        if !res {
            res = add_fact(d, lr);
        }
    }
    ck_pop();
    ck_pop();
    ck_pop();
    return res;
}

// A prover call whose rows outgrew prover.tl's tables (p_over, reachable
// only with its MAX_ROWS below CK_ROWS): a limit of its own.
@total fn ck_prover_lim() -> u64 {
    if p_over {
        p_over = 0;
        ck_hit(CK_LIM_TABLES);
    }
    return 0;
}

@total fn copy_to_row(r: u64, l: u64) -> u64 {
    // A row past prover.tl's tables: the call answers 0, with p_over.
    if r >= MAX_ROWS {
        p_over = 1;
        return 0;
    }
    if l >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    let b = p_row(0, r) * 8;
    let i = 0;
    while i < CK_LW fuel CK_LW {
        let wi = b + i;
        let li = l * CK_LW + i;
        w[wi] = ck_lw[li];
        i = i + 1;
    }
    return 0;
}

// Prove goal >= 0 on the path of Ctx d: 1 if proved.
@total fn prove(d: u64, goal: u64) -> u64 {
    st_obl = ck_inc(st_obl);
    if goal >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    if l_is_constant(goal) {
        return !v_neg_sign(goal * CK_LS);
    }
    let n = ck_rows(d);
    copy_to_row(n, goal);
    let res = prove_nonneg(n);
    ck_prover_lim();
    return res;
}

// The prover rows of Ctx d's facts (and the sum bounds) into table 0:
// their count.
@total fn ck_rows(d: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let n = 0;
    let i = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    while i < c_nfacts[d] && i < CK_MAX_FACTS fuel CK_MAX_FACTS {
        copy_to_row(n, fact(d, i));
        n = i + 1;

        i = i + 1;
    }
    let t = ck_push();
    let one = ck_push();
    l_zero(one);
    if one >= CK_WORDS / CK_LW {
        fail(K_LIMIT, 0);
    }
    ck_lw[one * CK_LW] = 1;
    i = 0;
    while i < n_invs fuel MAX_INVS {
        if inv_kind[i] == 1 {
            if d >= 576 / 32 {
                fail(K_LIMIT, 0);
            }
            if d >= 576 / 32 || i >= MAX_INVS {
                fail(K_LIMIT, 0);
            }
            l_var(t, ck_satom(d, inv_b[i]));
            let ok = 1;
            let e = 0;
            while e < c_nent[d] && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
                let b = d * CK_MAX_ENTRIES + e;
                if c_est[b] == inv_a[i] {
                    let s = t * CK_LS + 1 + c_eat[b];
                    if v_sub(s, s, one * CK_LS) {
                        ok = 0;
                    }
                }
                e = e + 1;
            }
            if ok {
                if n >= CK_ROWS - 1 {
                    ck_hit(CK_LIM_ROWS);
                } else {
                    copy_to_row(n, t);
                    n = n + 1;
                }
            }
        }
        i = i + 1;
    }
    // Keyed sums (lang2 d): the distinct entries of m with first key r add
    // up to at most sum(m[r])'s pre-state value.
    i = 0;
    while i < c_ksn[d] && i < 16 fuel 16 {
        if d >= 288 / 16 {
            fail(K_LIMIT, 0);
        }
        l_var(t, c_ksa[d * 16 + i]);
        let e = 0;
        while e < c_nent[d] && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
            let b = d * CK_MAX_ENTRIES + e;
            if c_est[b] == c_kss[d * 16 + i] && c_ek0[b] == c_ksr[d * 16 + i] {
                let s = t * CK_LS + 1 + c_eat[b];
                v_sub(s, s, one * CK_LS);
            }
            e = e + 1;
        }
        if n >= CK_ROWS - 1 {
            ck_hit(CK_LIM_ROWS);
        } else {
            copy_to_row(n, t);
            n = n + 1;
        }
        i = i + 1;
    }
    // Likewise for every map an invariant sums: distinct entries add up to
    // at most sum(m)'s pre-state value.
    i = 0;
    while i < MAX_STATES fuel MAX_STATES {
        if d >= 576 / 32 {
            fail(K_LIMIT, 0);
        }
        if c_sumat[d * MAX_STATES + i] != NIL {
            l_var(t, c_sumat[d * MAX_STATES + i]);
            let ok = 1;
            let e = 0;
            while e < c_nent[d] && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
                let b = d * CK_MAX_ENTRIES + e;
                if c_est[b] == i {
                    let s = t * CK_LS + 1 + c_eat[b];
                    if v_sub(s, s, one * CK_LS) {
                        ok = 0;
                    }
                }
                e = e + 1;
            }
            if ok {
                if n >= CK_ROWS - 1 {
                    ck_hit(CK_LIM_ROWS);
                } else {
                    copy_to_row(n, t);
                    n = n + 1;
                }
            }
        }
        i = i + 1;
    }
    ck_pop();
    ck_pop();
    return n;
}

// ---- opaque (in)equality (lang2 feature f) ----

// 1 if expression id is a bytes32/address value (a parameter, scalar or
// map cell of that type); a literal is not (its other operand decides).
@total fn expr_opaque(id: u64) -> u64 {
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 1 {
        if ck_op >= MAX_OPS || id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        let t = ck_pa_ty_at(ck_op, e_a[id]);
        return t == 0 || t == 3;
    }
    if k == 3 || k == 4 {
        return st_opaque(e_a[id]) != NIL;
    }
    return 0;
}

// prove() without counting an obligation (the bookkeeping of opaque facts
// keeps Rust's obligation counts).
@total fn prove_nc(d: u64, g: u64) -> u64 {
    let r = prove(d, g);
    if st_obl < 1 {
        fail(K_LIMIT, 0);
    }
    st_obl = st_obl - 1;
    return r;
}

// 1 if Ctx d's facts imply l == r (uncounted).
@total fn proves_eq(d: u64, l: u64, r: u64) -> u64 {
    let t = ck_push();
    let res = 0;
    if !l_sub(t, l, r) {
        if prove_nc(d, t) {
            if !l_sub(t, r, l) {
                res = prove_nc(d, t);
            }
        }
    }
    ck_pop();
    return res;
}

// 1 if a recorded disequality a != b of Ctx d has l == a and r == b (or
// swapped) implied by the facts: then l != r holds.
@total fn ne_known(d: u64, l: u64, r: u64) -> u64 {
    let i = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    while i < c_nne[d] && i < CK_MAX_NE fuel CK_MAX_NE {
        let a = d * CK_PER + CK_NE + 2 * i;
        if proves_eq(d, l, a) && proves_eq(d, r, a + 1) {
            return 1;
        }
        if proves_eq(d, l, a + 1) && proves_eq(d, r, a) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Assume comparison c (an index into Ctx src's condition) on Ctx d with
// op; an opaque one also updates the disequalities and the dead flag.
fn assume_c(d: u64, src: u64, c: u64, op: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let l = src * CK_PER + CK_CM + 2 * c;
    if assume_cmp(d, op, l, l + 1) {
        return 1;
    }
    if src >= 144 / 8 {
        fail(K_LIMIT, 0);
    }
    if src >= 144 / 8 {
        fail(K_LIMIT, 0);
    }
    if !c_copq[src * 8 + c] || c_dead[d] {
        if op == 5 && !c_dead[d] {
            // A number disequality has no linear fact: kept for when
            // conditions (ck_ensures) only.
            let m = c_nnn[d];
            if m < CK_MAX_NN {
                l_copy(d * CK_PER + CK_NN + 2 * m, l);
                l_copy(d * CK_PER + CK_NN + 2 * m + 1, l + 1);
                c_nnn[d] = m + 1;
            }
        }
        return 0;
    }
    if op == 5 {
        if proves_eq(d, l, l + 1) {
            if d >= CK_DEPTHS {
                fail(K_LIMIT, 0);
            }
            c_dead[d] = 1;
            return 0;
        }
        if d >= CK_DEPTHS {
            fail(K_LIMIT, 0);
        }
        let n = c_nne[d];
        if n < CK_MAX_NE {
            l_copy(d * CK_PER + CK_NE + 2 * n, l);
            l_copy(d * CK_PER + CK_NE + 2 * n + 1, l + 1);
            c_nne[d] = n + 1;
        }
        return 0;
    }
    if op == 4 {
        let i = 0;
        if d >= CK_DEPTHS {
            fail(K_LIMIT, 0);
        }
        while i < c_nne[d] && i < CK_MAX_NE fuel CK_MAX_NE {
            let a = d * CK_PER + CK_NE + 2 * i;
            if proves_eq(d, a, a + 1) {
                c_dead[d] = 1;
                return 0;
            }
            i = i + 1;
        }
    }
    return 0;
}

// ---- evaluation ----

// A u256 expression into Lin dst, discharging an obligation per + and -.
fn eval(d: u64, id: u64, dst: u64) -> u64 {
    return eval_d(CK_REC, d, id, dst);
}

// eval with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn eval_d(dep: u64, d: u64, id: u64, dst: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 0 {
        l_lit(dst, id);
        return 0;
    }
    if k == 1 {
        // A key-typed parameter is a key term: equal ones share one value,
        // and one equal to a constant is that constant.
        let p = e_a[id];
        if ck_op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        let pt = ck_pa_ty_at(ck_op, p);
        if pt != 1 && pt != 4 {
            if p >= CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            p = ck_rep[p];
            if p >= CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            if ck_cval[p] != NIL {
                if p >= CK_NTERMS {
                    fail(K_LIMIT, 0);
                }
                l_lit(dst, CN_SLOT + ck_cval[p]);
                return 0;
            }
        }
        if d >= CK_DEPTHS || p >= MAX_PARAMS {
            fail(K_LIMIT, 0);
        }
        let pi = d * MAX_PARAMS + p;
        if pi >= 216 {
            fail(K_LIMIT, 0);
        }
        if c_patom[pi] == NIL {
            if new_atom(d, 0, p) {
                return 1;
            }
            c_patom[pi] = ck_out;
        }
        l_var(dst, c_patom[pi]);
        return 0;
    }
    if k == 2 {
        l_copy(dst, ck_lo(d, e_a[id]));
        return 0;
    }
    if k == 3 {
        l_copy(dst, ck_sc(d, e_a[id]));
        return 0;
    }
    if k == 4 {
        if entry(d, e_a[id], e_b[id], e_c[id]) {
            return 1;
        }
        l_copy(dst, d * CK_PER + CK_EN + ck_out);
        return 0;
    }
    if k == 15 || k == 16 {
        // read(x), read(m[k]): 1 if the path read the cell.
        let st = e_a[id];
        let v = 0;
        if k == 15 {
            if st < 64 {
                v = (c_rds[d] >> st) & 1;
            }
        } else {
            if entry(d, st, e_b[id], e_c[id]) {
                return 1;
            }
            let rb = d * CK_MAX_ENTRIES + ck_out;
            if rb >= 576 {
                fail(K_LIMIT, 0);
            }
            v = c_erd[rb];
        }
        l_zero(dst);
        if dst >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[dst * CK_LW] = v;
        return 0;
    }
    if k == 13 {
        // old(x): scalar x's pre-state atom.
        l_var(dst, ck_satom(d, e_a[id]));
        return 0;
    }
    if k == 14 {
        // old(m[k]): the entry's pre-state atom.
        if entry(d, e_a[id], e_b[id], e_c[id]) {
            return 1;
        }
        let ob = d * CK_MAX_ENTRIES + ck_out;
        if ob >= 576 {
            fail(K_LIMIT, 0);
        }
        l_var(dst, c_eat[ob]);
        return 0;
    }
    if k == 9 || k == 10 {
        return eval_muldiv_d(dep - 1, d, id, dst);
    }
    if k == 11 {
        return eval_mulv_d(dep - 1, d, id, dst);
    }
    if k == 12 {
        return eval_divv_d(dep - 1, d, id, dst);
    }
    let l = ck_push();
    let r = ck_push();
    let v = ck_push();
    let res = 0;
    if eval_d(dep - 1, d, e_a[id], l) {
        res = 1;
    } else if eval_d(dep - 1, d, e_b[id], r) {
        res = 1;
    } else if k == 5 {
        if l_add(v, l, r) {
            res = ck_limit(d);
        } else if l_sub(l, CK_MAXL, v) {
            res = ck_limit(d);
        } else if !prove(d, l) {
            ck_mexpr = id + 1;
            res = ck_fail(DK_OVERFLOW, NIL, d);
        }
    } else {
        if l_sub(v, l, r) {
            res = ck_limit(d);
        } else if !prove(d, v) {
            ck_mexpr = id + 1;
            res = ck_fail(DK_UNDERFLOW, NIL, d);
        }
    }
    if !res {
        l_copy(dst, v);
    }
    ck_pop();
    ck_pop();
    ck_pop();
    return res;
}

// lang2 (g): x * C is linear with an overflow obligation; x / D is a fresh
// quotient q >= 0 with D*q <= x <= D*q + D - 1 (floor).
fn eval_muldiv(d: u64, id: u64, dst: u64) -> u64 {
    return eval_muldiv_d(CK_REC, d, id, dst);
}

// eval_muldiv with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn eval_muldiv_d(dep: u64, d: u64, id: u64, dst: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let eb = e_b[id];
    if eb >= U_LIMBS / 4 {
        fail(K_LIMIT, 0);
    }
    let c = limb[eb * 4];
    let l = ck_push();
    let v = ck_push();
    let res = 0;
    if eval_d(dep - 1, d, e_a[id], l) {
        res = 1;
    } else if ek[id] == 9 {
        if l_scale(v, l, c) {
            res = ck_limit(d);
        } else if l_sub(l, CK_MAXL, v) {
            res = ck_limit(d);
        } else if !prove(d, l) {
            ck_mexpr = id + 1;
            res = ck_fail(DK_OVERFLOW, NIL, d);
        } else {
            l_copy(dst, v);
        }
    } else {
        res = quotient(d, l, c, id, dst);
    }
    ck_pop();
    ck_pop();
    return res;
}

// A fresh quotient q = floor(x / c) of Lin l into dst: facts
// x - c*q >= 0 and c*q + c - 1 - x >= 0.
fn quotient(d: u64, l: u64, c: u64, id: u64, dst: u64) -> u64 {
    let v = ck_push();
    let res = 0;
    if new_atom(d, 4, id) {
        res = 1;
    } else {
        let q = ck_out;
        let t = ck_push();
        l_var(t, q);
        // f1 = x - D*q >= 0; f2 = D*q + D - 1 - x >= 0.
        if l_scale(v, t, c) {
            res = ck_limit(d);
        } else if l_sub(t, l, v) {
            res = ck_limit(d);
        } else if add_fact(d, t) {
            res = 1;
        } else if l_sub(t, v, l) {
            res = ck_limit(d);
        } else {
            let one = ck_push();
            l_zero(one);
            if one >= CK_WORDS / CK_LW {
                fail(K_LIMIT, 0);
            }
            if c < 1 {
                fail(K_LIMIT, 0);
            }
            ck_lw[one * CK_LW] = c - 1;
            if l_add(t, t, one) {
                res = ck_limit(d);
            } else if add_fact(d, t) {
                res = 1;
            } else {
                l_var(dst, q);
            }
            ck_pop();
        }
        ck_pop();
    }
    ck_pop();
    return res;
}

// ---- lang3: checked MulV (ek 11) and DivV (ek 12), counterexamples ----

// Per depth: quotient guards q = floor(C / y) (atom, divisor Lin at
// CK_QD + i, numerator constant at CK_QN + i), storage reads and writes.
var c_nqd: [u64; CK_DEPTHS];
var c_qda: [u64; 72];
var c_crd: [u64; CK_DEPTHS];
var c_cwr: [u64; CK_DEPTHS];
// Each op's worst path (reads, writes; ck_wset once any path ended) and
// whether the op has a diagnostic (its count may be incomplete).
var ck_wrd: [u64; MAX_OPS];
var ck_wwr: [u64; MAX_OPS];
var ck_wset: [u64; MAX_OPS];
var ck_oprej: [u64; MAX_OPS];
// The next diagnostic's counterexample or cost report (CK_R_CX layout).
var ck_cx: [u64; 20];
var ck_m8: [u64; 8];

@total fn v_copy(d: u64, a: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        if a >= CK_WORDS / 8 || d >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * 8 + k] = ck_lw[a * 8 + k];
        k = k + 1;
    }
    return 0;
}

@total fn v_set_max(d: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        if d >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * 8 + k] = 0;
        if k < 4 {
            ck_lw[d * 8 + k] = U64_MAX;
        }
        k = k + 1;
    }
    return 0;
}

@total fn v_set64(d: u64, x: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        if d >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * 8 + k] = 0;
        k = k + 1;
    }
    if d >= CK_WORDS / 8 {
        fail(K_LIMIT, 0);
    }
    ck_lw[d * 8] = x;
    return 0;
}

// 1 if slot s holds a value in 0 .. 2^64 - 1.
@total fn v_fits64(s: u64) -> u64 {
    let k = 1;
    while k < 8 fuel 8 {
        if s >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        if ck_lw[s * 8 + k] != 0 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// d = a * b for a, b in 0 .. max_u256; 1 (d unchanged) if a * b > max_u256.
@total fn v_mul256(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        ck_m8[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        let carry = 0;
        let j = 0;
        while j < 4 fuel 4 {
            if a >= CK_WORDS / 8 || b >= CK_WORDS / 8 {
                fail(K_LIMIT, 0);
            }
            let lo = mulw(ck_lw[a * 8 + i], ck_lw[b * 8 + j]);
            let hi = ck_mhi;
            let s1 = add64(ck_m8[i + j], lo, 0);
            let c1 = u_carry;
            let s2 = add64(s1, carry, 0);
            ck_m8[i + j] = s2;
            carry = wadd(wadd(hi, c1), u_carry);
            j = j + 1;
        }
        ck_m8[i + 4] = carry;
        i = i + 1;
    }
    if ck_m8[4] != 0 || ck_m8[5] != 0 || ck_m8[6] != 0 || ck_m8[7] != 0 {
        return 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        if d >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * 8 + i] = ck_m8[i];
        i = i + 1;
    }
    return 0;
}

// d = floor(a / b) for 0 <= a <= max_u256 and 0 < b <= max_u256 (shift and
// subtract over 256 bits; t is a scratch slot).
fn v_div256(d: u64, a: u64, b: u64, t: u64) -> u64 {
    if d >= CK_WORDS / 8 {
        fail(K_LIMIT, 0);
    }
    v_set64(t, 0);
    v_set64(d, 0);
    let bit = 256;
    while bit > 0 fuel 256 {
        bit = bit - 1;
        // t = 2 t + bit of a
        if a >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        if a >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        let c = (ck_lw[a * 8 + (bit >> 6)] >> (bit & 63)) & 1;
        let k = 0;
        while k < 8 fuel 8 {
            let x = ck_lw[t * 8 + k];
            ck_lw[t * 8 + k] = ((x << 1) & U64_MAX) | c;
            c = x >> 63;
            k = k + 1;
        }
        if v_cmp(t, b) != 0 {
            v_sub(t, t, b);
            if d >= CK_WORDS / 8 {
                fail(K_LIMIT, 0);
            }
            if d >= CK_WORDS / 8 {
                fail(K_LIMIT, 0);
            }
            ck_lw[d * 8 + (bit >> 6)] = ck_lw[d * 8 + (bit >> 6)] | (1 << (bit & 63));
        }
    }
    return 0;
}

// The least upper bound on atom a that one of Ctx d's facts states alone
// (c - k*a >= 0 gives a <= floor(c / k)), else max_u256, into slot o.
@total fn ub_atom(d: u64, a: u64, o: u64) -> u64 {
    v_set_max(o);
    let t = ck_push();
    l_zero(t);
    let i = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let nf = c_nfacts[d];
    let na = c_natoms[d];
    while i < nf fuel CK_MAX_FACTS {
        let f = fact(d, i);
        let cs = f * CK_LS + 1 + a;
        if v_neg_sign(cs) && !v_neg_sign(f * CK_LS) {
            let only = 1;
            let j = 0;
            while j < na && only fuel CK_MAX_ATOMS {
                if j != a && !v_is_zero(f * CK_LS + 1 + j) {
                    only = 0;
                }
                j = j + 1;
            }
            if only {
                v_set64(t * CK_LS + 2, 0);
                v_sub(t * CK_LS + 1, t * CK_LS + 2, cs);
                if v_fits64(t * CK_LS + 1) {
                    v_div64(t * CK_LS, f * CK_LS, ck_lw[(t * CK_LS + 1) * 8]);
                    if v_cmp(t * CK_LS, o) == 0 {
                        v_copy(o, t * CK_LS);
                    }
                }
            }
        }
        i = i + 1;
    }
    ck_pop();
    return 0;
}

// An upper bound on Lin l (a u256 value) on Ctx d into slot o: its
// constant plus each positive coefficient times its atom's ub_atom (atoms
// are >= 0), capped at max_u256.
@total fn ub_lin(d: u64, l: u64, o: u64) -> u64 {
    if l >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    let t = ck_push();
    l_zero(t);
    let acc = t * CK_LS;
    let u = t * CK_LS + 1;
    let m = t * CK_LS + 2;
    v_copy(acc, l * CK_LS);
    let capped = 0;
    let j = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let na = c_natoms[d];
    while j < na && !capped fuel CK_MAX_ATOMS {
        let cs = l * CK_LS + 1 + j;
        if !v_is_zero(cs) && !v_neg_sign(cs) {
            if !v_fits64(cs) {
                capped = 1;
            } else {
                ub_atom(d, j, u);
                if cs >= CK_WORDS / 8 {
                    fail(K_LIMIT, 0);
                }
                if v_mul64(m, u, ck_lw[cs * 8]) {
                    capped = 1;
                } else if v_add(acc, acc, m) {
                    capped = 1;
                }
            }
        }
        j = j + 1;
    }
    v_set_max(o);
    if !capped && v_cmp(acc, o) == 0 {
        v_copy(o, acc);
    }
    if v_neg_sign(o) {
        v_set64(o, 0);
    }
    ck_pop();
    return 0;
}

// Tighten slot o (an upper bound on Lin l) to the least fact constant c
// below it with c - l >= 0 provable on Ctx d (at most 32 tries, uncounted).
@total fn ub_refine(d: u64, l: u64, o: u64) -> u64 {
    let g = ck_push();
    let tries = 0;
    let i = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let nf = c_nfacts[d];
    while i < nf && tries < 32 fuel CK_MAX_FACTS {
        let cs = fact(d, i) * CK_LS;
        if !v_neg_sign(cs) && v_cmp(cs, o) == 0 {
            l_zero(g);
            v_copy(g * CK_LS, cs);
            tries = tries + 1;
            if !l_sub(g, g, l) {
                if prove_nc(d, g) {
                    v_copy(o, cs);
                }
            }
        }
        i = i + 1;
    }
    ck_pop();
    return 0;
}

// 1 if Lins a and b are equal.
@total fn l_eq(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < CK_LW fuel CK_LW {
        if a >= CK_WORDS / CK_LW || b >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        if ck_lw[a * CK_LW + i] != ck_lw[b * CK_LW + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// A quotient guard for x * y: some q = floor(C / y') with y' == y and
// x <= q provable, so x * y <= y * floor(C / y) <= C; C into slot o.
@total fn quot_guard(d: u64, x: u64, y: u64, o: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let t = ck_push();
    let res = 0;
    let i = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    while i < c_nqd[d] && i < CK_NQ && !res fuel CK_NQ {
        let dv = d * CK_PER + CK_QD + i;
        if !l_is_constant(d * CK_PER + CK_QN + i) {
            // Not a guard: its numerator is not a constant.
        } else if l_eq(dv, y) || proves_eq(d, dv, y) {
            if d >= 72 / CK_NQ {
                fail(K_LIMIT, 0);
            }
            if d >= 72 / CK_NQ {
                fail(K_LIMIT, 0);
            }
            if i >= CK_NQ {
                fail(K_LIMIT, 0);
            }
            l_var(t, c_qda[d * CK_NQ + i]);
            if !l_sub(t, t, x) {
                if prove_nc(d, t) {
                    v_copy(o, (d * CK_PER + CK_QN + i) * CK_LS);
                    res = 1;
                }
            }
        }
        i = i + 1;
    }
    ck_pop();
    return res;
}

// 1 unless the prover refutes Ctx d's facts with l1 == v1 and, unless l2
// is NIL, l2 == v2 (v1, v2 slots): a candidate counterexample stands.
@total fn feasible2(d: u64, l1: u64, v1: u64, l2: u64, v2: u64) -> u64 {
    let n = ck_rows(d);
    if n >= CK_ROWS - 4 {
        return 0;
    }
    let t = ck_push();
    let res = 1;
    let k = 0;
    while k < 2 && res fuel 2 {
        let l = l1;
        let v = v1;
        if k == 1 {
            l = l2;
            v = v2;
        }
        if l != NIL {
            l_copy(t, l);
            if v_sub(t * CK_LS, t * CK_LS, v) {
                res = 0;
            } else {
                copy_to_row(n, t);
                if n < CK_ROWS {
                    n = n + 1;
                }
                if l_negate(t, t) {
                    res = 0;
                } else {
                    copy_to_row(n, t);
                    if n < CK_ROWS {
                        n = n + 1;
                    }
                }


            }
        }
        k = k + 1;
    }
    ck_pop();
    if !res {
        return 0;
    }
    res = !infeasible(n);
    ck_prover_lim();
    return res;
}

@total fn cx_set(kind: u64, a: u64, b: u64, va: u64, vb: u64) -> u64 {
    ck_cx[0] = kind;
    ck_cx[1] = a;
    ck_cx[2] = b;
    ck_cx[3] = 0;
    let k = 0;
    while k < 8 fuel 8 {
        if va >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_cx[4 + k] = ck_lw[va * 8 + k];
        ck_cx[12 + k] = 0;
        if vb != NIL {
            if vb >= CK_WORDS / 8 {
                fail(K_LIMIT, 0);
            }
            ck_cx[12 + k] = ck_lw[vb * 8 + k];
        }
        k = k + 1;
    }
    return 0;
}

// x * c (c a u64 constant, the other factor Lin x of expression ex): the
// ek 9 obligation, with a counterexample x = floor(max_u256 / c) + 1.
fn mul_scaled(d: u64, id: u64, x: u64, ex: u64, c: u64, dst: u64) -> u64 {
    let v = ck_push();
    let g = ck_push();
    let res = 0;
    if l_scale(v, x, c) {
        res = ck_limit(d);
    } else if l_sub(g, CK_MAXL, v) {
        res = ck_limit(d);
    } else if !prove(d, g) {
        l_zero(g);
        v_div64(g * CK_LS, CK_MAXL * CK_LS, c);
        v_set64(g * CK_LS + 1, 1);
        v_add(g * CK_LS, g * CK_LS, g * CK_LS + 1);
        if feasible2(d, x, g * CK_LS, NIL, NIL) {
            cx_set(2, ex, NIL, g * CK_LS, NIL);
        }
        ck_mexpr = id + 1;
        res = ck_fail(DK_OVERFLOW, NIL, d);
    } else {
        l_copy(dst, v);
    }
    ck_pop();
    ck_pop();
    return res;
}

// 1 if Lin l is a constant in 0 .. 2^64 - 1.
fn l_const64(l: u64) -> u64 {
    return l_is_constant(l) && v_fits64(l * CK_LS);
}

// x * y (MulV): linear when a factor is a u64 constant; else proved from
// upper bounds bx, by on the factors (bx * by <= max_u256) or a quotient
// guard, and a fresh product atom m with m <= bx * by, m <= bx * y and
// m <= by * x (when bx, by fit a u64). One obligation.
fn eval_mulv(d: u64, id: u64, dst: u64) -> u64 {
    return eval_mulv_d(CK_REC, d, id, dst);
}

// eval_mulv with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn eval_mulv_d(dep: u64, d: u64, id: u64, dst: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let l = ck_push();
    let r = ck_push();
    let res = 0;
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    if eval_d(dep - 1, d, e_a[id], l) {
        res = 1;
    } else if eval_d(dep - 1, d, e_b[id], r) {
        res = 1;
    } else if l_const64(l) {
        if id >= MAX_EXPRS || l >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        res = mul_scaled(d, id, r, e_b[id], ck_lw[l * CK_LW], dst);
    } else if l_const64(r) {
        if id >= MAX_EXPRS || r >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        res = mul_scaled(d, id, l, e_a[id], ck_lw[r * CK_LW], dst);
    } else {
        res = mul_nonlinear(d, id, l, r, dst);
    }
    ck_pop();
    ck_pop();
    return res;
}

// q * y (or y * q) for a recorded quotient q = floor(x / y): the product
// is at most x (a u256), and above x - y: a product atom m with
// x - m >= 0 and m - x + y - 1 >= 0 into dst. 2 when no quotient matches.
fn mul_requot(d: u64, l: u64, r: u64, dst: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let t = ck_push();
    let i = 0;
    let hit = NIL;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    while i < c_nqd[d] && i < CK_NQ && hit == NIL fuel CK_NQ {
        let dv = d * CK_PER + CK_QD + i;
        if d >= 72 / CK_NQ {
            fail(K_LIMIT, 0);
        }
        if d >= 72 / CK_NQ {
            fail(K_LIMIT, 0);
        }
        if i >= CK_NQ {
            fail(K_LIMIT, 0);
        }
        l_var(t, c_qda[d * CK_NQ + i]);
        if (l_eq(t, l) && l_eq(dv, r)) || (l_eq(t, r) && l_eq(dv, l)) {
            hit = i;
        }
        i = i + 1;
    }
    let res = 2;
    if hit != NIL {
        res = 0;
        if new_atom(d, 5, ck_mid) {
            res = 1;
        } else {
            let m = ck_out;
            let v = ck_push();
            let xn = d * CK_PER + CK_QN + hit;
            let dv = d * CK_PER + CK_QD + hit;
            l_var(v, m);
            if l_sub(t, xn, v) {
                res = ck_limit(d);
            } else if add_fact(d, t) {
                res = 1;
            } else if l_sub(t, v, xn) {
                res = ck_limit(d);
            } else if l_add(t, t, dv) {
                res = ck_limit(d);
            } else if l_dec(t, t) {
                res = ck_limit(d);
            } else if add_fact(d, t) {
                res = 1;
            } else {
                l_var(dst, m);
            }
            ck_pop();
        }
    }
    ck_pop();
    return res;
}

var ck_mid: u64;

fn mul_nonlinear(d: u64, id: u64, l: u64, r: u64, dst: u64) -> u64 {
    ck_mid = id;
    let rq = mul_requot(d, l, r, dst);
    if rq != 2 {
        st_obl = ck_inc(st_obl);
        return rq;
    }
    let b = ck_push();
    l_zero(b);
    let bx = b * CK_LS;
    let by = b * CK_LS + 1;
    let pb = b * CK_LS + 2;
    let ta = b * CK_LS + 3;
    let tb = b * CK_LS + 4;
    let tt = b * CK_LS + 5;
    st_obl = ck_inc(st_obl);
    ub_lin(d, l, bx);
    ub_lin(d, r, by);
    let ok = !v_mul256(pb, bx, by);
    if !ok {
        ok = quot_guard(d, l, r, pb) || quot_guard(d, r, l, pb);
    }
    if !ok {
        ub_refine(d, l, bx);
        ub_refine(d, r, by);
        ok = !v_mul256(pb, bx, by);
    }
    let res = 0;
    if !ok {
        // Candidates: x at its bound and y just past max_u256 / x, the
        // other way round, and x = y = 2^128.
        let found = 0;
        let k = 0;
        while k < 3 && !found fuel 3 {
            let px = bx;
            let py = by;
            let lx = l;
            let ly = r;
            if k == 1 {
                px = by;
                py = bx;
                lx = r;
                ly = l;
            }
            if k < 2 {
                if !v_is_zero(px) {
                    v_div256(tb, CK_MAXL * CK_LS, px, tt);
                    v_set64(tt, 1);
                    v_add(tb, tb, tt);
                    if v_cmp(tb, py) != 2 && feasible2(d, lx, px, ly, tb) {
                        if k == 0 {
                            if id >= MAX_EXPRS {
                                fail(K_LIMIT, 0);
                            }
                            cx_set(1, e_a[id], e_b[id], px, tb);
                        } else {
                            if id >= MAX_EXPRS {
                                fail(K_LIMIT, 0);
                            }
                            cx_set(1, e_a[id], e_b[id], tb, px);
                        }
                        found = 1;
                    }
                }
            } else {
                v_set64(ta, 0);
                if ta >= CK_WORDS / 8 {
                    fail(K_LIMIT, 0);
                }
                ck_lw[ta * 8 + 2] = 1;
                if v_cmp(bx, ta) != 0 && v_cmp(by, ta) != 0 && feasible2(d, l, ta, r, ta) {
                    if id >= MAX_EXPRS {
                        fail(K_LIMIT, 0);
                    }
                    cx_set(1, e_a[id], e_b[id], ta, ta);
                    found = 1;
                }
            }
            k = k + 1;
        }
        // A constant factor (past 2^64) is not part of the counterexample.
        if found && l_is_constant(l) {
            ck_cx[0] = 2;
            if id >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            ck_cx[1] = e_b[id];
            k = 0;
            while k < 8 fuel 8 {
                ck_cx[4 + k] = ck_cx[12 + k];
                k = k + 1;
            }
        } else if found && l_is_constant(r) {
            ck_cx[0] = 2;
        }
        ck_mexpr = id + 1;
        res = ck_fail(DK_OVERFLOW, NIL, d);
    } else if new_atom(d, 5, id) {
        res = 1;
    } else {
        let m = ck_out;
        let t = ck_push();
        let v = ck_push();
        // pb - m >= 0
        l_zero(t);
        v_copy(t * CK_LS, pb);
        l_var(v, m);
        if l_sub(t, t, v) {
            res = ck_limit(d);
        } else if add_fact(d, t) {
            res = 1;
        }
        if !res && v_fits64(bx) {
            if bx >= CK_WORDS / 8 {
                fail(K_LIMIT, 0);
            }
            if l_scale(t, r, ck_lw[bx * 8]) {
                res = ck_limit(d);
            } else if l_sub(t, t, v) {
                res = ck_limit(d);
            } else if add_fact(d, t) {
                res = 1;
            }
        }
        if !res && v_fits64(by) {
            if by >= CK_WORDS / 8 {
                fail(K_LIMIT, 0);
            }
            if l_scale(t, l, ck_lw[by * 8]) {
                res = ck_limit(d);
            } else if l_sub(t, t, v) {
                res = ck_limit(d);
            } else if add_fact(d, t) {
                res = 1;
            }
        }
        if !res {
            l_var(dst, m);
        }
        ck_pop();
        ck_pop();
    }
    ck_pop();
    return res;
}

// For an exact positive u256 constant C, every successful u256 x / C
// satisfies q <= floor(max_u256 / C). This fact is useful even when C
// does not fit quotient()'s u64 coefficient. Only an evaluated Lin with
// ALL atom coefficients zero is a constant: a variable's constant term,
// upper bound, or apparent key alias is not enough. Keep the existing
// divisor-nonzero proof and q <= x fact; add no assumption on the input.
fn div_const_bound(d: u64, divisor: u64, q: u64) -> u64 {
    if divisor >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    let cs = divisor * CK_LS;
    if !l_is_constant(divisor) || v_neg_sign(cs) || v_is_zero(cs) || v_cmp(cs, CK_MAXL * CK_LS) == 2 {
        return 0;
    }
    let b = ck_push();
    let f = ck_push();
    // Distinct quotient/numerator/divisor/remainder slots: v_div256 does
    // not promise in-place division. The remainder is scratch, NOT a Lin
    // coefficient; l_var clears b before it is used as a linear form.
    v_div256(b * CK_LS, CK_MAXL * CK_LS, cs, b * CK_LS + 1);
    l_zero(f);
    v_copy(f * CK_LS, b * CK_LS);
    l_var(b, q);
    let res = 0;
    if l_sub(f, f, b) {
        res = ck_limit(d);
    } else {
        res = add_fact(d, f);
    }
    ck_pop();
    ck_pop();
    return res;
}

// x / y (DivV): the divisor must be provably nonzero (else a
// division_by_zero diagnostic, with y = 0 when the path allows it); a u64
// constant divisor is ek 10's exact quotient, else a fresh q with
// 0 <= q <= x, tightened to floor(max_u256 / y) when y is an exact
// positive constant. Recorded quotients also support q * y and, with a
// constant C as x, a quotient guard.
fn eval_divv(d: u64, id: u64, dst: u64) -> u64 {
    return eval_divv_d(CK_REC, d, id, dst);
}

// eval_divv with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn eval_divv_d(dep: u64, d: u64, id: u64, dst: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let l = ck_push();
    let r = ck_push();
    let t = ck_push();
    let res = 0;
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    if eval_d(dep - 1, d, e_a[id], l) {
        res = 1;
    } else if eval_d(dep - 1, d, e_b[id], r) {
        res = 1;
    } else if l_is_constant(r) && v_is_zero(r * CK_LS) {
        st_obl = ck_inc(st_obl);
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        ck_mexpr = ck_inc(e_b[id]);
        res = ck_fail(DK_DIVZERO, NIL, d);
    } else if l_const64(r) {
        st_obl = ck_inc(st_obl);
        if r >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        res = quotient(d, l, ck_lw[r * CK_LW], id, dst);
    } else if l_dec(t, r) {
        res = ck_limit(d);
    } else if !prove(d, t) {
        l_zero(t);
        if feasible2(d, r, t * CK_LS, NIL, NIL) {
            if id >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            cx_set(2, e_b[id], NIL, t * CK_LS, NIL);
        }
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        ck_mexpr = ck_inc(e_b[id]);
        res = ck_fail(DK_DIVZERO, NIL, d);
    } else if new_atom(d, 6, id) {
        res = 1;
    } else {
        let q = ck_out;
        l_var(t, q);
        if l_sub(t, l, t) {
            res = ck_limit(d);
        } else if add_fact(d, t) {
            res = 1;
        } else if div_const_bound(d, r, q) {
            res = 1;
        } else {
            if d >= CK_DEPTHS {
                fail(K_LIMIT, 0);
            }
            if c_nqd[d] < CK_NQ {
                let i = c_nqd[d];
                if d >= 72 / CK_NQ {
                    fail(K_LIMIT, 0);
                }
                if d >= 72 / CK_NQ {
                    fail(K_LIMIT, 0);
                }
                if i >= CK_NQ {
                    fail(K_LIMIT, 0);
                }
                c_qda[d * CK_NQ + i] = q;
                l_copy(d * CK_PER + CK_QD + i, r);
                l_copy(d * CK_PER + CK_QN + i, l);
                c_nqd[d] = i + 1;
            }
            l_var(dst, q);
        }
    }
    ck_pop();
    ck_pop();
    ck_pop();
    return res;
}

// ---- lang3: cost bounds (storage reads and writes on the worst path) ----
//
// An op's 'cost N' bounds the storage operations of every path through it
// (the checker's paths, and a path that always reverts at a statically
// false require): each read of a non-extern cell in an expression,
// condition or key, plus one write per assignment (and one read for += and
// -=), the interpreter's st_get/st_set calls. tlc cost prints each op's
// worst path. Bounded loops are not in tl-ledger yet; when lang2's loop
// lands, a loop of at most N iterations costs its header's reads plus N
// times its body's worst path (cost_stmt takes the bound from the header:
// a constant or a capacity-typed collection's capacity), and the per-path
// maximum stays as here.

// Storage reads of evaluating KeyRef k: a cell or scalar key reads its
// state (an extern is an input, not storage), a node its keys too.
fn cost_key(k: u64) -> u64 {
    return cost_key_d(CK_REC, k);
}

// cost_key with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn cost_key_d(dep: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY || k < KEY_CELL {
        return 0;
    }
    if k < KEY_SCALAR {
        return !st_ext[(k - KEY_CELL) >> 3];
    }
    if k < KEY_NODE {
        return !st_ext[k - KEY_SCALAR];
    }
    let n = k - KEY_NODE;
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    let sn = kn_st[n];
    if sn >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    return ck_add(ck_add(!st_ext[sn], cost_key_d(dep - 1, kn_k0[n])), cost_key_d(dep - 1, kn_k1[n]));
}

// Storage reads of evaluating expression id.
fn cost_expr(id: u64) -> u64 {
    return cost_expr_d(CK_REC, id);
}

// cost_expr with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn cost_expr_d(dep: u64, id: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 3 {
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        let sa = e_a[id];
        if sa >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        return !st_ext[sa];
    }
    if k == 4 {
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        let sa = e_a[id];
        if sa >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        return ck_add(ck_add(!st_ext[sa], cost_key(e_b[id])), cost_key(e_c[id]));
    }
    if k == 5 || k == 6 || k == 11 || k == 12 {
        return ck_add(cost_expr_d(dep - 1, e_a[id]), cost_expr_d(dep - 1, e_b[id]));
    }
    if k == 9 || k == 10 {
        return cost_expr_d(dep - 1, e_a[id]);
    }
    return 0;
}

// Storage reads of a condition's atoms (every atom, as a path that passes
// a require evaluates all of them).
fn cost_atoms(a0: u64, n: u64) -> u64 {
    let c = 0;
    let k = a0;
    let kend = ck_add(a0, n);
    while k < kend && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 0 {
            c = ck_add(ck_add(c, cost_expr(a_y[k])), cost_expr(a_z[k]));
        }
        k = k + 1;
    }
    return c;
}

// Count statement s's own storage operations on Ctx d (an if's condition;
// its branches count as they run): an assignment writes once, and += or
// -= also reads the cell.
fn cost_stmt(d: u64, s: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if s >= MAX_STMTS {
        fail(K_LIMIT, 0);
    }
    let t = sk[s];
    if t == 4 {
        // a for loop (lang3): its body's paths count as an entry of their
        // own (per iteration); parse.tl refuses a cost bound on such an op
        return 0;
    }
    if t == 0 || t == 3 {
        if d >= CK_DEPTHS || s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        c_crd[d] = ck_add(c_crd[d], cost_atoms(s_a[s], s_b[s]));
    } else if t == 1 {
        if d >= CK_DEPTHS || s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        c_crd[d] = ck_add(c_crd[d], cost_expr(s_b[s]));
    } else {
        if s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        let r = cost_expr(s_f[s]);
        if s_a[s] != 0 {
            r = ck_add(ck_add(r, cost_key(s_c[s])), cost_key(s_d[s]));
        }
        if s_e[s] != 0 {
            r = ck_inc(r);
        }
        if d >= CK_DEPTHS {
            fail(K_LIMIT, 0);
        }
        c_crd[d] = ck_add(c_crd[d], r);
        c_cwr[d] = ck_inc(c_cwr[d]);
    }
    return 0;
}

// ---- properties: the cells a path reads (read() in ensures) ----

// Mark the cell of map state st at keys k0, k1 read on Ctx d, and its keys.
fn mark_cell(d: u64, st: u64, k0: u64, k1: u64) -> u64 {
    return mark_cell_d(CK_REC, d, st, k0, k1);
}

// mark_cell with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn mark_cell_d(dep: u64, d: u64, st: u64, k0: u64, k1: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if mark_key_d(dep - 1, d, k0) || mark_key_d(dep - 1, d, k1) {
        return 1;
    }
    if st_ext[st] {
        return 0;
    }
    return mark_entry(d, st, k0, k1);
}

// Mark the entry of state st at keys k0, k1 read on Ctx d.
fn mark_entry(d: u64, st: u64, k0: u64, k1: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if entry(d, st, k0, k1) {
        return 1;
    }
    let o = ck_out;
    if o >= CK_MAX_ENTRIES {
        fail(K_LIMIT, 0);
    }
    c_erd[d * CK_MAX_ENTRIES + o] = 1;
    return 0;
}

// Mark scalar state st read on Ctx d.
@total fn mark_scalar(d: u64, st: u64) -> u64 {
    if st >= MAX_STATES || d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if !st_ext[st] && st < 64 {
        c_rds[d] = c_rds[d] | (1 << st);
    }
    return 0;
}

// Mark what evaluating KeyRef k reads (cost_key's reads).
fn mark_key(d: u64, k: u64) -> u64 {
    return mark_key_d(CK_REC, d, k);
}

// mark_key with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn mark_key_d(dep: u64, d: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY || k < KEY_CELL {
        return 0;
    }
    if k < KEY_SCALAR {
        let ks = (k - KEY_CELL) >> 3;
        if ks >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        if st_ext[ks] {
            return 0;
        }
        return mark_entry(d, ks, (k - KEY_CELL) & 7, NO_KEY);
    }
    if k < KEY_NODE {
        return mark_scalar(d, k - KEY_SCALAR);
    }
    let n = k - KEY_NODE;
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    return mark_cell_d(dep - 1, d, kn_st[n], kn_k0[n], kn_k1[n]);
}

// Mark what evaluating expression id reads (cost_expr's reads).
fn mark_expr(d: u64, id: u64) -> u64 {
    return mark_expr_d(CK_REC, d, id);
}

// mark_expr with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn mark_expr_d(dep: u64, d: u64, id: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 3 {
        return mark_scalar(d, e_a[id]);
    }
    if k == 4 {
        return mark_cell(d, e_a[id], e_b[id], e_c[id]);
    }
    if k == 5 || k == 6 || k == 11 || k == 12 {
        return mark_expr_d(dep - 1, d, e_a[id]) || mark_expr_d(dep - 1, d, e_b[id]);
    }
    if k == 9 || k == 10 {
        return mark_expr_d(dep - 1, d, e_a[id]);
    }
    return 0;
}

// Mark what a condition's first m comparisons read (eval_cond's order;
// key atoms compare key terms and read nothing). && short-circuits, so an
// if's else path has read only the comparisons up to the one that failed.
fn mark_atoms(d: u64, a0: u64, n: u64, m: u64) -> u64 {
    let k = a0;
    let kend = ck_add(a0, n);
    let c = 0;
    while k < kend && k < MAX_ATOMS && c < m fuel MAX_ATOMS {
        if ak[k] != 1 {
            if mark_expr(d, a_y[k]) || mark_expr(d, a_z[k]) {
                return 1;
            }
            c = c + 1;
        }
        k = k + 1;
    }
    return 0;
}

// Mark an if's condition (statement s) read up to comparison m on Ctx d,
// when the op's ensures use read().
fn mark_if(d: u64, s: u64, m: u64) -> u64 {
    if ck_op >= MAX_OPS || s >= MAX_STMTS {
        fail(K_LIMIT, 0);
    }
    if !op_prd[ck_op] {
        return 0;
    }
    return mark_atoms(d, s_a[s], s_b[s], m);
}

// Mark statement s's own reads on Ctx d, before it runs (cost_stmt's).
fn mark_stmt(d: u64, s: u64) -> u64 {
    if s >= MAX_STMTS || d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let t = sk[s];
    if t == 0 {
        // a require on a path that completes held: every comparison ran
        return mark_atoms(d, s_a[s], s_b[s], MAX_ATOMS);
    }
    if t == 1 {
        return mark_expr(d, s_b[s]);
    }
    if t != 2 {
        return 0;
    }
    if mark_expr(d, s_f[s]) {
        return 1;
    }
    if s_a[s] != 0 {
        if mark_key(d, s_c[s]) || mark_key(d, s_d[s]) {
            return 1;
        }
    }
    if s_e[s] != 0 {
        if s_a[s] == 0 {
            return mark_scalar(d, s_b[s]);
        }
        return mark_cell(d, s_b[s], s_c[s], s_d[s]);
    }
    return 0;
}

// A path of Ctx d ends (completes or always reverts): keep the op's worst,
// and reject it when it exceeds the op's declared cost.
fn ck_cost_end(d: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if fx_on {
        fx_path_end(d);
    }
    let rd = c_crd[d];
    let wr = c_cwr[d];
    if rd >= CK_BIG || wr >= CK_BIG {
        fail(K_LIMIT, 0);
    }
    let tot = rd + wr;
    let o = ck_op;
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let wrd = ck_wrd[o];
    let wwr = ck_wwr[o];
    if wrd >= CK_BIG || wwr >= CK_BIG {
        fail(K_LIMIT, 0);
    }
    if !ck_wset[o] || tot > wrd + wwr {
        ck_wset[o] = 1;
        if d >= CK_DEPTHS || o >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        ck_wrd[o] = c_crd[d];
        ck_wwr[o] = c_cwr[d];
    }
    if op_cost[o] != NIL && tot > op_cost[o] {
        ck_cx[0] = 3;
        ck_cx[1] = c_crd[d];
        ck_cx[2] = c_cwr[d];
        ck_cx[3] = op_cost[o];
        ck_line = op_line[o];
        return ck_fail(DK_COST, NIL, d);
    }
    return 0;
}


// sum(m) now on Ctx d into dst: its pre-state atom plus the change of every
// entry of m the path touched (other entries are unchanged).
fn sum_now(d: u64, m: u64, dst: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if d >= 576 / 32 {
        fail(K_LIMIT, 0);
    }
    if d >= 576 / 32 {
        fail(K_LIMIT, 0);
    }
    if m >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    l_var(dst, c_sumat[d * MAX_STATES + m]);
    let t = ck_push();
    let dd = ck_push();
    let res = 0;
    let e = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    while e < c_nent[d] && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        let b = d * CK_MAX_ENTRIES + e;
        if b >= 576 {
            fail(K_LIMIT, 0);
        }
        if c_est[b] == m && !res {
            l_var(t, c_eat[b]);
            if l_sub(dd, d * CK_PER + CK_EN + e, t) {
                res = ck_limit(d);
            } else if l_add(dst, dst, dd) {
                res = ck_limit(d);
            }
        }
        e = e + 1;
    }
    ck_pop();
    ck_pop();
    return res;
}

// (hi, lo) = x * c for u64 x, c: returns lo, hi in ck_mhi.
var ck_mhi: u64;
@total fn mulw(x: u64, c: u64) -> u64 {
    let xl = x & M32;
    let xh = x >> 32;
    let cl = c & M32;
    let ch = c >> 32;
    let ll = xl * cl;
    let lh = xl * ch;
    let hl = xh * cl;
    let hh = xh * ch;
    let mid = (ll >> 32) + (lh & M32) + (hl & M32);
    ck_mhi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
    return (ll & M32) | ((mid & M32) << 32);
}

// I512 slot d = a * c (u64 c); 1 on overflow.
@total fn v_mul64(d: u64, a: u64, c: u64) -> u64 {
    let neg = v_neg_sign(a);
    let z = ck_push();
    l_zero(z);
    let m = ck_push();
    let r = 0;
    if neg {
        if v_sub(m * CK_LS, z * CK_LS, a) {
            r = 1;
        }
    } else {
        let k = 0;
        while k < 8 fuel 8 {
            if a >= CK_WORDS / 8 || m >= CK_WORDS / CK_LW {
                fail(K_LIMIT, 0);
            }
            ck_lw[m * CK_LW + k] = ck_lw[a * 8 + k];
            k = k + 1;
        }
    }
    let carry = 0;
    let k = 0;
    while k < 8 && !r fuel 8 {
        if m >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        let lo = mulw(ck_lw[m * CK_LW + k], c);
        let hi = ck_mhi;
        if d >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * 8 + k] = add64(lo, carry, 0);
        carry = wadd(hi, u_carry);
        k = k + 1;
    }
    if carry != 0 || v_neg_sign(d) {
        r = 1;
    }
    if !r && neg {
        let k2 = 0;
        while k2 < 8 fuel 8 {
            if d >= CK_WORDS / 8 || m >= CK_WORDS / CK_LW {
                fail(K_LIMIT, 0);
            }
            ck_lw[m * CK_LW + k2] = ck_lw[d * 8 + k2];
            k2 = k2 + 1;
        }
        if v_sub(d, z * CK_LS, m * CK_LS) {
            r = 1;
        }
    }
    ck_pop();
    ck_pop();
    return r;
}

// I512 slot d = floor(a / c) for a >= 0 (genesis constants); 1 if a < 0.
@total fn v_div64(d: u64, a: u64, c: u64) -> u64 {
    if v_neg_sign(a) {
        return 1;
    }
    let rem = 0;
    let i = 0;
    while i < 8 fuel 8 {
        let k = 7 - i;
        i = i + 1;
        if a >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        let x = ck_lw[a * 8 + k];
        let q = 0;
        let j = 0;
        while j < 64 fuel 64 {
            let b = 63 - j;
            j = j + 1;
            let hi = rem >> 63;
            rem = ((rem << 1) & U64_MAX) | ((x >> b) & 1);
            q = (q << 1) & U64_MAX;
            if hi || rem >= c {
                rem = sub64(rem, c, 0);
                q = q | 1;
            }
        }
        if d >= CK_WORDS / 8 {
            fail(K_LIMIT, 0);
        }
        ck_lw[d * 8 + k] = q;
    }
    return 0;
}

// Lin d = a * c (Lin::scale by a u64); 1 on overflow.
@total fn l_scale(d: u64, a: u64, c: u64) -> u64 {
    if d >= CK_NLINS || a >= CK_NLINS {
        fail(K_LIMIT, 0);
    }
    let j = 0;
    while j < CK_LS fuel CK_LS {
        if v_mul64(d * CK_LS + j, a * CK_LS + j, c) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// The maps a linear invariant's expression id sums, each once, in order:
// an atom for each into c_sumat of Ctx 0 (Checker::run_case).
fn sum_atoms(id: u64) -> u64 {
    return sum_atoms_d(CK_REC, id);
}

// sum_atoms with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn sum_atoms_d(dep: u64, id: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 7 {
        let m = e_a[id];
        if m >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        if c_sumat[m] != NIL {
            return 0;
        }
        let a = c_natoms[0];
        if a >= CK_MAX_ATOMS {
            ck_mwhat = 1;
            return ck_limit(0);
        }
        if a >= 1152 {
            fail(K_LIMIT, 0);
        }
        c_atk[a] = 3;
        c_atx[a] = m;
        c_natoms[0] = a + 1;
        let t = ck_push();
        l_var(t, a);
        let r = add_fact(0, t);
        ck_pop();
        c_sumat[m] = a;
        return r;
    }
    if k == 9 || k == 10 {
        return sum_atoms_d(dep - 1, e_a[id]);
    }
    if k == 5 || k == 6 {
        if sum_atoms_d(dep - 1, e_a[id]) {
            return 1;
        }
        return sum_atoms_d(dep - 1, e_b[id]);
    }
    return 0;
}

// An invariant expression (scalars and literals) of Ctx d into dst.
fn eval_pure(d: u64, id: u64, dst: u64) -> u64 {
    return eval_pure_d(CK_REC, d, id, dst);
}

// eval_pure with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn eval_pure_d(dep: u64, d: u64, id: u64, dst: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 0 {
        l_lit(dst, id);
        return 0;
    }
    if k == 3 {
        l_copy(dst, ck_sc(d, e_a[id]));
        return 0;
    }
    if k == 9 {
        let m = ck_push();
        let res9 = eval_pure_d(dep - 1, d, e_a[id], m);
        if !res9 && l_scale(dst, m, ck_elimb(id)) {
            res9 = ck_limit(d);
        }
        ck_pop();
        return res9;
    }
    if k == 10 {
        let m = ck_push();
        let res10 = eval_pure_d(dep - 1, d, e_a[id], m);
        if !res10 {
            if id >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            res10 = quotient(d, m, ck_elimb(id), id, dst);
        }
        ck_pop();
        return res10;
    }
    if k == 7 {
        return sum_now(d, e_a[id], dst);
    }
    if k == 13 { // old(x) in a step invariant: x's pre-state atom
        l_var(dst, ck_satom(d, e_a[id]));
        return 0;
    }
    let l = ck_push();
    let r = ck_push();
    let res = 0;
    if eval_pure_d(dep - 1, d, e_a[id], l) {
        res = 1;
    } else if eval_pure_d(dep - 1, d, e_b[id], r) {
        res = 1;
    } else if k == 5 {
        if l_add(dst, l, r) {
            res = ck_limit(d);
        }
    } else if l_sub(dst, l, r) {
        res = ck_limit(d);
    }
    ck_pop();
    ck_pop();
    return res;
}

// Remove facts s..e of Ctx d.
@total fn drop_facts(d: u64, s: u64, e: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let n = c_nfacts[d];
    if s > e {
        fail(K_LIMIT, 0);
    }
    let de = e - s;
    if de > n {
        fail(K_LIMIT, 0);
    }
    let i = e;
    while i < n fuel CK_MAX_FACTS {
        if i < de {
            fail(K_LIMIT, 0);
        }
        l_copy(fact(d, i - de), fact(d, i));
        let fi = d * CK_MAX_FACTS + i;
        if fi >= 4608 || fi < de {
            fail(K_LIMIT, 0);
        }
        c_fas[fi - de] = c_fas[fi];
        i = i + 1;
    }
    c_nfacts[d] = n - de;
    return 0;
}

// A condition's atoms a0..a0+n on Ctx d into c_sfalse[d] and the
// comparisons c_cop / Lins at CK_CM. Each comparison assumes the ones
// before it (conjunctions short-circuit); those assumptions are removed
// before returning.
fn eval_cond(d: u64, a0: u64, n: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    c_sfalse[d] = 0;
    c_ncmp[d] = 0;
    let nsc = 0;
    let res = 0;
    let k = a0;
    let kend = ck_add(a0, n);
    while k < kend && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 1 {
            if k >= MAX_ATOMS {
                fail(K_LIMIT, 0);
            }
            let ay = a_y[k];
            let az = a_z[k];
            if ay >= CK_NTERMS || az >= CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            let same = ck_rep[ay] == ck_rep[az];
            if same != a_x[k] {
                c_sfalse[d] = 1;
                break;
            }
        } else {
            if d >= CK_DEPTHS {
                fail(K_LIMIT, 0);
            }
            let c = c_ncmp[d];
            if c >= CK_MAX_CMPS {
                ck_mwhat = 5;
                res = ck_limit(d);
                break;
            }
            let l = d * CK_PER + CK_CM + 2 * c;
            if eval(d, a_y[k], l) {
                res = 1;
                break;
            }
            if eval(d, a_z[k], l + 1) {
                res = 1;
                break;
            }
            if d >= 144 / 8 {
                fail(K_LIMIT, 0);
            }
            c_cop[d * 8 + c] = a_x[k];
            c_copq[d * 8 + c] = expr_opaque(a_y[k]) || expr_opaque(a_z[k]);
            c_ncmp[d] = c + 1;
            let start = c_nfacts[d];
            if assume_cmp(d, a_x[k], l, l + 1) {
                res = 1;
                break;
            }
            if nsc >= 8 {
                fail(K_LIMIT, 0);
            }
            ck_scs[nsc] = start;
            if nsc >= 8 {
                fail(K_LIMIT, 0);
            }
            ck_sce[nsc] = c_nfacts[d];
            nsc = nsc + 1;
        }
        k = k + 1;
    }
    while nsc > 0 fuel 8 {
        nsc = nsc - 1;
        if nsc >= 8 {
            fail(K_LIMIT, 0);
        }
        drop_facts(d, ck_scs[nsc], ck_sce[nsc]);
    }
    return res;
}

@total fn negate(op: u64) -> u64 {
    if op == 0 {
        return 3;
    }
    if op == 1 {
        return 2;
    }
    if op == 2 {
        return 1;
    }
    if op == 3 {
        return 0;
    }
    if op == 4 {
        return 5;
    }
    return 4;
}

// Copy Ctx d to d + 1 and record the branch.
fn fork(d: u64, s: u64, taken: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if c_npath[d] >= CK_MAX_PATH {
        ck_mwhat = 4;
        return ck_limit(d);
    }
    let e = d + 1;
    if d >= CK_DEPTHS || e >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    c_natoms[e] = c_natoms[d];
    let i = 0;
    while i < c_natoms[d] && i < CK_MAX_ATOMS fuel CK_MAX_ATOMS {
        if d >= 1152 / CK_MAX_ATOMS || e >= 1152 / CK_MAX_ATOMS {
            fail(K_LIMIT, 0);
        }
        c_atk[e * CK_MAX_ATOMS + i] = c_atk[d * CK_MAX_ATOMS + i];
        c_atx[e * CK_MAX_ATOMS + i] = c_atx[d * CK_MAX_ATOMS + i];
        i = i + 1;
    }
    c_nfacts[e] = c_nfacts[d];
    i = 0;
    while i < c_nfacts[d] && i < CK_MAX_FACTS fuel CK_MAX_FACTS {
        l_copy(fact(e, i), fact(d, i));
        c_fas[e * CK_MAX_FACTS + i] = c_fas[d * CK_MAX_FACTS + i];
        i = i + 1;
    }
    i = 0;
    while i < MAX_PARAMS fuel MAX_PARAMS {
        if d >= 216 / MAX_PARAMS || e >= 216 / MAX_PARAMS {
            fail(K_LIMIT, 0);
        }
        c_patom[e * MAX_PARAMS + i] = c_patom[d * MAX_PARAMS + i];
        i = i + 1;
    }
    i = 0;
    while i < n_states fuel MAX_STATES {
        if d >= 576 / 32 || e >= 576 / 32 {
            fail(K_LIMIT, 0);
        }
        c_satom[e * MAX_STATES + i] = c_satom[d * MAX_STATES + i];
        c_sumat[e * MAX_STATES + i] = c_sumat[d * MAX_STATES + i];
        l_copy(e * CK_PER + CK_SC + i, d * CK_PER + CK_SC + i);
        i = i + 1;
    }
    c_nent[e] = c_nent[d];
    i = 0;
    while i < c_nent[d] && i < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        if d >= 576 / CK_MAX_ENTRIES || e >= 576 / CK_MAX_ENTRIES {
            fail(K_LIMIT, 0);
        }
        c_est[e * CK_MAX_ENTRIES + i] = c_est[d * CK_MAX_ENTRIES + i];
        c_ek0[e * CK_MAX_ENTRIES + i] = c_ek0[d * CK_MAX_ENTRIES + i];
        c_ek1[e * CK_MAX_ENTRIES + i] = c_ek1[d * CK_MAX_ENTRIES + i];
        c_eat[e * CK_MAX_ENTRIES + i] = c_eat[d * CK_MAX_ENTRIES + i];
        c_erd[e * CK_MAX_ENTRIES + i] = c_erd[d * CK_MAX_ENTRIES + i];
        l_copy(e * CK_PER + CK_EN + i, d * CK_PER + CK_EN + i);
        i = i + 1;
    }
    i = 0;
    while i < MAX_LOCALS fuel MAX_LOCALS {
        l_copy(e * CK_PER + CK_LO + i, d * CK_PER + CK_LO + i);
        i = i + 1;
    }
    c_eff[e] = c_eff[d];
    c_wr[e] = c_wr[d];
    c_fxk0[e] = c_fxk0[d];
    c_fxk1[e] = c_fxk1[d];
    c_fxr[e] = c_fxr[d];
    c_fxw[e] = c_fxw[d];
    c_crd[e] = c_crd[d];
    c_cwr[e] = c_cwr[d];
    c_rds[e] = c_rds[d];
    c_nqd[e] = c_nqd[d];
    i = 0;
    while i < c_nqd[d] && i < CK_NQ fuel CK_NQ {
        if d >= 72 / CK_NQ || e >= 72 / CK_NQ {
            fail(K_LIMIT, 0);
        }
        c_qda[e * CK_NQ + i] = c_qda[d * CK_NQ + i];
        l_copy(e * CK_PER + CK_QD + i, d * CK_PER + CK_QD + i);
        l_copy(e * CK_PER + CK_QN + i, d * CK_PER + CK_QN + i);
        i = i + 1;
    }
    c_dead[e] = c_dead[d];
    c_nne[e] = c_nne[d];
    c_nnn[e] = c_nnn[d];
    c_ksn[e] = c_ksn[d];
    i = 0;
    while i < c_ksn[d] && i < 16 fuel 16 {
        if d >= 288 / 16 || e >= 288 / 16 {
            fail(K_LIMIT, 0);
        }
        c_kss[e * 16 + i] = c_kss[d * 16 + i];
        c_ksr[e * 16 + i] = c_ksr[d * 16 + i];
        c_ksa[e * 16 + i] = c_ksa[d * 16 + i];
        i = i + 1;
    }
    c_kin[e] = c_kin[d];
    i = 0;
    while i < c_kin[d] && i < 32 fuel 32 {
        if d >= 576 / 32 || e >= 576 / 32 {
            fail(K_LIMIT, 0);
        }
        c_kii[e * 32 + i] = c_kii[d * 32 + i];
        c_kir[e * 32 + i] = c_kir[d * 32 + i];
        i = i + 1;
    }
    i = 0;
    while i < 2 * c_nne[d] && i < 16 fuel 16 {
        l_copy(e * CK_PER + CK_NE + i, d * CK_PER + CK_NE + i);
        i = i + 1;
    }
    i = 0;
    while i < 2 * c_nnn[d] && i < 16 fuel 16 {
        l_copy(e * CK_PER + CK_NN + i, d * CK_PER + CK_NN + i);
        i = i + 1;
    }
    i = 0;
    while i < c_npath[d] && i < CK_MAX_PATH fuel CK_MAX_PATH {
        if d >= 288 / 16 || e >= 288 / 16 {
            fail(K_LIMIT, 0);
        }
        c_pst[e * 16 + i] = c_pst[d * 16 + i];
        c_ptk[e * 16 + i] = c_ptk[d * 16 + i];
        i = i + 1;
    }
    if e >= 288 / 16 {
        fail(K_LIMIT, 0);
    }
    if e >= 288 / 16 {
        fail(K_LIMIT, 0);
    }
    if i >= 16 {
        fail(K_LIMIT, 0);
    }
    c_pst[e * 16 + i] = s;
    if e >= 288 / 16 {
        fail(K_LIMIT, 0);
    }
    if i >= 16 {
        fail(K_LIMIT, 0);
    }
    c_ptk[e * 16 + i] = taken;
    if e >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    c_npath[e] = i + 1;
    return 0;
}

// Whether Ctx d's facts imply the atom run a0..a0+n: 0 yes, 1 rejected (a
// limit), 2 no.
fn ck_guard_run(d: u64, a0: u64, n: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if eval_cond(d, a0, n) {
        return 1;
    }
    let holds = !c_sfalse[d];
    let c = 0;
    while c < c_ncmp[d] && c < CK_MAX_CMPS && holds fuel CK_MAX_CMPS {
        let l = d * CK_PER + CK_CM + 2 * c;
        if d >= 144 / 8 {
            fail(K_LIMIT, 0);
        }
        let h = implied(d, c_cop[d * 8 + c], l, l + 1);
        if h == 2 {
            return 1;
        }
        holds = h;
        c = c + 1;
    }
    if holds {
        return 0;
    }
    return 2;
}

// Before a write to state st: every guard instance of the op on st must be
// implied by the path's facts, its condition or its unless run
// (Checker::check_guards).
fn check_guards(d: u64, st: u64) -> u64 {
    if d >= CK_DEPTHS || st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if ck_op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let i = op_g0[ck_op];
    while i < op_g0[ck_op] + op_ng[ck_op] && i < MAX_GUARDS fuel MAX_GUARDS {
        let g = og_g[i];
        if (gd_mask[g] >> st) & 1 {
            let h = ck_guard_run(d, og_a0[i], og_n[i]);
            if h == 2 && og_un[i] != 0 {
                h = ck_guard_run(d, og_u0[i], og_un[i]);
            }
            if h == 1 {
                return 1;
            }
            if h == 2 {
                return ck_fail(DK_GUARD, g, d);
            }
        }
        i = i + 1;
    }
    return 0;
}

// Whether Ctx d's facts imply l op r: 1 yes, 0 no, 2 rejected (a limit).
fn implied(d: u64, op: u64, l: u64, r: u64) -> u64 {
    let rl = ck_push();
    let lr = ck_push();
    let res = 0;
    if op == 5 {
        // l != r holds when l > r or l < r is implied.
        if l_sub(lr, l, r) {
            res = 2;
        } else if l_dec(lr, lr) {
            res = 2;
        } else if prove(d, lr) {
            res = 1;
        } else if l_sub(rl, r, l) {
            res = 2;
        } else if l_dec(rl, rl) {
            res = 2;
        } else {
            res = prove(d, rl);
        }
        if res == 0 && c_nne[d] > 0 {
            res = ne_known(d, l, r);
        }
    } else if l_sub(rl, r, l) {
        res = 3;
    } else if l_sub(lr, l, r) {
        res = 3;
    } else {
        // The goals assume_cmp adds to an empty Ctx, in order.
        let g1 = NIL;
        let g2 = NIL;
        if op == 0 {
            g1 = rl;
        } else if op == 1 {
            if l_dec(rl, rl) {
                res = 3;
            }
            g1 = rl;
        } else if op == 2 {
            g1 = lr;
        } else if op == 3 {
            if l_dec(lr, lr) {
                res = 3;
            }
            g1 = lr;
        } else {
            g1 = rl;
            g2 = lr;
        }
        if res == 0 {
            res = 1;
            if !prove(d, g1) {
                res = 0;
            } else if g2 != NIL && !prove(d, g2) {
                res = 0;
            }
        }
    }
    ck_pop();
    ck_pop();
    // Rust reports a limit in the goals' empty Ctx (no path).
    if res == 2 {
        ck_limit(d);
    } else if res == 3 {
        ck_limit(NIL);
        res = 2;
    }
    return res;
}

fn exec_assign(d: u64, s: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if s >= MAX_STMTS {
        fail(K_LIMIT, 0);
    }
    let st = s_b[s];
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if check_guards(d, st) {
        return 1;
    }
    let rhs = ck_push();
    let cur = ck_push();
    let v = ck_push();
    let res = 0;
    if eval(d, s_f[s], rhs) {
        res = 1;
    } else {
        if s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        if s_a[s] == 0 {
            l_copy(cur, ck_sc(d, s_b[s]));
        } else if entry(d, s_b[s], s_c[s], s_d[s]) {
            res = 1;
        } else {
            l_copy(cur, d * CK_PER + CK_EN + ck_out);
        }
    }
    if !res {
        let aop = s_e[s];
        if aop == 0 {
            l_copy(v, rhs);
        } else if aop == 1 {
            if l_add(v, cur, rhs) {
                res = ck_limit(d);
            } else if l_sub(cur, CK_MAXL, v) {
                res = ck_limit(d);
            } else if !prove(d, cur) {
                res = ck_fail(DK_OVERFLOW, NIL, d);
            }
        } else {
            if l_sub(v, cur, rhs) {
                res = ck_limit(d);
            } else if !prove(d, v) {
                res = ck_fail(DK_UNDERFLOW, NIL, d);
            }
        }
    }
    if !res && st_u128[st] {
        // lang2 (e): every write to a u128 cell stays at most max_u128.
        let top = ck_push();
        l_zero(top);
        if top >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[top * CK_LW] = U64_MAX;
        ck_lw[top * CK_LW + 1] = U64_MAX;
        if l_sub(cur, top, v) {
            res = ck_limit(d);
        } else if !prove(d, cur) {
            ck_mwhat = 3000;
            res = ck_fail(DK_OVERFLOW, NIL, d);
        }
        ck_pop();
    }
    if !res && fx_on {
        fx_width(d, st, v);
    }
    if !res {
        if s_a[s] == 0 {
            l_copy(ck_sc(d, s_b[s]), v);
        } else if entry(d, s_b[s], s_c[s], s_d[s]) {
            res = 1;
        } else {
            l_copy(d * CK_PER + CK_EN + ck_out, v);
        }
    }
    if !res {
        if d >= CK_DEPTHS {
            fail(K_LIMIT, 0);
        }
        c_eff[d] = 1;
        c_wr[d] = c_wr[d] | (1 << st);
    }
    ck_pop();
    ck_pop();
    ck_pop();
    return res;
}

// Push continuation [a, b, ck_kst[kb + from .. kb + kn]]: its base; its
// length is 2 + kn - from.
@total fn ck_join(a: u64, b: u64, kb: u64, from: u64, kn: u64) -> u64 {
    let nb = ck_ktop;
    if from > kn || nb > CK_KST || kb > CK_KST || kn > CK_KST - kb {
        fail(K_LIMIT, 0);
    }
    let len = kn - from;
    let room = CK_KST - nb;
    if len > room || 2 > room - len {
        ck_hit(CK_LIM_BRANCH);
        return NIL;
    }
    if nb >= CK_KST {
        fail(K_LIMIT, 0);
    }
    ck_kst[nb] = a;
    if nb >= CK_KST - 1 {
        fail(K_LIMIT, 0);
    }
    ck_kst[nb + 1] = b;
    if kb > CK_KST || from > CK_KST || nb > CK_KST {
        fail(K_LIMIT, 0);
    }
    let j = 0;
    let src = kb + from;
    let dst = nb + 2;
    while j < len fuel CK_KST {
        if src >= CK_KST || dst >= CK_KST {
            fail(K_LIMIT, 0);
        }
        ck_kst[dst] = ck_kst[src];
        src = src + 1;
        dst = dst + 1;
        j = j + 1;
    }
    ck_ktop = nb + 2 + len;
    return nb;
}

// Run the statement lists ck_kst[kb .. kb + kn] in order on Ctx d.
fn exec_seq(d: u64, kb: u64, kn: u64) -> u64 {
    return exec_seq_d(CK_REC, d, kb, kn);
}

// exec_seq with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn exec_seq_d(dep: u64, d: u64, kb: u64, kn: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if c_dead[d] {
        return 0;
    }
    let k = 0;
    if kb > CK_KST || kn > CK_KST - kb {
        fail(K_LIMIT, 0);
    }
    while k < kn fuel CK_KST {
        let ki = kb + k;
        if ki >= CK_KST {
            fail(K_LIMIT, 0);
        }
        let s = ck_kst[ki];
        let ns = 0;
        while s < MAX_STMTS && ns < MAX_STMTS fuel MAX_STMTS {
            ns = ns + 1;
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            ck_line = s_line[s];
            ck_mstmt = s;
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            let t = sk[s];
            cost_stmt(d, s);
            if fx_on {
                fx_stmt(d, s);
            }
            if ck_op >= MAX_OPS {
                fail(K_LIMIT, 0);
            }
            if op_prd[ck_op] && mark_stmt(d, s) {
                return 1;
            }
            if t == 0 {
                // A rollback op's revert after a write leaves the pre-state
                // (the journal rolls it back): its require only constrains
                // the success path, whose obligations follow.
                if c_eff[d] && op_rollback(ck_op) == 0 {
                    return ck_fail(DK_RAE, NIL, d);
                }
                if ck_completes(d, s) {
                    return 1;
                }
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                if eval_cond(d, s_a[s], s_b[s]) {
                    return 1;
                }
                if c_sfalse[d] {
                    // Always reverts here: a path that ends now.
                    return ck_cost_end(d);
                }
                let i = 0;
                while i < c_ncmp[d] && i < CK_MAX_CMPS fuel CK_MAX_CMPS {
                    if d >= 144 / 8 {
                        fail(K_LIMIT, 0);
                    }
                    if assume_c(d, d, i, c_cop[d * 8 + i]) {
                        return 1;
                    }
                    i = i + 1;
                }
                if c_dead[d] {
                    // The require always reverts here: its reads were made
                    // (the facts' worst path counts them).
                    if fx_on {
                        fx_path_end(d);
                    }
                    return 0;
                }
            } else if t == 1 {
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                if eval(d, s_b[s], d * CK_PER + CK_LO + s_a[s]) {
                    return 1;
                }
            } else if t == 2 {
                if exec_assign(d, s) {
                    return 1;
                }
            } else if t == 4 {
                // A for loop (lang3): its body is checked as an entry of its
                // own (run_case, from any state the invariants admit), so here
                // it changes nothing; one with a require counts as one (no
                // write before it), and one that writes is the op's last
                // statement (parse.tl's for_rules), so the path's end checks
                // the invariants the body then preserves.
                if s_d[s] && c_eff[d] && op_rollback(ck_op) == 0 {
                    return ck_fail(DK_RAE, NIL, d);
                }
            } else {
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                if eval_cond(d, s_a[s], s_b[s]) {
                    return 1;
                }
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                let rest = s_next[s];
                if d >= CK_DEPTHS {
                    fail(K_LIMIT, 0);
                }
                let sf = c_sfalse[d];
                let nc = c_ncmp[d];
                if !sf {
                    if fork(d, s, 1) {
                        return 1;
                    }
                    if mark_if(d + 1, s, nc) {
                        return 1;
                    }
                    let i = 0;
                    while i < nc fuel CK_MAX_CMPS {
                        if d >= 144 / 8 {
                            fail(K_LIMIT, 0);
                        }
                        if assume_c(d + 1, d, i, c_cop[d * 8 + i]) {
                            return 1;
                        }
                        i = i + 1;
                    }
                    let top = ck_ktop;
                    if s >= MAX_STMTS {
                        fail(K_LIMIT, 0);
                    }
                    let nb = ck_join(s_c[s], rest, kb, k + 1, kn);
                    if nb == NIL {
                        return ck_limit(d);
                    }
                    if k >= kn {
                        fail(K_LIMIT, 0);
                    }
                    let r = exec_seq_d(dep - 1, d + 1, nb, 1 + (kn - k));
                    ck_ktop = top;
                    if r {
                        return 1;
                    }
                }
                if !sf && nc >= 2 && nc <= CK_MAX_CMPS && op_pen[ck_op] != 0 {
                    // An op with ensures clauses: the else of A && B && ...
                    // runs as the exact paths !A, A && !B, ..., so a when
                    // condition sees which of them it contradicts.
                    let j = 0;
                    while j < nc fuel CK_MAX_CMPS {
                        if fork(d, s, 0) {
                            return 1;
                        }
                        let i = 0;
                        while i < j fuel CK_MAX_CMPS {
                            if d >= 144 / 8 {
                                fail(K_LIMIT, 0);
                            }
                            if assume_c(d + 1, d, i, c_cop[d * 8 + i]) {
                                return 1;
                            }
                            i = i + 1;
                        }
                        if d >= 144 / 8 || j >= 8 {
                            fail(K_LIMIT, 0);
                        }
                        if assume_c(d + 1, d, j, negate(c_cop[d * 8 + j])) {
                            return 1;
                        }
                        if mark_if(d + 1, s, j + 1) {
                            return 1;
                        }
                        let top = ck_ktop;
                        if s >= MAX_STMTS {
                            fail(K_LIMIT, 0);
                        }
                        let nb = ck_join(s_d[s], rest, kb, k + 1, kn);
                        if nb == NIL {
                            return ck_limit(d);
                        }
                        if k >= kn {
                            fail(K_LIMIT, 0);
                        }
                        let r = exec_seq_d(dep - 1, d + 1, nb, 1 + (kn - k));
                        ck_ktop = top;
                        if r {
                            return 1;
                        }
                        j = j + 1;
                    }
                } else if sf || nc != 0 {
                    if fork(d, s, 0) {
                        return 1;
                    }
                    if nc != 0 && mark_if(d + 1, s, 1) {
                        return 1;
                    }
                    if !sf && nc == 1 {
                        if d >= 144 / 8 {
                            fail(K_LIMIT, 0);
                        }
                        if assume_c(d + 1, d, 0, negate(c_cop[d * 8])) {
                            return 1;
                        }
                    }
                    let top = ck_ktop;
                    if s >= MAX_STMTS {
                        fail(K_LIMIT, 0);
                    }
                    let nb = ck_join(s_d[s], rest, kb, k + 1, kn);
                    if nb == NIL {
                        return ck_limit(d);
                    }
                    if k >= kn {
                        fail(K_LIMIT, 0);
                    }
                    let r = exec_seq_d(dep - 1, d + 1, nb, 1 + (kn - k));
                    ck_ktop = top;
                    if r {
                        return 1;
                    }
                }
                return 0;
            }
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            let nx = s_next[s];
            if nx <= s {
                fail(K_LIMIT, 0);
            }
            s = nx;
        }
        k = k + 1;
    }
    st_paths = ck_inc(st_paths);
    if ck_cost_end(d) {
        return 1;
    }
    if ck_invariants(d) {
        return 1;
    }
    if ck_ensures(d) {
        return 1;
    }
    return ck_modifies(d);
}

// ---- properties (docs/PROPERTIES.md) ----

// 1 if Ctx d's facts imply a == b for one of its disequalities a != b.
@total fn ck_ne_broken(d: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let i = 0;
    while i < c_nne[d] && i < CK_MAX_NE fuel CK_MAX_NE {
        let a = d * CK_PER + CK_NE + 2 * i;
        if proves_eq(d, a, a + 1) {
            return 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < c_nnn[d] && i < CK_MAX_NN fuel CK_MAX_NN {
        let a = d * CK_PER + CK_NN + 2 * i;
        if proves_eq(d, a, a + 1) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// 1 if Ctx d's facts contradict each other.
@total fn ck_infeasible(d: u64) -> u64 {
    st_obl = ck_inc(st_obl);
    let n = ck_rows(d);
    let res = infeasible(n);
    ck_prover_lim();
    return res;
}

// Assume a when condition (atoms a .. + n, pre-state reads) on Ctx d:
// 0 when the path admits it, 2 when the path contradicts it (nothing is
// owed), 1 on a limit. The caller restores the facts.
fn assume_when(d: u64, a: u64, n: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    // one atom at a time (a conjunction): any number of comparisons
    let k = a;
    let ke = ck_add(a, n);
    while k < ke && k < MAX_ATOMS fuel MAX_ATOMS {
        if eval_cond(d, k, 1) {
            return 1;
        }
        if c_sfalse[d] {
            return 2;
        }
        let i = 0;
        while i < c_ncmp[d] && i < CK_MAX_CMPS fuel CK_MAX_CMPS {
            if d >= 144 / 8 {
                fail(K_LIMIT, 0);
            }
            ck_asm = 1;
            let ar = assume_c(d, d, i, c_cop[d * 8 + i]);
            ck_asm = 0;
            if ar {
                return 1;
            }
            i = i + 1;
        }
        if c_dead[d] {
            return 2;
        }
        k = k + 1;
    }
    if ck_infeasible(d) || ck_ne_broken(d) {
        return 2;
    }
    return 0;
}

// Every ensures clause of the op on the post-state of Ctx d (a path that
// completes): its goals, under its when condition read in the pre-state.
// Each goal is proven with the ones before it assumed (as a guard's).
fn ck_ensures(d: u64) -> u64 {
    return ck_clauses(d, 0, NIL);
}

// Every 'completes [when P]' clause of the op at require s of Ctx d: on a
// path where P held in the pre-state the require's condition holds, so the
// op does not revert there.
fn ck_completes(d: u64, s: u64) -> u64 {
    return ck_clauses(d, 1, s);
}

// The op's ensures clauses (cmp 0: their goals, on the post-state of a path
// that completes; a reverts clause there fails unless the path contradicts
// its when) or completes clauses (cmp 1: require s's condition, at that
// require), each under its when condition read in the pre-state; each goal
// is proven with the ones before it assumed (as a guard's).
fn ck_clauses(d: u64, cmp: u64, s: u64) -> u64 {
    if ck_op >= MAX_OPS || d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let c0 = op_pe0[ck_op];
    let cn = op_pen[ck_op];
    let j = 0;
    while j < cn && j < MAX_ENS fuel MAX_ENS {
        let c = c0 + j;
        if c >= MAX_ENS {
            fail(K_LIMIT, 0);
        }
        let pk = prp_cmp[c];
        if pk == cmp || (cmp == 0 && pk == 2) {
            let n0 = c_nfacts[d];
            let nne = c_nne[d];
            let nnn = c_nnn[d];
            let dead = c_dead[d];
            let skip = 0;
            if prp_wn[c] != 0 {
                // a when condition this path contradicts: nothing owed
                skip = assume_when(d, prp_wa[c], prp_wn[c]);
                if skip == 1 {
                    return 1;
                }
            }
            if !skip {
                let ga = prp_ea[c];
                let gn = prp_en[c];
                let kind = DK_ENSURES;
                let line = prp_line[c];
                if cmp {
                    if s >= MAX_STMTS {
                        fail(K_LIMIT, 0);
                    }
                    ga = s_a[s];
                    gn = s_b[s];
                    kind = DK_COMPLETES;
                    line = s_line[s];
                }
                if pk == 2 {
                    // reverts when P: this path completes although P held
                    ck_line = line;
                    return ck_fail(DK_COMPLETES, c, d);
                }
                if eval_cond(d, ga, gn) {
                    return 1;
                }
                let holds = !c_sfalse[d];
                let i = 0;
                while i < c_ncmp[d] && i < CK_MAX_CMPS && holds fuel CK_MAX_CMPS {
                    let l = d * CK_PER + CK_CM + 2 * i;
                    if d >= 144 / 8 {
                        fail(K_LIMIT, 0);
                    }
                    let h = implied(d, c_cop[d * 8 + i], l, l + 1);
                    if h == 2 {
                        return 1;
                    }
                    holds = h;
                    i = i + 1;
                }
                if !holds {
                    ck_line = line;
                    return ck_fail(kind, c, d);
                }
            }
            ck_restore(d, n0, nne, nnn, dead);
        }
        j = j + 1;
    }
    return 0;
}

// 1 if the op's modifies clause lists entry b of Ctx d (a cell of state
// st at key representatives r0, r1, or a scalar when r0 is NIL).
@total fn mod_listed(st: u64, r0: u64, r1: u64) -> u64 {
    if ck_op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let m0 = op_pm0[ck_op];
    let mn = op_pmn[ck_op];
    let j = 0;
    while j < mn && j < MAX_MODS fuel MAX_MODS {
        let m = m0 + j;
        if m >= MAX_MODS {
            fail(K_LIMIT, 0);
        }
        if prp_mst[m] == st {
            if prp_mk0[m] == NIL || r0 == NIL {
                return 1;
            }
            if key_rep(prp_mk0[m]) == r0 && key_rep(prp_mk1[m]) == r1 {
                return 1;
            }
        }
        j = j + 1;
    }
    return 0;
}

// 1 when Lin a equals pre-state atom at on every state Ctx d's facts admit.
@total fn ck_unchanged(d: u64, a: u64, at: u64) -> u64 {
    let t = ck_push();
    let x = ck_push();
    let y = ck_push();
    let res = 1;
    l_var(t, at);
    if l_sub(x, a, t) {
        res = 2;
    } else if l_sub(y, t, a) {
        res = 2;
    } else if !prove(d, x) {
        res = 0;
    } else if !prove(d, y) {
        res = 0;
    }
    ck_pop();
    ck_pop();
    ck_pop();
    return res;
}

// The op's modifies clause on Ctx d: every scalar and cell it does not
// list keeps its pre-state value.
fn ck_modifies(d: u64) -> u64 {
    if ck_op >= MAX_OPS || d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if op_pmn[ck_op] == NIL {
        return 0;
    }
    ck_line = op_line[ck_op];
    let s = 0;
    while s < n_states && s < MAX_STATES fuel MAX_STATES {
        if st_kind[s] == 0 && ((c_wr[d] >> s) & 1) != 0 && !mod_listed(s, NIL, NIL) {
            let u = ck_unchanged(d, ck_sc(d, s), ck_satom(d, s));
            if u == 2 {
                return ck_limit(d);
            }
            if u == 0 {
                return ck_fail(DK_MODIFIES, s, d);
            }
        }
        s = s + 1;
    }
    let i = 0;
    while i < c_nent[d] && i < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        let b = d * CK_MAX_ENTRIES + i;
        if b >= 576 {
            fail(K_LIMIT, 0);
        }
        let st = c_est[b];
        if st < MAX_STATES && ((c_wr[d] >> st) & 1) != 0 && !mod_listed(st, c_ek0[b], c_ek1[b]) {
            let u = ck_unchanged(d, d * CK_PER + CK_EN + i, c_eat[b]);
            if u == 2 {
                return ck_limit(d);
            }
            if u == 0 {
                return ck_fail(DK_MODIFIES, st, d);
            }
        }
        i = i + 1;
    }
    return 0;
}

fn ck_invariants(d: u64) -> u64 {
    if ck_op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    ck_line = op_line[ck_op];
    let i = 0;
    while i < n_invs fuel MAX_INVS {
        if inv_kind[i] == 0 {
            let k = inv_a[i];
            while k < ck_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
                if ak[k] == 0 {
                    if check_scalar_atom(d, i, k) {
                        return 1;
                    }
                }
                k = k + 1;
            }
        } else if inv_kind[i] == 1 {
            if check_conserve(d, i) {
                return 1;
            }
        } else if inv_kind[i] == 2 || inv_kind[i] == 4 {
            if check_keyed(d, i) {
                return 1;
            }
        } else if inv_kind[i] == 3 {
            let n0 = c_nfacts[d];
            let nne = c_nne[d];
            let nnn = c_nnn[d];
            let dead = c_dead[d];
            let w = 0;
            if inv_wn[i] != 0 {
                w = assume_when(d, inv_wa[i], inv_wn[i]);
                if w == 1 {
                    return 1;
                }
            }
            let k = inv_a[i];
            while w == 0 && k < ck_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
                if ak[k] == 0 {
                    if check_scalar_atom(d, i, k) {
                        return 1;
                    }
                }
                k = k + 1;
            }
            ck_restore(d, n0, nne, nnn, dead);
        }
        i = i + 1;
    }
    return 0;
}

// One comparison of a scalar invariant on the post-state of Ctx d.
fn check_scalar_atom(d: u64, inv: u64, k: u64) -> u64 {
    let l = ck_push();
    let r = ck_push();
    let rl = ck_push();
    let lr = ck_push();
    let res = 0;
    if k >= MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    if eval_pure(d, a_y[k], l) {
        res = 1;
    } else if eval_pure(d, a_z[k], r) {
        res = 1;
    } else if l_sub(rl, r, l) {
        res = ck_limit(NIL);
    } else if l_sub(lr, l, r) {
        res = ck_limit(NIL);
    } else {
        // The goals assume_cmp would add to an empty Ctx, in order.
        if k >= MAX_ATOMS {
            fail(K_LIMIT, 0);
        }
        let op = a_x[k];
        let g1 = NIL;
        let g2 = NIL;
        if op == 0 {
            g1 = rl;
        } else if op == 1 {
            if l_dec(rl, rl) {
                res = ck_limit(NIL);
            }
            g1 = rl;
        } else if op == 2 {
            g1 = lr;
        } else if op == 3 {
            if l_dec(lr, lr) {
                res = ck_limit(NIL);
            }
            g1 = lr;
        } else if op == 4 {
            g1 = rl;
            g2 = lr;
        }
        if !res && g1 != NIL {
            if !prove(d, g1) {
                res = ck_fail(DK_INVARIANT, inv, d);
            } else if g2 != NIL {
                if !prove(d, g2) {
                    res = ck_fail(DK_INVARIANT, inv, d);
                }
            }
        }
    }
    ck_pop();
    ck_pop();
    ck_pop();
    ck_pop();
    return res;
}

fn check_conserve(d: u64, inv: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let dmap = ck_push();
    let dd = ck_push();
    let t = ck_push();
    let dsc = ck_push();
    let res = 0;
    l_zero(dmap);
    let e = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    while e < c_nent[d] && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        let b = d * CK_MAX_ENTRIES + e;
        if b >= 576 || inv >= MAX_INVS {
            fail(K_LIMIT, 0);
        }
        if c_est[b] == inv_a[inv] && !res {
            if b >= 576 {
                fail(K_LIMIT, 0);
            }
            l_var(t, c_eat[b]);
            if l_sub(dd, d * CK_PER + CK_EN + e, t) {
                res = ck_limit(d);
            } else if l_add(dmap, dmap, dd) {
                res = ck_limit(d);
            }
        }
        e = e + 1;
    }
    if !res {
        let s = inv_b[inv];
        if d >= 576 / 32 {
            fail(K_LIMIT, 0);
        }
        if d >= 576 / 32 {
            fail(K_LIMIT, 0);
        }
        if s >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        l_var(t, c_satom[d * MAX_STATES + s]);
        if l_sub(dsc, d * CK_PER + CK_SC + s, t) {
            res = ck_limit(d);
        } else if l_sub(dd, dmap, dsc) {
            res = ck_limit(d);
        } else {
            let zero = 0;
            if l_is_constant(dd) {
                zero = v_is_zero(dd * CK_LS);
            }
            if !zero {
                let up = prove(d, dd);
                if l_negate(t, dd) {
                    res = ck_limit(d);
                } else {
                    let down = prove(d, t);
                    if !(up && down) {
                        ck_ml1 = dmap;
                        ck_ml2 = dsc;
                        res = ck_fail(DK_CONSERVATION, inv, d);
                    }
                }
            }
        }
    }
    ck_pop();
    ck_pop();
    ck_pop();
    ck_pop();
    return res;
}

// ---- keyed invariants (lang2 d) ----
//
// invariant NAME[v: ty]: cond holds for every v. After a path, each
// instance whose cells may have changed is assumed on the pre-state and
// proved on the post-state: one per key representative of a written entry
// of a map the invariant reads, and one generic instance at a key distinct
// from all of those (fresh, unchanged cells and keyed sums) when the
// invariant reads scalars, sum(m) or constant-keyed cells. Keyed sums
// sum(m[r]) are a fresh pre-state atom plus the changes of the entries of m
// whose first key is r; the alias case decides key equality.

const CK_GEN = 3000;

// 1 if instance (inv, r) is already assumed on Ctx d, else mark it (0);
// 2 when the table is full (then it is assumed again, harmlessly).
@total fn kinst_mark(d: u64, inv: u64, r: u64) -> u64 {
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let i = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    while i < c_kin[d] && i < 32 fuel 32 {
        if d >= 576 / 32 {
            fail(K_LIMIT, 0);
        }
        if c_kii[d * 32 + i] == inv && c_kir[d * 32 + i] == r {
            return 1;
        }
        i = i + 1;
    }
    if c_kin[d] >= 32 {
        return 2;
    }
    if d >= 576 / 32 {
        fail(K_LIMIT, 0);
    }
    if d >= 576 / 32 {
        fail(K_LIMIT, 0);
    }
    let kin = c_kin[d];
    if kin >= 32 {
        return 2;
    }
    c_kii[d * 32 + kin] = inv;
    if d >= 576 / 32 {
        fail(K_LIMIT, 0);
    }
    c_kir[d * 32 + kin] = r;
    c_kin[d] = kin + 1;


    return 0;
}

// Assume keyed invariant inv's instance at r on the pre-state of Ctx d.
fn kinst_assume(d: u64, inv: u64, r: u64) -> u64 {
    return kinst_assume_d(CK_REC, d, inv, r);
}

// kinst_assume with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn kinst_assume_d(dep: u64, d: u64, inv: u64, r: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if kinst_mark(d, inv, r) == 1 {
        return 0;
    }
    if inv >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    let k = inv_a[inv];
    while k < ck_inv_end(inv) && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 0 {
            let l = ck_push();
            let rr = ck_push();
            let res = 0;
            if eval_kinst_d(dep - 1, d, a_y[k], r, 0, l) {
                res = 1;
            } else if eval_kinst_d(dep - 1, d, a_z[k], r, 0, rr) {
                res = 1;
            } else {
                res = assume_cmp(d, a_x[k], l, rr);
            }
            ck_pop();
            ck_pop();
            if res {
                return 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// A new entry of map st at reps r0, r1: assume every keyed invariant that
// reads st at each of the entry's keys of its bound variable's type.
fn kinst_on_entry(d: u64, st: u64, r0: u64, r1: u64) -> u64 {
    return kinst_on_entry_d(CK_REC, d, st, r0, r1);
}

// kinst_on_entry with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn kinst_on_entry_d(dep: u64, d: u64, st: u64, r0: u64, r1: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let i = 0;
    while i < n_invs fuel MAX_INVS {
        if inv_kind[i] == 2 && !kinv_simple(i, st) {
            let rd = 0;
            let k = inv_a[i];
            while k < ck_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
                if ak[k] == 0 && (kinst_reads(a_y[k], st) || kinst_reads(a_z[k], st)) {
                    rd = 1;
                }
                k = k + 1;
            }
            let pm = kinv_pos(i, st);
            if rd {
                if (pm & 1) && r0 < CK_NTERMS && rep_ty(r0) == inv_vty[i] {
                    if kinst_assume_d(dep - 1, d, i, r0) {
                        return 1;
                    }
                }
                if (pm & 2) && r1 != NO_KEY && r1 < CK_NTERMS && r1 != r0 && rep_ty(r1) == inv_vty[i] {
                    if kinst_assume_d(dep - 1, d, i, r1) {
                        return 1;
                    }
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// The representative of an invariant's KeyRef k at instance r.
fn kref_rep(d: u64, st: u64, k: u64, r: u64) -> u64 {
    if d >= CK_DEPTHS || st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if k == NO_KEY {
        return NO_KEY;
    }
    if k == KEY_BOUND {
        return r;
    }
    if k == KEY_BOUND2 {
        return ck_kr2;
    }
    let i = 0;
    if ck_op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    while i < op_nt[ck_op] && i < MAX_TERMS fuel MAX_TERMS {
        if ck_op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        if ck_tm_k_at(ck_op, i) == k {
            return ck_rep[MAX_PARAMS + i];
        }
        i = i + 1;
    }
    // A constant the op never names: sound only when the map is unchanged
    // (it may equal one of the op's keys).
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if (c_wr[d] >> st) & 1 {
        ck_mwhat = 3;
        ck_limit(d);
        return NIL;
    }
    if k > U64_MAX - 1000 {
        fail(K_LIMIT, 0);
    }
    return 1000 + k;
}

// An invariant expression at instance r on Ctx d: the pre-state value
// (post 0) or the post-state value (post 1) into dst.
fn eval_kinst(d: u64, id: u64, r: u64, post: u64, dst: u64) -> u64 {
    return eval_kinst_d(CK_REC, d, id, r, post, dst);
}

// eval_kinst with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn eval_kinst_d(dep: u64, d: u64, id: u64, r: u64, post: u64, dst: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek_base(id);
    if k != ek[id] { // old(e) in a keyed step invariant: the pre-state
        post = 0;
    }
    if k == 0 {
        l_lit(dst, id);
        return 0;
    }
    if k == 3 {
        if post {
            l_copy(dst, ck_sc(d, e_a[id]));
        } else {
            if d >= 576 / 32 || id >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            if d >= 576 / 32 || id >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            l_var(dst, ck_satom(d, e_a[id]));
        }
        return 0;
    }
    if k == 7 {
        if post {
            return sum_now(d, e_a[id], dst);
        }
        if d >= 576 / 32 || id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        if d >= 576 / 32 || id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        l_var(dst, ck_sumat(d, e_a[id]));
        return 0;
    }
    if k == 4 {
        let st = e_a[id];
        let r0 = kref_rep(d, st, e_b[id], r);
        let r1 = kref_rep(d, st, e_c[id], r);
        if r0 == NIL || r1 == NIL {
            return 1;
        }
        if entry_r_d(dep - 1, d, st, r0, r1) {
            return 1;
        }
        let b = d * CK_MAX_ENTRIES + ck_out;
        if post {
            l_copy(dst, d * CK_PER + CK_EN + ck_out);
        } else {
            if b >= 576 {
                fail(K_LIMIT, 0);
            }
            l_var(dst, c_eat[b]);
        }
        return 0;
    }
    if k == 8 {
        let st = e_a[id];
        let rr = kref_rep(d, st, e_b[id], r);
        if rr == NIL {
            return 1;
        }
        let a = NIL;
        let i = 0;
        if d >= CK_DEPTHS {
            fail(K_LIMIT, 0);
        }
        while i < c_ksn[d] && i < 16 fuel 16 {
            if d >= 288 / 16 {
                fail(K_LIMIT, 0);
            }
            if c_kss[d * 16 + i] == st && c_ksr[d * 16 + i] == rr {
                a = c_ksa[d * 16 + i];
            }
            i = i + 1;
        }
        if a == NIL {
            if c_ksn[d] >= 16 {
                ck_mwhat = 1;
                return ck_limit(d);
            }
            if new_atom(d, 3, st) {
                return 1;
            }
            a = ck_out;
            let n = c_ksn[d];
            if d >= 288 / 16 {
                fail(K_LIMIT, 0);
            }
            if d >= 288 / 16 {
                fail(K_LIMIT, 0);
            }
            if n >= 16 {
                fail(K_LIMIT, 0);
            }
            c_kss[d * 16 + n] = st;
            if d >= 288 / 16 {
                fail(K_LIMIT, 0);
            }
            if n >= 16 {
                fail(K_LIMIT, 0);
            }
            c_ksr[d * 16 + n] = rr;
            if d >= 288 / 16 {
                fail(K_LIMIT, 0);
            }
            if n >= 16 {
                fail(K_LIMIT, 0);
            }
            c_ksa[d * 16 + n] = a;
            c_ksn[d] = n + 1;
        }
        l_var(dst, a);
        if !post {
            return 0;
        }
        let t = ck_push();
        let dd = ck_push();
        let res = 0;
        let e = 0;
        while e < c_nent[d] && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
            let b = d * CK_MAX_ENTRIES + e;
            if c_est[b] == st && c_ek0[b] == rr && !res {
                l_var(t, c_eat[b]);
                if l_sub(dd, d * CK_PER + CK_EN + e, t) {
                    res = ck_limit(d);
                } else if l_add(dst, dst, dd) {
                    res = ck_limit(d);
                }
            }
            e = e + 1;
        }
        ck_pop();
        ck_pop();
        return res;
    }
    if k == 9 || k == 10 {
        let m = ck_push();
        let res9 = eval_kinst_d(dep - 1, d, e_a[id], r, post, m);
        if !res9 {
            if k == 9 {
                if id >= MAX_EXPRS {
                    fail(K_LIMIT, 0);
                }
                if l_scale(dst, m, ck_elimb(id)) {
                    res9 = ck_limit(d);
                }
            } else {
                if id >= MAX_EXPRS {
                    fail(K_LIMIT, 0);
                }
                if id >= MAX_EXPRS {
                    fail(K_LIMIT, 0);
                }
                res9 = quotient(d, m, ck_elimb(id), id, dst);
            }
        }
        ck_pop();
        return res9;
    }
    if k == 5 || k == 6 {
        let l = ck_push();
        let rr2 = ck_push();
        let res = 0;
        if eval_kinst_d(dep - 1, d, e_a[id], r, post, l) {
            res = 1;
        } else if eval_kinst_d(dep - 1, d, e_b[id], r, post, rr2) {
            res = 1;
        } else if k == 5 {
            if l_add(dst, l, rr2) {
                res = ck_limit(d);
            }
        } else if l_sub(dst, l, rr2) {
            res = ck_limit(d);
        }
        ck_pop();
        ck_pop();
        return res;
    }
    ck_hit(CK_LIM_KIND);
    return ck_limit(d);
}

// 1 if expression id reads anything not keyed by the bound variable
// (a scalar, sum(m), a constant-keyed cell or keyed sum).
// Expression id's kind, old(x) and old(m[k]) (13, 14) as x and m[k].
@total fn ek_base(id: u64) -> u64 {
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 13 {
        return 3;
    }
    if k == 14 {
        return 4;
    }
    return k;
}

fn kinst_global(id: u64) -> u64 {
    return kinst_global_d(CK_REC, id);
}

// kinst_global with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn kinst_global_d(dep: u64, id: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek_base(id);
    if k == 3 || k == 7 {
        return 1;
    }
    if k == 4 {
        return e_b[id] != KEY_BOUND && e_c[id] != KEY_BOUND && e_c[id] != KEY_BOUND2;
    }
    if k == 8 {
        return e_b[id] != KEY_BOUND;
    }
    if k == 9 || k == 10 {
        return kinst_global_d(dep - 1, e_a[id]);
    }
    if k == 5 || k == 6 {
        return kinst_global_d(dep - 1, e_a[id]) || kinst_global_d(dep - 1, e_b[id]);
    }
    return 0;
}

// 1 if expression id reads map state st (a cell or a keyed sum).
fn kinst_reads(id: u64, st: u64) -> u64 {
    return kinst_reads_d(CK_REC, id, st);
}

// kinst_reads with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn kinst_reads_d(dep: u64, id: u64, st: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek_base(id);
    if k == 4 || k == 8 || k == 7 {
        return e_a[id] == st;
    }
    if k == 9 || k == 10 {
        return kinst_reads_d(dep - 1, e_a[id], st);
    }
    if k == 5 || k == 6 {
        return kinst_reads_d(dep - 1, e_a[id], st) || kinst_reads_d(dep - 1, e_b[id], st);
    }
    return 0;
}

// Check keyed invariant inv's instance at r on Ctx d: assume it on the
// pre-state, prove it on the post-state.
fn check_kinst(d: u64, inv: u64, r: u64) -> u64 {
    if inv >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    // A step invariant (kind 4) is not a fact about the pre-state.
    let step = inv_kind[inv] == 4;
    if !step && kinv_eqs(inv) {
        return check_kinst_delta(d, inv, r);
    }
    if !step && kinst_assume(d, inv, r) {
        return 1;
    }
    if step {
        return check_kstep(d, inv, r);
    }
    let k = inv_a[inv];
    while k < ck_inv_end(inv) && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 0 {
            let l = ck_push();
            let rr = ck_push();
            let res = 0;
            if eval_kinst(d, a_y[k], r, 1, l) {
                res = 1;
            } else if eval_kinst(d, a_z[k], r, 1, rr) {
                res = 1;
            } else {
                res = prove_inv_cmp(d, inv, a_x[k], l, rr);
            }
            ck_pop();
            ck_pop();
            if res {
                return 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// A keyed step invariant's instance at r on Ctx d: under its when
// condition (pre-state), its atoms on the post-state, old() the pre-state.
fn check_kstep(d: u64, inv: u64, r: u64) -> u64 {
    if inv >= MAX_INVS || d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let n0 = c_nfacts[d];
    let nne = c_nne[d];
    let nnn = c_nnn[d];
    let dead = c_dead[d];
    if kstep_atoms(d, inv, r, inv_wa[inv], ck_add(inv_wa[inv], inv_wn[inv]), 0) {
        return 1;
    }
    if inv_wn[inv] == 0 || !(c_dead[d] || ck_infeasible(d) || ck_ne_broken(d)) {
        if kstep_atoms(d, inv, r, inv_a[inv], ck_inv_end(inv), 1) {
            return 1;
        }
    }
    return ck_restore(d, n0, nne, nnn, dead);
}

// A keyed step invariant's atoms a .. ke at instance r on Ctx d: assumed
// (post 0, the when condition, pre-state) or proven (post 1, the goals).
fn kstep_atoms(d: u64, inv: u64, r: u64, a: u64, ke: u64, post: u64) -> u64 {
    let k = a;
    while k < ke && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 0 {
            let l = ck_push();
            let rr = ck_push();
            let res = 1;
            if !eval_kinst(d, a_y[k], r, post, l) && !eval_kinst(d, a_z[k], r, post, rr) {
                if post {
                    res = prove_inv_cmp(d, inv, a_x[k], l, rr);
                } else {
                    ck_asm = 1;
                    res = assume_cmp(d, a_x[k], l, rr);
                    ck_asm = 0;
                }
            }
            ck_pop();
            ck_pop();
            if res {
                return 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// Restore Ctx d's facts to what a property check found (n0 facts, the
// disequality counts and the dead flag).
@total fn ck_restore(d: u64, n0: u64, nne: u64, nnn: u64, dead: u64) -> u64 {
    if d >= CK_DEPTHS || nne > CK_MAX_NE || nnn > CK_MAX_NN {
        fail(K_LIMIT, 0);
    }
    // keep the facts past n0 that define atoms and entries read since
    let n = c_nfacts[d];
    let w = n0;
    let i = n0;
    while i < n && i < CK_MAX_FACTS fuel CK_MAX_FACTS {
        if w >= CK_MAX_FACTS {
            fail(K_LIMIT, 0);
        }
        if c_fas[d * CK_MAX_FACTS + i] == 0 {
            if w != i {
                l_copy(fact(d, w), fact(d, i));
                c_fas[d * CK_MAX_FACTS + w] = 0;
            }
            w = w + 1;
        }
        i = i + 1;
    }
    if w < n {
        c_nfacts[d] = w;
    }
    c_nne[d] = nne;
    c_nnn[d] = nnn;
    c_dead[d] = dead;
    return 0;
}

// Key positions the bound variable indexes in map st's cells and keyed
// sums of expression id: bit 0 the first key, bit 1 the second.
fn kpos(id: u64, st: u64) -> u64 {
    return kpos_d(CK_REC, id, st);
}

// kpos with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn kpos_d(dep: u64, id: u64, st: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek_base(id);
    if k == 4 && e_a[id] == st {
        let m = 0;
        if e_b[id] == KEY_BOUND {
            m = 1;
        }
        if e_c[id] == KEY_BOUND {
            m = m | 2;
        }
        return m;
    }
    if k == 8 && e_a[id] == st && e_b[id] == KEY_BOUND {
        return 1;
    }
    if k == 9 || k == 10 {
        return kpos_d(dep - 1, e_a[id], st);
    }
    if k == 5 || k == 6 {
        return kpos_d(dep - 1, e_a[id], st) | kpos_d(dep - 1, e_b[id], st);
    }
    return 0;
}

fn kinv_pos(inv: u64, st: u64) -> u64 {
    let m = 0;
    let k = inv_a[inv];
    while k < ck_inv_end(inv) && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 0 {
            m = m | kpos(a_y[k], st) | kpos(a_z[k], st);
        }
        k = k + 1;
    }
    return m;
}

// 1 if expression id has a Div.
fn kdiv(id: u64) -> u64 {
    return kdiv_d(CK_REC, id);
}

// kdiv with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn kdiv_d(dep: u64, id: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 10 {
        return 1;
    }
    if k == 9 {
        return kdiv_d(dep - 1, e_a[id]);
    }
    if k == 5 || k == 6 {
        return kdiv_d(dep - 1, e_a[id]) || kdiv_d(dep - 1, e_b[id]);
    }
    return 0;
}

// 1 if every comparison of keyed invariant inv is an == without Div: its
// instances are checked in delta form.
fn kinv_eqs(inv: u64) -> u64 {
    let k = inv_a[inv];
    while k < ck_inv_end(inv) && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] != 0 || a_x[k] != 4 || kdiv(a_y[k]) || kdiv(a_z[k]) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// The change (post minus pre) of an invariant expression at instance r on
// Ctx d into dst, creating no atoms: an untouched cell or keyed sum
// changes by 0.
fn eval_kdelta(d: u64, id: u64, r: u64, dst: u64) -> u64 {
    return eval_kdelta_d(CK_REC, d, id, r, dst);
}

// eval_kdelta with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn eval_kdelta_d(dep: u64, d: u64, id: u64, r: u64, dst: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    l_zero(dst);
    if k == 0 {
        return 0;
    }
    let t = ck_push();
    let dd = ck_push();
    let res = 0;
    if k == 3 {
        if d >= 576 / 32 || id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        if d >= 576 / 32 || id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        l_var(t, ck_satom(d, e_a[id]));
        if l_sub(dst, ck_sc(d, e_a[id]), t) {
            res = ck_limit(d);
        }
    } else if k == 7 {
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        if sum_now(d, e_a[id], dd) {
            res = 1;
        } else {
            if d >= 576 / 32 || id >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            if d >= 576 / 32 || id >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            l_var(t, ck_sumat(d, e_a[id]));
            if l_sub(dst, dd, t) {
                res = ck_limit(d);
            }
        }
    } else if k == 4 || k == 8 {
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        let st = e_a[id];
        let r0 = kref_rep(d, st, e_b[id], r);
        let r1 = NO_KEY;
        if k == 4 {
            r1 = kref_rep(d, st, e_c[id], r);
        }
        if r0 == NIL || r1 == NIL {
            res = 1;
        } else {
            let e = 0;
            if d >= CK_DEPTHS {
                fail(K_LIMIT, 0);
            }
            while e < c_nent[d] && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
                let b = d * CK_MAX_ENTRIES + e;
                if b >= 576 {
                    fail(K_LIMIT, 0);
                }
                if c_est[b] == st && c_ek0[b] == r0 && (k == 8 || c_ek1[b] == r1) && !res {
                    l_var(t, c_eat[b]);
                    if l_sub(dd, d * CK_PER + CK_EN + e, t) {
                        res = ck_limit(d);
                    } else if l_add(dst, dst, dd) {
                        res = ck_limit(d);
                    }
                }
                e = e + 1;
            }
        }
    } else if k == 9 {
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        if eval_kdelta_d(dep - 1, d, e_a[id], r, t) {
            res = 1;
        } else if l_scale(dst, t, ck_elimb(id)) {
            res = ck_limit(d);
        }
    } else if k == 5 || k == 6 {
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        if eval_kdelta_d(dep - 1, d, e_a[id], r, t) {
            res = 1;
        } else if eval_kdelta_d(dep - 1, d, e_b[id], r, dd) {
            res = 1;
        } else if k == 5 {
            if l_add(dst, t, dd) {
                res = ck_limit(d);
            }
        } else if l_sub(dst, t, dd) {
            res = ck_limit(d);
        }
    } else {
        ck_hit(CK_LIM_KIND);
        res = ck_limit(d);
    }
    ck_pop();
    ck_pop();
    return res;
}

// An instance of an all-== keyed invariant: it held before (assumed), so it
// holds after iff each comparison's two sides change by the same amount.
fn check_kinst_delta(d: u64, inv: u64, r: u64) -> u64 {
    let k = inv_a[inv];
    while k < ck_inv_end(inv) && k < MAX_ATOMS fuel MAX_ATOMS {
        let l = ck_push();
        let rr = ck_push();
        let res = 0;
        if eval_kdelta(d, a_y[k], r, l) {
            res = 1;
        } else if eval_kdelta(d, a_z[k], r, rr) {
            res = 1;
        } else {
            res = prove_inv_cmp(d, inv, 4, l, rr);
        }
        ck_pop();
        ck_pop();
        if res {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// Prove l op r on Ctx d for invariant inv, else an invariant diagnostic.
fn prove_inv_cmp(d: u64, inv: u64, op: u64, l: u64, r: u64) -> u64 {
    let rl = ck_push();
    let lr = ck_push();
    let res = 0;
    if l_sub(rl, r, l) {
        res = ck_limit(d);
    } else if l_sub(lr, l, r) {
        res = ck_limit(d);
    } else {
        let g1 = NIL;
        let g2 = NIL;
        if op == 0 {
            g1 = rl;
        } else if op == 1 {
            if l_dec(rl, rl) {
                res = ck_limit(d);
            }
            g1 = rl;
        } else if op == 2 {
            g1 = lr;
        } else if op == 3 {
            if l_dec(lr, lr) {
                res = ck_limit(d);
            }
            g1 = lr;
        } else if op == 4 {
            g1 = rl;
            g2 = lr;
        }
        if !res && g1 != NIL {
            if !prove(d, g1) {
                res = ck_fail(DK_INVARIANT, inv, d);
            } else if g2 != NIL && !prove(d, g2) {
                res = ck_fail(DK_INVARIANT, inv, d);
            }
        }
    }
    ck_pop();
    ck_pop();
    return res;
}

var ck_kreps: [u64; 64];

fn check_keyed(d: u64, inv: u64) -> u64 {
    if inv >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    if inv_two[inv] {
        return check_keyed2(d, inv);
    }
    // Instances: key reps (of the bound variable's type) of written
    // entries of the maps the invariant reads.
    let n = 0;
    let glob = 0;
    let reads_written = 0;
    let k = inv_a[inv];
    while k < ck_inv_end(inv) && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 0 {
            if kinst_global(a_y[k]) || kinst_global(a_z[k]) {
                glob = 1;
            }
        }
        k = k + 1;
    }
    let e = 0;
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let ne = c_nent[d];
    while e < ne && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        let b = d * CK_MAX_ENTRIES + e;
        if b >= 576 {
            fail(K_LIMIT, 0);
        }
        let st = c_est[b];
        let rd = 0;
        k = inv_a[inv];
        while k < ck_inv_end(inv) && k < MAX_ATOMS fuel MAX_ATOMS {
            if ak[k] == 0 && (kinst_reads(a_y[k], st) || kinst_reads(a_z[k], st)) {
                rd = 1;
            }
            k = k + 1;
        }
        if rd {
            // Changed: the post value is not its pre-state atom.
            let t = ck_push();
            l_var(t, c_eat[b]);
            let changed = 1;
            if !l_sub(t, d * CK_PER + CK_EN + e, t) {
                if l_is_constant(t) && v_is_zero(t * CK_LS) {
                    changed = 0;
                }
            }
            ck_pop();
            if changed {
                reads_written = 1;
                let pm = kinv_pos(inv, st);
                let j = 0;
                while j < 2 fuel 2 {
                    let r = c_ek0[b];
                    if j == 1 {
                        r = c_ek1[b];
                    }
                    if ((pm >> j) & 1) && r != NO_KEY && r < CK_NTERMS && rep_ty(r) == inv_vty[inv] {
                        let f = 0;
                        let q = 0;
                        while q < n && q < 64 fuel 64 {
                            if ck_kreps[q] == r {
                                f = 1;
                            }
                            q = q + 1;
                        }
                        if !f && n < 64 {
                            ck_kreps[n] = r;
                            n = n + 1;
                        }
                    }
                    j = j + 1;
                }
            }
        }
        e = e + 1;
    }
    let i = 0;
    while i < n && i < 64 fuel 64 {
        if check_kinst(d, inv, ck_kreps[i]) {
            return 1;
        }
        i = i + 1;
    }
    if glob && (reads_written || c_wr[d] != 0) {
        return check_kinst(d, inv, CK_GEN);
    }
    if inv_kind[inv] == 4 {
        // a step invariant at a key the op leaves alone: its cells keep
        // their values, so it must hold of an unchanged state (reflexive)
        return check_kinst(d, inv, CK_GEN);
    }
    return 0;
}

// The second key of a two-variable invariant's instance (kref_rep).
var ck_kr2: u64;

// A two-variable keyed step invariant on Ctx d: at the key pair of every
// entry the op wrote of a map it reads (each read is m[a][b]; its when
// atoms follow its own), and at a fresh pair (cells the op leaves alone:
// it must hold of an unchanged state).
fn check_keyed2(d: u64, inv: u64) -> u64 {
    if d >= CK_DEPTHS || inv >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    let kend = ck_add(ck_inv_end(inv), inv_wn[inv]);
    let e = 0;
    while e < c_nent[d] && e < CK_MAX_ENTRIES fuel CK_MAX_ENTRIES {
        let b = d * CK_MAX_ENTRIES + e;
        let rd = 0;
        let k = inv_a[inv];
        while k < kend && k < MAX_ATOMS fuel MAX_ATOMS {
            if ak[k] == 0 && (kinst_reads(a_y[k], c_est[b]) || kinst_reads(a_z[k], c_est[b])) {
                rd = 1;
            }
            k = k + 1;
        }
        if rd && c_ek1[b] != NO_KEY {
            ck_kr2 = c_ek1[b];
            if check_kstep(d, inv, c_ek0[b]) {
                return 1;
            }
        }
        e = e + 1;
    }
    ck_kr2 = CK_GEN + 1;
    return check_kstep(d, inv, CK_GEN);
}

// The key type (pa_ty codes) of key term representative r.
@total fn rep_ty(r: u64) -> u64 {
    let j = 0;
    while j < ck_nt && j < CK_NTERMS fuel CK_NTERMS {
        if ck_tid[j] == r {
            return ck_tty[j];
        }
        j = j + 1;
    }
    return NIL;
}

// Per-entry bounds: a keyed invariant over cells of map st keyed by the
// bound variable alone (no sums, scalars or other maps) holds for every
// entry, so a new entry of st assumes it at its pre-state atom.
fn entry_bounds(d: u64, st: u64, r0: u64, r1: u64) -> u64 {
    return entry_bounds_d(CK_REC, d, st, r0, r1);
}

// entry_bounds with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn entry_bounds_d(dep: u64, d: u64, st: u64, r0: u64, r1: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let i = 0;
    while i < n_invs fuel MAX_INVS {
        if inv_kind[i] == 2 && kinv_simple(i, st) {
            let r = r0;
            if r1 != NO_KEY {
                r = r1;
            }
            if r0 == r1 || r1 == NO_KEY {
                            let k = inv_a[i];
                while k < ck_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
                    if ak[k] == 0 {
                        let l = ck_push();
                        let rr = ck_push();
                        let res = 0;
                        if eval_kinst_d(dep - 1, d, a_y[k], r, 0, l) {
                            res = 1;
                        } else if eval_kinst_d(dep - 1, d, a_z[k], r, 0, rr) {
                            res = 1;
                        } else {
                            res = assume_cmp(d, a_x[k], l, rr);
                        }
                        ck_pop();
                        ck_pop();
                        if res {
                            return 1;
                        }
                    }
                    k = k + 1;
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// 1 if every expression of keyed invariant inv is a literal or a map1 cell
// st[v] (and it has at least one).
fn kinv_simple(inv: u64, st: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_kind[st] != 1 {
        return 0;
    }
    let any = 0;
    let k = inv_a[inv];
    while k < ck_inv_end(inv) && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] != 0 {
            return 0;
        }
        let j = 0;
        while j < 2 fuel 2 {
            let id = a_y[k];
            if j == 1 {
                id = a_z[k];
            }
            if id >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            if ek[id] == 4 {
                if id >= MAX_EXPRS {
                    fail(K_LIMIT, 0);
                }
                if e_a[id] != st || e_b[id] != KEY_BOUND {
                    return 0;
                }
                any = 1;
            } else if ek[id] != 0 {
                return 0;
            }
            j = j + 1;
        }
        k = k + 1;
    }
    return any;
}

// ---- operations and alias cases ----

// Literal n (not an arbitrary expression equal to n).
@total fn ck_count_lit(id: u64, n: u64) -> u64 {
    if id >= MAX_EXPRS || id >= U_LIMBS / 4 {
        fail(K_LIMIT, 0);
    }
    return ek[id] == 0 && limb[id * 4] == n && limb[id * 4 + 1] == 0 && limb[id * 4 + 2] == 0 && limb[id * 4 + 3] == 0;
}

// Number of writes to scalar st in this statement tree, capped at 2.
// A write other than += 1, a nested loop, or an exhausted walk is 2 too.
// Deliberately count both arms: one syntactic increment site is enough for
// the batch-count rule, and needs no path or reachability assumptions.
@rec(PS_DEPTH) fn ck_count_sites(dep: u64, s: u64, st: u64) -> u64 {
    if dep == 0 {
        return 2;
    }
    let n = 0;
    let k = 0;
    while s < MAX_STMTS && k < MAX_STMTS fuel MAX_STMTS {
        if sk[s] == 4 {
            return 2;
        }
        if sk[s] == 2 && s_b[s] == st {
            if s_a[s] != 0 || s_e[s] != 1 || !ck_count_lit(s_f[s], 1) {
                return 2;
            }
            n = n + 1;
        } else if sk[s] == 3 {
            let c1 = ck_count_sites(dep - 1, s_c[s], st);
            if c1 > 1 {
                return 2;
            }
            n = n + c1;
            if n > 1 {
                return 2;
            }
            let c2 = ck_count_sites(dep - 1, s_d[s], st);
            if c2 > 1 {
                return 2;
            }
            n = n + c2;
        }
        if n > 1 {
            return 2;
        }
        s = s_next[s];
        k = k + 1;
    }
    if s < MAX_STMTS {
        return 2;
    }
    return n;
}

// Only an immediately preceding, unconditional scalar '= 0' establishes
// this rule's base case. No facts from a skipped read-only loop or an if
// are carried into a separately checked body.
fn ck_count_state(prev: u64, fs: u64) -> u64 {
    if prev >= MAX_STMTS || fs >= MAX_STMTS {
        return NIL;
    }
    if sk[prev] != 2 || s_a[prev] != 0 || s_e[prev] != 0 || s_next[prev] != fs || !ck_count_lit(s_f[prev], 0) {
        return NIL;
    }
    let st = s_b[prev];
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_kind[st] != 0 || st_ext[st] || st_bool[st] || st_b32[st] || st_addr[st] {
        return NIL;
    }
    if ck_count_sites(PS_DEPTH, s_c[fs], st) != 1 {
        return NIL;
    }
    return st;
}

// The op's body, then (lang3) each for loop's or walk's body as an entry of
// its own (a walk's cursor a fresh u128 parameter):
// the loop's element a fresh parameter and the state any the invariants
// admit, which the paths before the loop and each iteration (the body's
// own path ends) preserve, so they hold at every iteration's start. A
// loop's element and the op's parameters are the only names its body reads
// besides state (parse.tl's for_stmt), so the entry sees all it reads.
// A structurally certified zero-based count additionally gets the
// reachable-entry bound justified in run_entry below.
fn run_case() -> u64 {
    if ck_op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    ck_lcount = NIL;
    ck_lcap = 0;
    if run_entry(op_body[ck_op]) {
        return 1;
    }
    let s = op_body[ck_op];
    let prev = NIL;
    let fk = 0;
    while fk < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        if sk[s] == 4 {
            // a walk (s_b NIL) has no array whose length bounds a count
            ck_lcount = NIL;
            if s_b[s] != NIL {
                ck_lcount = ck_count_state(prev, s);
            }
            if ck_lcount != NIL {
                let ap = s_b[s];
                let pb = op_p0[ck_op];
                if ap >= MAX_PARAMS || pb >= MAX_ALL_PARAMS || ap >= MAX_ALL_PARAMS - pb {
                    fail(K_LIMIT, 0);
                }
                let pq = pb + ap;
                if pq >= MAX_ALL_PARAMS {
                    fail(K_LIMIT, 0);
                }
                ck_lcap = pa_alen[pq];
                if ck_lcap == 0 || ck_lcap > MAX_ALEN {
                    fail(K_LIMIT, 0);
                }
            }
            fx_inloop = 1;
            fx_loopwr = s_e[s];
            if run_entry(s_c[s]) {
                fx_inloop = 0;
                return 1;
            }
            fx_inloop = 0;
            ck_lcount = NIL;
        }
        prev = s;
        s = s_next[s];
        fk = fk + 1;
    }
    return 0;
}

fn run_entry(body: u64) -> u64 {
    c_natoms[0] = 0;
    c_nfacts[0] = 0;
    c_nent[0] = 0;
    c_eff[0] = 0;
    c_wr[0] = 0;
    c_npath[0] = 0;
    c_nne[0] = 0;
    c_nnn[0] = 0;
    c_rds[0] = 0;
    c_dead[0] = 0;
    c_ksn[0] = 0;
    c_kin[0] = 0;
    c_crd[0] = 0;
    c_cwr[0] = 0;
    c_fxk0[0] = 0;
    c_fxk1[0] = 0;
    c_fxr[0] = 0;
    c_fxw[0] = 0;
    c_nqd[0] = 0;
    let i = 0;
    while i < MAX_PARAMS fuel MAX_PARAMS {
        c_patom[i] = NIL;
        i = i + 1;
    }
    i = 0;
    while i < MAX_STATES fuel MAX_STATES {
        c_satom[i] = 0;
        c_sumat[i] = NIL;
        l_zero(CK_SC + i);
        i = i + 1;
    }
    i = 0;
    while i < MAX_LOCALS fuel MAX_LOCALS {
        l_zero(CK_LO + i);
        i = i + 1;
    }
    i = 0;
    while i < n_states fuel MAX_STATES {
        if st_kind[i] == 0 {
            if new_atom(0, 1, i) {
                return 1;
            }
            c_satom[i] = ck_out;
            l_var(CK_SC + i, ck_out);
        }
        i = i + 1;
    }
    i = 0;
    while i < n_invs fuel MAX_INVS {
        if inv_kind[i] == 0 || inv_kind[i] == 2 {
            let k = inv_a[i];
            while k < ck_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
                if ak[k] == 0 {
                    if sum_atoms(a_y[k]) {
                        return 1;
                    }
                    if sum_atoms(a_z[k]) {
                        return 1;
                    }
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < n_invs fuel MAX_INVS {
        if inv_kind[i] == 0 {
            let k = inv_a[i];
            while k < ck_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
                if ak[k] == 0 {
                    let l = ck_push();
                    let r = ck_push();
                    let res = 0;
                    if eval_pure(0, a_y[k], l) {
                        res = 1;
                    } else if eval_pure(0, a_z[k], r) {
                        res = 1;
                    } else {
                        res = assume_cmp(0, a_x[k], l, r);
                    }
                    ck_pop();
                    ck_pop();
                    if res {
                        return 1;
                    }
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
    // Certified count: after i completed iterations c is the number of
    // executions of its sole += 1 site, hence 0 <= c <= i. At a body entry
    // i < actual_length <= capacity, so c <= capacity - 1. This is an
    // induction from the adjacent '= 0' and the whole-body write scan,
    // not an assumed source invariant or a runtime/host counter. All
    // arithmetic and the ordinary invariant obligations are still checked.
    if ck_lcount != NIL {
        if ck_lcount >= MAX_STATES || ck_lcap == 0 || ck_lcap > MAX_ALEN {
            fail(K_LIMIT, 0);
        }
        let t = ck_push();
        l_zero(t);
        if t >= CK_WORDS / CK_LW {
            fail(K_LIMIT, 0);
        }
        ck_lw[t * CK_LW] = ck_lcap - 1;
        let res = 0;
        if l_sub(t, t, ck_sc(0, ck_lcount)) {
            res = ck_limit(0);
        } else {
            res = add_fact(0, t);
        }
        ck_pop();
        if res {
            return 1;
        }
    }
    ck_ktop = 1;
    if ck_op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    ck_kst[0] = body;
    return exec_seq(0, 0, 1);
}

// 1 if constants a and b have equal values.
@total fn ck_cn_eq(a: u64, b: u64) -> u64 {
    if a >= U_LIMBS / 4 - CN_SLOT || b >= U_LIMBS / 4 - CN_SLOT {
        fail(K_LIMIT, 0);
    }
    let k = 0;
    while k < 4 fuel 4 {
        if limb[(CN_SLOT + a) * 4 + k] != limb[(CN_SLOT + b) * 4 + k] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Set partitions of the key terms as restricted growth strings, newest
// class first so the all-distinct case comes first, joining only terms of
// one type and never two different constants; equal constants must share a
// class.
fn partitions(i: u64, used: u64) -> u64 {
    return partitions_d(CK_REC, i, used);
}

// partitions with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn partitions_d(dep: u64, i: u64, used: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if i == ck_nt {
        let a = 0;
        while a < ck_nt && a < CK_NTERMS fuel CK_NTERMS {
            let b = a + 1;
            while b < ck_nt && b < CK_NTERMS fuel CK_NTERMS {
                if ck_tcv[a] != NIL && ck_tcv[b] != NIL && ck_cls[a] != ck_cls[b] {
                    if ck_cn_eq(ck_tcv[a], ck_tcv[b]) {
                        return 0;
                    }
                }
                b = b + 1;
            }
            a = a + 1;
        }
        let j = 0;
        while j < ck_nt && j < CK_NTERMS fuel CK_NTERMS {
            let first = j;
            let m = 0;
            while m < j && m < CK_NTERMS fuel CK_NTERMS {
                if ck_cls[m] == ck_cls[j] && first == j {
                    first = m;
                }
                m = m + 1;
            }
            if first >= CK_NTERMS || j >= CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            ck_rep[ck_tid[j]] = ck_tid[first];
            j = j + 1;
        }
        j = 0;
        while j < ck_nt && j < CK_NTERMS fuel CK_NTERMS {
            if ck_tcv[j] != NIL {
                if j >= CK_NTERMS {
                    fail(K_LIMIT, 0);
                }
                ck_cval[ck_rep[ck_tid[j]]] = ck_tcv[j];
            }
            j = j + 1;
        }
        st_cases = ck_inc(st_cases);
        if fx_on {
            fx_case();
        }
        let r = run_case();
        j = 0;
        while j < ck_nt && j < CK_NTERMS fuel CK_NTERMS {
            if j >= CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            ck_cval[ck_tid[j]] = NIL;
            j = j + 1;
        }
        return r;
    }
    if used >= 29 {
        fail(K_LIMIT, 0);
    }
    let g = used + 1;
    while g > 0 fuel 29 {
        g = g - 1;
        let skip = 0;
        if g < used {
            let first = NIL;
            let k = 0;
            if i > CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            while k < i fuel CK_NTERMS {
                if ck_cls[k] == g {
                    if first == NIL {
                        first = k;
                    }
                    if i >= CK_NTERMS {
                        fail(K_LIMIT, 0);
                    }
                    if ck_tcv[i] != NIL && ck_tcv[k] != NIL {
                        if !ck_cn_eq(ck_tcv[i], ck_tcv[k]) {
                            skip = 1;
                        }
                    }
                }
                k = k + 1;
            }
            if i >= CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            if first >= CK_NTERMS || i >= CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            if ck_tty[first] != ck_tty[i] {
                skip = 1;
            }
        }
        if !skip {
            if i >= CK_NTERMS {
                fail(K_LIMIT, 0);
            }
            ck_cls[i] = g;
            let nu = used;
            if g == used {
                nu = used + 1;
            }
            if partitions_d(dep - 1, i + 1, nu) {
                return 1;
            }
        }
    }
    return 0;
}

// Whether a map of the program takes u128 keys.
@total fn ck_k128() -> u64 {
    let i = 0;
    while i < n_states && i < MAX_STATES fuel MAX_STATES {
        if st_kind[i] != 0 && (st_k0ty[i] == 4 || (st_kind[i] == 2 && st_k1ty[i] == 4)) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Key terms: key-typed parameters first (so a class's representative is a
// parameter whenever it holds one), then the op's constant and cell keys.
fn check_op(o: u64) -> u64 {
    ck_op = o;
    ck_line = op_line[o];
    ck_nt = 0;
    let i = 0;
    while i < CK_NTERMS fuel CK_NTERMS {
        ck_rep[i] = i;
        ck_cval[i] = NIL;
        i = i + 1;
    }
    i = 0;
    while i < op_np[o] && i < MAX_PARAMS fuel MAX_PARAMS {
        if o >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        let ty = ck_pa_ty_at(o, i);
        // An array parameter (lang3) is no key: only its loop's element is.
        // A u128 parameter is one in a program with u128 keys, numeric (2)
        // as a u64 key and any numeric cell key are, so they may alias.
        if ty != 1 && (ty != 4 || ck_k128()) && ck_pa_role_at(o, i) != 1 && ck_nt < CK_NTERMS {
            ck_tid[ck_nt] = i;
            ck_tty[ck_nt] = ty;
            if ty == 4 {
                ck_tty[ck_nt] = 2;
            }
            ck_tcv[ck_nt] = NIL;
            ck_nt = ck_nt + 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < op_nt[o] && i < MAX_TERMS && ck_nt < CK_NTERMS fuel MAX_TERMS {
        if o >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        let k = ck_tm_k_at(o, i);
        let nt = ck_nt;
        if nt < CK_NTERMS {
            ck_tid[nt] = MAX_PARAMS + i;
            let kt = key_ty(k);
            ck_tty[nt] = kt;
            ck_tcv[nt] = NIL;
            if k >= KEY_CONST && k < KEY_CELL {
                ck_tcv[nt] = k - KEY_CONST;
            }
            ck_nt = nt + 1;
        }


        i = i + 1;
    }
    ck_lim = 0;
    if fx_on {
        fx_op_begin(o);
    }
    let r = partitions(0, 0);
    fx_inloop = 0;
    // A limit reached on a case that reported nothing still rejects the op.
    if ck_lim != 0 && r == 0 {
        ck_line = ck_limline;
        r = ck_fail(DK_LIMIT, NIL, NIL);
    }
    ck_lim = 0;
    return r;
}

fn check() -> u64 {
    ck_init();
    check_genesis();
    let o = 0;
    while o < n_ops fuel MAX_OPS {
        st_ops = ck_inc(st_ops);
        check_op(o);
        o = o + 1;
    }
    if ck_rec {
        return 0;
    }
    ck_word(10);
    put_num(st_ops);
    put(' ');
    put_num(st_cases);
    put(' ');
    put_num(st_paths);
    put(' ');
    put_num(st_obl);
    put('\n');
    return 0;
}

// inv_a[i] + inv_b[i], the end of invariant i's atoms (both at most
// MAX_ATOMS on any parse), in a form the checks bound.
@total fn ck_inv_end(i: u64) -> u64 {
    if i >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    let a = inv_a[i];
    let b = inv_b[i];
    if a > MAX_ATOMS || b > MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    return a + b;
}

// pa_ty[op_p0[op] + k], with the checks' bounds on both indexes.
@total fn ck_pa_ty_at(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS || k >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let b = op_p0[op];
    if b >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let j = b + k;
    if j >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    return pa_ty[j];
}

// pa_role[op_p0[op] + k] (parse.tl), with the bounds on both indexes.
@total fn ck_pa_role_at(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS || k >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let b = op_p0[op];
    if b >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let j = b + k;
    if j >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    return pa_role[j];
}

// tm_k[op_t0[op] + k], with the checks' bounds on both indexes.
@total fn ck_tm_k_at(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS || k >= 65536 {
        fail(K_LIMIT, 0);
    }
    let b = op_t0[op];
    if b >= 65536 {
        fail(K_LIMIT, 0);
    }
    let j = b + k;
    if j >= 65536 {
        fail(K_LIMIT, 0);
    }
    return tm_k[j];
}

// ---- hillclimb facts: the recording (docs/HILLCLIMB.md, "Implemented: facts") ----

var fx_ginit: u64;
var fx_cw: [u8; 8] = "ghost";

// Mark the states the node declarations make ghosts ('node ghost CELL').
fn fx_ghosts() -> u64 {
    let i = 0;
    while i < n_nd && i < MAX_NODE fuel MAX_NODE {
        let t = nd_t[i];
        let ok = 0;
        if t < PA_TOKS1 && tk_tag[t] == T_IDENT && tk_tag[t + 1] == T_IDENT {
            let s = tk_s[t];
            let e = tk_e[t];
            if e >= s && e - s == 5 && s <= PA_SRC8 {
                ok = 1;
                let k = 0;
                while k < 5 fuel 5 {
                    if src[s + k] != fx_cw[k] {
                        ok = 0;
                    }
                    k = k + 1;
                }
            }
            if ok {
                let st = find_state(tk_s[t + 1], tk_e[t + 1]);
                if st < MAX_STATES {
                    fx_ghost[st] = 1;
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// The op's term (st, k0, k1), added at line if new; NIL for a ghost or a
// full table (the op's facts then say incomplete).
fn fx_add_term(st: u64, k0: u64, k1: u64, line: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if fx_ghost[st] {
        return NIL;
    }
    let i = 0;
    while i < fx_n && i < FX_OPT fuel FX_OPT {
        let j = fx_t0 + i;
        if j >= FX_MAXT {
            fail(K_LIMIT, 0);
        }
        if fx_t_st[j] == st && fx_t_k0[j] == k0 && fx_t_k1[j] == k1 {
            return j;
        }
        i = i + 1;
    }
    if fx_n >= FX_OPT || fx_nt >= FX_MAXT {
        fx_op_lim[fx_o] = 1;
        return NIL;
    }
    let j = fx_nt;
    fx_nt = fx_nt + 1;
    fx_n = fx_n + 1;
    fx_t_st[j] = st;
    fx_t_k0[j] = k0;
    fx_t_k1[j] = k1;
    fx_t_fl[j] = 0;
    fx_t_line[j] = line;
    fx_t_nw[j] = 0;
    let b = 0;
    while b < FX_NF fuel FX_NF {
        fx_t_wl[j * FX_NF + b] = 0;
        fx_t_ws[j * FX_NF + b] = 0;
        b = b + 1;
    }
    return j;
}

// The terms of KeyRef k's cells (a cell, scalar or node key reads them).
fn fx_col_key(k: u64, line: u64) -> u64 {
    return fx_col_key_d(CK_REC, k, line);
}

// fx_col_key with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_col_key_d(dep: u64, k: u64, line: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY || k < KEY_CELL {
        return 0;
    }
    if k < KEY_SCALAR {
        fx_add_term((k - KEY_CELL) >> 3, (k - KEY_CELL) & 7, NO_KEY, line);
        return 0;
    }
    if k < KEY_NODE {
        fx_add_term(k - KEY_SCALAR, NO_KEY, NO_KEY, line);
        return 0;
    }
    let n = k - KEY_NODE;
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    fx_col_key_d(dep - 1, kn_k0[n], line);
    fx_col_key_d(dep - 1, kn_k1[n], line);
    fx_add_term(kn_st[n], kn_k0[n], kn_k1[n], line);
    return 0;
}

// The terms of expression e's cells.
fn fx_col_expr(e: u64, line: u64) -> u64 {
    return fx_col_expr_d(CK_REC, e, line);
}

// fx_col_expr with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_col_expr_d(dep: u64, e: u64, line: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if e >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[e];
    if k == 3 {
        fx_add_term(e_a[e], NO_KEY, NO_KEY, line);
    } else if k == 4 {
        fx_col_key(e_b[e], line);
        fx_col_key(e_c[e], line);
        fx_add_term(e_a[e], e_b[e], e_c[e], line);
    } else if k == 5 || k == 6 || k == 11 || k == 12 {
        fx_col_expr_d(dep - 1, e_a[e], line);
        fx_col_expr_d(dep - 1, e_b[e], line);
    } else if k == 9 || k == 10 {
        fx_col_expr_d(dep - 1, e_a[e], line);
    }
    return 0;
}

fn fx_col_atoms(a0: u64, n: u64, line: u64) -> u64 {
    let k = a0;
    let kend = ck_add(a0, n);
    while k < kend && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 0 {
            fx_col_expr(a_y[k], line);
            fx_col_expr(a_z[k], line);
        }
        k = k + 1;
    }
    return 0;
}

// Every cell statement list s (its ifs' and loops' bodies too) accesses, in
// source order. A walk's head cell and next map are read by the loop
// itself (they give its cursor), so they are terms used as keys.
@rec(PS_DEPTH) fn fx_col_stmts(dep: u64, s: u64) -> u64 {
    if dep == 0 {
        fail(K_LIMIT, 0);
    }
    let fk = 0;
    while fk < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        let t = sk[s];
        let line = s_line[s];
        if t == 0 || t == 3 {
            fx_col_atoms(s_a[s], s_b[s], line);
            if t == 3 {
                fx_col_stmts(dep - 1, s_c[s]);
                fx_col_stmts(dep - 1, s_d[s]);
            }
        } else if t == 1 {
            fx_col_expr(s_b[s], line);
        } else if t == 2 {
            fx_col_expr(s_f[s], line);
            if s_a[s] != 0 {
                fx_col_key(s_c[s], line);
                fx_col_key(s_d[s], line);
                fx_add_term(s_b[s], s_c[s], s_d[s], line);
            } else {
                fx_add_term(s_b[s], NO_KEY, NO_KEY, line);
            }
        } else if t == 4 {
            if s_b[s] == NIL {
                let h = s_wh[s];
                fx_col_expr(h, line);
                let hj = NIL;
                if ek[h] == 3 {
                    hj = fx_add_term(e_a[h], NO_KEY, NO_KEY, line);
                } else if ek[h] == 4 {
                    hj = fx_add_term(e_a[h], e_b[h], e_c[h], line);
                }
                let ns = s_wn[s];
                let nj = NIL;
                if ns < MAX_STATES && st_kind[ns] == 0 {
                    nj = fx_add_term(ns, NO_KEY, NO_KEY, line);
                } else {
                    nj = fx_add_term(ns, s_a[s], NO_KEY, line);
                }
                if hj != NIL {
                    fx_mark(hj, FX_KEY, line, s);
                }
                if nj != NIL {
                    fx_mark(nj, FX_KEY, line, s);
                }
            }
            fx_col_stmts(dep - 1, s_c[s]);
        }
        s = s_next[s];
        fk = fk + 1;
    }
    return 0;
}

// Op o's facts start: its terms, from its body.
fn fx_op_begin(o: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    if !fx_ginit {
        fx_ghosts();
        fx_ginit = 1;
    }
    fx_o = o;
    fx_t0 = fx_nt;
    fx_n = 0;
    fx_inloop = 0;
    fx_op_t0[o] = fx_nt;
    fx_op_rd[o] = 0;
    fx_op_wr[o] = 0;
    fx_op_kc[o] = 0;
    fx_op_end[o] = 0;
    fx_op_lim[o] = 0;
    fx_col_stmts(PS_DEPTH, op_body[o]);
    fx_op_n[o] = fx_n;
    return 0;
}

// An alias case starts: each term's key representatives in it.
fn fx_case() -> u64 {
    let i = 0;
    while i < fx_n && i < FX_OPT fuel FX_OPT {
        let j = fx_t0 + i;
        if j >= FX_MAXT {
            fail(K_LIMIT, 0);
        }
        fx_t_r0[j] = key_rep(fx_t_k0[j]);
        fx_t_r1[j] = key_rep(fx_t_k1[j]);
        i = i + 1;
    }
    return 0;
}

// Term j gets access kinds fl, at line (statement s) for each new one.
fn fx_mark(j: u64, fl: u64, line: u64, s: u64) -> u64 {
    if j >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    fx_t_fl[j] = fx_t_fl[j] | fl;
    let b = 0;
    while b < FX_NF fuel FX_NF {
        if (fl >> b) & 1 {
            let q = j * FX_NF + b;
            if fx_t_wl[q] == 0 {
                fx_t_wl[q] = line;
                fx_t_ws[q] = s;
            }
        }
        b = b + 1;
    }
    return 0;
}

// A window (guard atom a, shape wk) on term j; past FX_NW windows the
// guard counts as a value read, which is always sound.
fn fx_addw(j: u64, a: u64, wk: u64, line: u64) -> u64 {
    if j >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    let n = fx_t_nw[j];
    let q = 0;
    while q < n && q < FX_NW fuel FX_NW {
        if fx_t_wa[j * FX_NW + q] == a && fx_t_wk[j * FX_NW + q] == wk {
            return 0;
        }
        q = q + 1;
    }
    if n >= FX_NW {
        fx_mark(j, FX_VAL, line, ck_mstmt);
        return 0;
    }
    fx_t_wa[j * FX_NW + n] = a;
    fx_t_wk[j * FX_NW + n] = wk;
    fx_t_nw[j] = n + 1;
    return 0;
}

// An access of kinds fl to cell (st, k0, k1) on Ctx d: it marks every term
// at the same keys in this alias case; a guard's window (atom a, shape wk)
// goes to the term it names, which is also the path's slot hash.
fn fx_access(d: u64, st: u64, k0: u64, k1: u64, fl: u64, line: u64, a: u64, wk: u64) -> u64 {
    if st >= MAX_STATES || d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    if fx_ghost[st] {
        return 0;
    }
    // An extern is an input: its terms are marked (they are in the
    // footprint) but it has no storage cost, slot or window.
    let ext = st_ext[st];
    let nr = c_fxr[d];
    let nw = c_fxw[d];
    if !ext && nr < CK_BIG && nw < CK_BIG {
        if fl & (FX_SET | FX_LIT | FX_ADD | FX_BUMP) {
            c_fxw[d] = nw + 1;
        }
        if (fl & (FX_SET | FX_LIT)) == 0 {
            c_fxr[d] = nr + 1;
        }
    }
    let r0 = key_rep(k0);
    let r1 = key_rep(k1);
    let i = 0;
    while i < fx_n && i < FX_OPT fuel FX_OPT {
        let j = fx_t0 + i;
        if j >= FX_MAXT {
            fail(K_LIMIT, 0);
        }
        if fx_t_st[j] == st {
            let same = fx_t_k0[j] == k0 && fx_t_k1[j] == k1;
            let alias = same;
            if !same {
                alias = fx_t_r0[j] == r0 && fx_t_r1[j] == r1;
            }
            if alias {
                fx_mark(j, fl, line, ck_mstmt);
                if same && fl == FX_GRD && !ext {
                    fx_addw(j, a, wk, line);
                }
                if same && st_kind[st] != 0 && !ext {
                    if i < 64 {
                        c_fxk0[d] = c_fxk0[d] | (1 << i);
                    } else {
                        c_fxk1[d] = c_fxk1[d] | (1 << (i - 64));
                    }
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// What evaluating KeyRef k reads: its cells, used as keys.
fn fx_key(d: u64, k: u64, line: u64) -> u64 {
    return fx_key_d(CK_REC, d, k, line);
}

// fx_key with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_key_d(dep: u64, d: u64, k: u64, line: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY || k < KEY_CELL {
        return 0;
    }
    if k < KEY_SCALAR {
        return fx_access(d, (k - KEY_CELL) >> 3, (k - KEY_CELL) & 7, NO_KEY, FX_KEY, line, NIL, 0);
    }
    if k < KEY_NODE {
        return fx_access(d, k - KEY_SCALAR, NO_KEY, NO_KEY, FX_KEY, line, NIL, 0);
    }
    let n = k - KEY_NODE;
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    fx_key_d(dep - 1, d, kn_k0[n], line);
    fx_key_d(dep - 1, d, kn_k1[n], line);
    return fx_access(d, kn_st[n], kn_k0[n], kn_k1[n], FX_KEY, line, NIL, 0);
}

// Expression e's reads, as value reads.
fn fx_expr(d: u64, e: u64, line: u64) -> u64 {
    return fx_expr_d(CK_REC, d, e, line);
}

// fx_expr with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_expr_d(dep: u64, d: u64, e: u64, line: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if e >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[e];
    if k == 3 {
        fx_access(d, e_a[e], NO_KEY, NO_KEY, FX_VAL, line, NIL, 0);
    } else if k == 4 {
        fx_key(d, e_b[e], line);
        fx_key(d, e_c[e], line);
        fx_access(d, e_a[e], e_b[e], e_c[e], FX_VAL, line, NIL, 0);
    } else if k == 5 || k == 6 || k == 11 || k == 12 {
        fx_expr_d(dep - 1, d, e_a[e], line);
        fx_expr_d(dep - 1, d, e_b[e], line);
    } else if k == 9 || k == 10 {
        fx_expr_d(dep - 1, d, e_a[e], line);
    }
    return 0;
}

// 1 if expression e is a state cell (a scalar or a map cell).
fn fx_iscell(e: u64) -> u64 {
    if e >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    return ek[e] == 3 || ek[e] == 4;
}

// 1 if evaluating KeyRef k reads state st.
fn fx_kreads(k: u64, st: u64) -> u64 {
    return fx_kreads_d(CK_REC, k, st);
}

// fx_kreads with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_kreads_d(dep: u64, k: u64, st: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY || k < KEY_CELL {
        return 0;
    }
    if k < KEY_SCALAR {
        return ((k - KEY_CELL) >> 3) == st;
    }
    if k < KEY_NODE {
        return k - KEY_SCALAR == st;
    }
    let n = k - KEY_NODE;
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    if kn_st[n] == st {
        return 1;
    }
    if fx_kreads_d(dep - 1, kn_k0[n], st) {
        return 1;
    }
    return fx_kreads_d(dep - 1, kn_k1[n], st);
}

// 1 if evaluating expression e reads state st.
fn fx_reads(e: u64, st: u64) -> u64 {
    return fx_reads_d(CK_REC, e, st);
}

// fx_reads with a depth budget dep, which the call-depth trap bounds anyway.
@rec(CK_REC) fn fx_reads_d(dep: u64, e: u64, st: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if e >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[e];
    if k == 3 {
        return e_a[e] == st;
    }
    if k == 4 {
        if e_a[e] == st {
            return 1;
        }
        if fx_kreads(e_b[e], st) {
            return 1;
        }
        return fx_kreads(e_c[e], st);
    }
    if k == 5 || k == 6 || k == 11 || k == 12 {
        if fx_reads_d(dep - 1, e_a[e], st) {
            return 1;
        }
        return fx_reads_d(dep - 1, e_b[e], st);
    }
    if k == 9 || k == 10 {
        return fx_reads_d(dep - 1, e_a[e], st);
    }
    return 0;
}

// The state of cell expression e.
fn fx_cst(e: u64) -> u64 {
    if e >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    return e_a[e];
}

// A monotone guard on cell expression ce (atom a, shape wk): a guard read
// when its state was not written before it on this path (nor, in a loop
// body, by the loop or a rollback op's earlier iterations), else a value
// read.
fn fx_guard(d: u64, ce: u64, a: u64, wk: u64, line: u64) -> u64 {
    if d >= CK_DEPTHS || ce >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let st = e_a[ce];
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    let k0 = NO_KEY;
    let k1 = NO_KEY;
    if ek[ce] == 4 {
        k0 = e_b[ce];
        k1 = e_c[ce];
        fx_key(d, k0, line);
        fx_key(d, k1, line);
    }
    let fl = FX_GRD;
    if (c_wr[d] >> st) & 1 {
        fl = FX_VAL;
    }
    if fx_inloop && (op_rollback(ck_op) || ((fx_loopwr >> st) & 1)) {
        fl = FX_VAL;
    }
    return fx_access(d, st, k0, k1, fl, line, a, wk);
}

// Comparison atom k's reads. In a require (guard 1) an atom small <= big
// (<, >=, > alike) is a monotone guard of one cell c that the rest does
// not read, in one of these shapes (wk = 2 * shape + strict; tlc.tl fx_rwin
// renders it):
//   1 small <= c          c's window: c >= small
//   2 c <= big            c's cap: c <= big
//   3 small <= E - c      cap: c <= E - small
//   4 c + E <= big        cap: c <= big - E (5: E + c)
// Every other read of the atom is a value read.
fn fx_atom(d: u64, k: u64, guard: u64, line: u64) -> u64 {
    if k >= MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    let op = a_x[k];
    let l = a_y[k];
    let r = a_z[k];
    if l >= MAX_EXPRS || r >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    if guard && op <= 3 {
        let small = l;
        let big = r;
        if op >= 2 {
            small = r;
            big = l;
        }
        let strict = 0;
        if op == 1 || op == 3 {
            strict = 1;
        }
        if fx_iscell(big) && !fx_reads(small, fx_cst(big)) {
            fx_expr(d, small, line);
            return fx_guard(d, big, k, 2 + strict, line);
        }
        if fx_iscell(small) && !fx_reads(big, fx_cst(small)) {
            fx_expr(d, big, line);
            return fx_guard(d, small, k, 4 + strict, line);
        }
        if ek[big] == 6 && fx_iscell(e_b[big]) {
            let c = e_b[big];
            if !fx_reads(e_a[big], fx_cst(c)) && !fx_reads(small, fx_cst(c)) {
                fx_expr(d, e_a[big], line);
                fx_expr(d, small, line);
                return fx_guard(d, c, k, 6 + strict, line);
            }
        }
        if ek[small] == 5 && fx_iscell(e_a[small]) {
            let c = e_a[small];
            if !fx_reads(e_b[small], fx_cst(c)) && !fx_reads(big, fx_cst(c)) {
                fx_expr(d, e_b[small], line);
                fx_expr(d, big, line);
                return fx_guard(d, c, k, 8 + strict, line);
            }
        }
        if ek[small] == 5 && fx_iscell(e_b[small]) {
            let c = e_b[small];
            if !fx_reads(e_a[small], fx_cst(c)) && !fx_reads(big, fx_cst(c)) {
                fx_expr(d, e_a[small], line);
                fx_expr(d, big, line);
                return fx_guard(d, c, k, 10 + strict, line);
            }
        }
    }
    fx_expr(d, l, line);
    return fx_expr(d, r, line);
}

// Statement s's own accesses on Ctx d, before it runs (an if's condition;
// its branches record as they run; a loop's body as its own entry).
fn fx_stmt(d: u64, s: u64) -> u64 {
    if s >= MAX_STMTS {
        fail(K_LIMIT, 0);
    }
    let t = sk[s];
    let line = s_line[s];
    if t == 0 || t == 3 {
        let guard = t == 0;
        let k = s_a[s];
        let kend = ck_add(s_a[s], s_b[s]);
        while k < kend && k < MAX_ATOMS fuel MAX_ATOMS {
            if ak[k] == 0 {
                fx_atom(d, k, guard, line);
            }
            k = k + 1;
        }
        return 0;
    }
    if t == 1 {
        return fx_expr(d, s_b[s], line);
    }
    if t != 2 {
        return 0;
    }
    fx_expr(d, s_f[s], line);
    let k0 = NO_KEY;
    let k1 = NO_KEY;
    if s_a[s] != 0 {
        k0 = s_c[s];
        k1 = s_d[s];
        fx_key(d, k0, line);
        fx_key(d, k1, line);
    }
    let e = s_f[s];
    if e >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let lit = ek[e] == 0;
    let fl = FX_SET;
    if s_e[s] == 0 {
        if lit {
            fl = FX_LIT;
        }
    } else if lit {
        fl = FX_BUMP;
    } else {
        fl = FX_ADD;
    }
    return fx_access(d, s_b[s], k0, k1, fl, line, NIL, 0);
}

// A path of the op's body ends: its reads, writes and slot hashes (the map
// terms it touched, a hash per key level) count toward the op's worst.
fn fx_path_end(d: u64) -> u64 {
    if fx_inloop {
        return 0;
    }
    if d >= CK_DEPTHS {
        fail(K_LIMIT, 0);
    }
    let o = fx_o;
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let t0 = fx_t0;
    if t0 >= FX_MAXT {
        fail(K_LIMIT, 0);
    }
    let kc = 0;
    let i = 0;
    while i < fx_n && i < FX_OPT fuel FX_OPT {
        let bit = 0;
        if i < 64 {
            bit = (c_fxk0[d] >> i) & 1;
        } else {
            bit = (c_fxk1[d] >> (i - 64)) & 1;
        }
        if bit {
            let j = t0 + i;
            if j >= FX_MAXT {
                fail(K_LIMIT, 0);
            }
            let st = fx_t_st[j];
            if st >= MAX_STATES {
                fail(K_LIMIT, 0);
            }
            kc = ck_add(kc, st_kind[st]);
        }
        i = i + 1;
    }
    if c_fxr[d] > fx_op_rd[o] {
        fx_op_rd[o] = c_fxr[d];
    }
    if c_fxw[d] > fx_op_wr[o] {
        fx_op_wr[o] = c_fxw[d];
    }
    if kc > fx_op_kc[o] {
        fx_op_kc[o] = kc;
    }
    fx_op_end[o] = 1;
    return 0;
}

// The first write of st not proven to fit width idx (0 u64, 1 u128).
@total fn fx_wfail(st: u64, idx: u64) -> u64 {
    if st >= MAX_STATES || idx > 1 {
        fail(K_LIMIT, 0);
    }
    let q = st * 2 + idx;
    if fx_wdl[q] == 0 {
        fx_wdo[q] = ck_op;
        fx_wdl[q] = ck_line;
    }
    return 0;
}

// Width (3.6): a write of value v (a Lin) to numeric state st on Ctx d, which
// the path's facts (the invariants assumed at the op's entry and its
// requires) prove at most max_u128, and max_u64; a state whose every write
// on every path of every op is proven so, from an all-zero genesis, holds
// only such values. The proofs leave the checker's counts and limits as
// they were.
fn fx_width(d: u64, st: u64, v: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_ext[st] || st_bool[st] || st_opaque(st) != NIL {
        return 0;
    }
    let wn = fx_wn[st];
    if wn < 1000000000 {
        fx_wn[st] = wn + 1;
    }
    if fx_wd[st] >= 2 {
        return 0;
    }
    let so = st_obl;
    let sl = ck_lim;
    let sll = ck_limline;
    let top = ck_push();
    let g = ck_push();
    if top >= CK_WORDS / CK_LW {
        fail(K_LIMIT, 0);
    }
    l_zero(top);
    ck_lw[top * CK_LW] = U64_MAX;
    ck_lw[top * CK_LW + 1] = U64_MAX;
    let ok = 0;
    if !l_sub(g, top, v) {
        ok = prove(d, g);
    }
    if !ok {
        fx_wfail(st, 0);
        fx_wfail(st, 1);
        fx_wd[st] = 2;
    } else if fx_wd[st] == 0 {
        l_zero(top);
        ck_lw[top * CK_LW] = U64_MAX;
        ok = 0;
        if !l_sub(g, top, v) {
            ok = prove(d, g);
        }
        if !ok {
            fx_wfail(st, 0);
            fx_wd[st] = 1;
        }
    }
    ck_pop();
    ck_pop();
    st_obl = so;
    ck_lim = sl;
    ck_limline = sll;
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
