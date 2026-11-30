// tl0c modes (docs/HILLCLIMB.md, "Implemented: modes (OxCaml and vox)"):
// OxCaml's mode axes on tl0 bindings, and vox's ghosts and refinements. A
// mode is a property of a value's use, not of its type (every value is
// still a u64): each binding (a parameter, a let, a global, a function's
// result) carries one mode per axis, each axis is a lattice, and a value
// flows only where its mode is below what the destination allows
// (submoding: actual <= expected). Modes are inferred inside function
// bodies (a let's mode is the join of what it is assigned, to a fixed
// point) and declared at signatures, so a caller relies on a callee's
// signature without looking inside it.
//
// Every axis is a set of bits in one u64 (md_ev): join is OR and actual <=
// expected is (actual & ~expected) == 0. A chain a < b < c is the
// down-closed masks 1 < 3 < 7, so one subset test serves every axis.
//
//     stage       bits 0..5  const < fork < chain < block < tx < dynamic
//                            (tl0c/gens.tl's @stage, re-hosted here: the
//                            flows and error 156 are md_stage_flow)
//     locality    bits 8..15 global (0) < local to the regions set
//     contention  bits 16,17 uncontended (0) < shared (1) < contended (3)
//     ghost       (vox)      real < ghost: a ghost is never a local of the
//                            generated code, so ghostliness is checked
//                            where the code generator resolves names
//
// Declarations:
//
//     region R allocs by f, g ends by e;
//                 a scoped arena: f and g return memory local to R, which
//                 e ends (resets). A value local to R may not escape: be
//                 stored in a global (191), in memory (191), returned from
//                 a function not declared to return local (191), or passed
//                 to a parameter that lets it escape (191: declared global,
//                 or inferred: per-function escape summaries over the call
//                 graph). It may not be read after a call that may reach
//                 e (192: text order, a loop whose body may reach e making
//                 an outer value stale throughout it), or passed to a call
//                 that may reach e unless the parameter is declared local
//                 (192). So when e returns no pointer into R is live, and
//                 e may reset R's bump pointer with one store.
//     @mode(p: local, q: unique, r: contended, t: once, return: local) fn
//                 declared parameter and result modes. local: the callee
//                 may not let p escape (191) or read it after an ender
//                 (192); a result declared local carries its arguments'
//                 locality. unique (on a @span parameter): at every call
//                 the argument overlaps no other span argument (193, proven
//                 from distinct roots or disjoint offsets, md_disjoint);
//                 the code generator relies on it (md_cse_*: loads through
//                 p kept in registers across stores through the other
//                 spans). once/many: linearity, which tl0 already has as
//                 session tokens (tl0c/session.tl, 120-127); once is
//                 accepted on a parameter of a linear session state only
//                 (190), many never on one.
//     @mode(contended) var g, @mode(shared) var g
//                 g holds an address of (or g is) memory shared across
//                 forked processes (MAP_SHARED). A load or store through a
//                 contended address, or a store through a shared one, is
//                 194 outside an @atomic function; a contended value
//                 flowing into an uncontended global, parameter, result or
//                 memory is 195.
//     @atomic fn  a declared accessor of contended memory (word loads and
//                 stores, seqlock reads): its body is the audited boundary,
//                 as a generation's growers are.
//     @zero_alloc fn, @zero_alloc(strict) fn
//                 nothing it reaches allocates (arena_alloc, arena_reserve,
//                 mmap, syscall6 mmap/brk/mremap or a non-constant number,
//                 call2): strict on every path, relaxed (the default, as
//                 OxCaml's) on the paths that do not end in a call that
//                 never returns (196). Per-function summaries composed over
//                 the call graph.
//     @ghost(n, m) fn, let x = ghost(e);
//                 vox's ghost parameters and lets: they exist only for
//                 proofs (@pre, other ghosts) and are erased from the code
//                 (no register, no stack slot, no argument): a function
//                 with ghost parameters compiles to the bytes of the one
//                 without them. A ghost named in real code (a branch, an
//                 address, a store, a real argument) is 197, as is a ghost
//                 initializer or ghost argument that could have an effect
//                 (a call, a load).
//     type Idx = u64 where self < N;  (also <=, >, >=, joined by &&)
//                 a refined u64 (a unit to the units pass): an argument for
//                 a parameter of type Idx is proven in range at every call
//                 by the interval prover (198, in every function, checked
//                 or not), assumed in the body, and the code generator
//                 starts the parameter with the bound, so an a[i] with
//                 N <= len(a) has no bounds check.
//
// Errors 190 (a malformed mode, region, type or attribute use) to 198; 156
// stays the stage axis's.

const MD_STG = 63;               // bits 0..5
const MD_LOC = 65280;            // bits 8..15
const MD_CONS = 65536;           // shared
const MD_CONC = 196608;          // contended (bits 16, 17)
const MD_UNIQ = 4294967296;      // bit 32 (a parameter's declared uniqueness)
const MD_ONCE = 8589934592;      // bit 33 (linearity)
const MD_REG_MAX = 8;
const MD_LOC_MAX = 1048576;
const MD_PM = 1048576;           // declared parameter modes, all functions
const MD_TY_MAX = 64;            // refined types
const MD_DEP = 256;              // nested calls an expression may hold
const MD_TOK1 = MAX_TOK - 1;
const MD_TOK2 = MAX_TOK - 2;
const MD_TOK4 = MAX_TOK - 4;
const MD_TOK8 = MAX_TOK - 8;
const MD_TOK16 = MAX_TOK - 16;

// Declared-axis bits of a parameter or result.
const MDD_LOC = 1;
const MDD_CON = 2;
const MDD_UNIQ = 4;
const MDD_LIN = 8;

// Words.
const MW_REGION = 0;
const MW_ALLOCS = 1;
const MW_ENDS = 2;
const MW_BY = 3;
const MW_TYPE = 4;
const MW_WHERE = 5;
const MW_SELF = 6;
const MW_LOCAL = 7;
const MW_GLOBAL = 8;
const MW_UNIQUE = 9;
const MW_ALIASED = 10;
const MW_UNCONT = 11;
const MW_SHARED = 12;
const MW_CONT = 13;
const MW_ONCE = 14;
const MW_MANY = 15;
const MW_STRICT = 16;
const MW_RELAXED = 17;
const MW_GHOST = 18;
const MW_N = 19;
var md_text: [u8; 160] = "region allocs ends by type where self local global unique aliased uncontended shared contended once many strict relaxed ghost ";
var md_w: [u64; 24];             // word k's symbol + 1 (0: never spelled)

// Regions.
@capacity(MD_REG_MAX, fatal) var md_nreg: u64;
var md_rtok: [u64; MD_REG_MAX];
var md_ralloc: [u8; SYM_CAP];    // fn: bit r, an allocator of region r
var md_rend: [u8; SYM_CAP];      // fn: bit r, region r's ender
var md_rof: [u8; SYM_CAP];       // a region's name: its index + 1

// Refined types: bounds lo <= x <= hi, resolved by md_ty_layout.
@capacity(MD_TY_MAX, fatal) var md_nty: u64;
var md_ttok: [u64; MD_TY_MAX];
var md_tlo: [u64; MD_TY_MAX];
var md_thi: [u64; MD_TY_MAX];
var md_tyof: [u8; SYM_CAP];      // a refined type's name: its index + 1

// Attributes, pending while sf_attrs reads them, then per item.
var md_pmode: u64;               // token + 1 inside @mode(...)
var md_patomic: u64;
var md_pza: u64;                 // @zero_alloc: 1 relaxed, 2 strict
var md_pghost: u64;              // token + 1 inside @ghost(...)
var md_fmode: [u64; SYM_CAP];    // fn: token + 1 inside its @mode(...)
var md_fatomic: [u8; SYM_CAP];
var md_fza: [u8; SYM_CAP];
var md_fghost: [u64; SYM_CAP];   // fn: token + 1 inside its @ghost(...)
var md_vmode: [u64; SYM_CAP];    // var: its declared contention bits

// Declared parameter modes: function s's at md_pmv[md_pmb[s] - 1 ..].
var md_pmb: [u64; SYM_CAP];
var md_pmv: [u64; MD_PM];
var md_pmd: [u8; MD_PM];
var md_pty: [u8; MD_PM];         // its refined type + 1
@range(1048576) var md_npm: u64;
var md_rmv: [u64; SYM_CAP];      // fn: declared result mode
var md_rmd: [u8; SYM_CAP];       // fn: declared result axes
var md_funiq: [u8; SYM_CAP];     // fn: some parameter is unique (the code generator reads it)
var md_fref: [u8; SYM_CAP];      // fn: some parameter is refined
var md_gmask: [u64; SYM_CAP];    // fn: its ghost parameters (bit k, k < 64)
var md_nreal: [u64; SYM_CAP];    // fn: its parameters less the ghosts

// Counts for check0.
var md_nmode: u64;
var md_natomic: u64;
var md_nza: u64;
var md_nuniq: u64;
var md_ncon: u64;
var md_nloc: u64;
var md_nghost: u64;
var md_nrsite: u64;
var md_txt: [u8; 192] = "modes: | regions, | moded functions, | atomic, | zero_alloc, | locality sites, | contention sites, | unique calls, | ghost parameters, | refined types, | refined call sites|";

// ---- tokens, symbols and functions, checked ----

@total fn md_sym(t: u64) -> u64 {
    let s = un_tv(t);
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return s;
}

@total fn md_isid(t: u64) -> u64 {
    return un_tk(t) == TK_IDENT;
}

@total fn md_fs(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return s;
}

@total fn md_ft(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let t = fl_tok[i];
    if t >= MD_TOK16 {
        fail_at(1, 0);
    }
    return t;
}

@total fn md_bs(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[i];
    if t >= MD_TOK16 {
        fail_at(1, 0);
    }
    return t;
}

@total fn md_be(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_be[i];
    if t >= MD_TOK16 {
        fail_at(1, 0);
    }
    return t;
}

@total fn md_match(t: u64) -> u64 {
    let r = sf_match(t);
    if r >= MD_TOK16 {
        fail_at(1, 0);
    }
    return r;
}

@total fn md_line(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let l = tok_line[t];
    if l >= 0x100000000 {
        fail_at(1, 0);
    }
    return l;
}

@total fn md_iskw(t: u64, s: u64) -> u64 {
    return un_tk(t) == TK_IDENT && un_tv(t) == s;
}

// Function i's parameter symbols, in order, into md_psym (their count).
var md_psym: [u64; 256];
@total fn md_params(i: u64) -> u64 {
    let t = md_ft(i);
    if un_tp(t, P_LP) == 0 {
        fail_at(1, 0);
    }
    let j = t + 1;
    let k = 0;
    while k < 256 && j < MD_TOK16 && un_tp(j, P_RP) == 0 fuel 256 {
        md_psym[k] = md_sym(j);
        // name : type [,]: a type is a name or [ ... ]
        let q = j + 2;
        if un_tp(q, P_LS) {
            q = md_match(q);
        }
        q = q + 1;
        if un_tp(q, P_COMMA) {
            q = q + 1;
        }
        j = q;
        k = k + 1;
    }
    return k;
}

// Parameter k's type token in function i's list.
@total fn md_ptype(i: u64, k: u64) -> u64 {
    let t = md_ft(i);
    let j = t + 1;
    let n = 0;
    while n < 256 && j < MD_TOK16 && un_tp(j, P_RP) == 0 fuel 256 {
        if n == k {
            return j + 2;
        }
        let q = j + 2;
        if un_tp(q, P_LS) {
            q = md_match(q);
        }
        q = q + 1;
        if un_tp(q, P_COMMA) {
            q = q + 1;
        }
        j = q;
        n = n + 1;
    }
    return 0;
}

// The index of x among function i's parameters, SF_NONE when it is none.
@total fn md_pidx(i: u64, x: u64) -> u64 {
    let np = md_params(i);
    let k = 0;
    while k < np && k < 256 fuel 256 {
        if md_psym[k] == x {
            return k;
        }
        k = k + 1;
    }
    return SF_NONE;
}

// The end of the expression starting at t (inside [t, e)): the "," ";" or
// closer at depth 0, else e.
@total fn md_arg_end(t: u64, e: u64) -> u64 {
    if e > MD_TOK16 {
        fail_at(1, 0);
    }
    let j = t;
    let d = 0;
    while j < e fuel MAX_TOK {
        if un_tk(j) == TK_P {
            let v = un_tv(j);
            if v == P_LP || v == P_LS || v == P_LB {
                if d >= MAX_TOK {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if v == P_RP || v == P_RS || v == P_RB {
                if d == 0 {
                    return j;
                }
                d = d - 1;
            } else if (v == P_COMMA || v == P_SEMI) && d == 0 {
                return j;
            }
        }
        j = j + 1;
    }
    return e;
}

// Whether token t starts a statement (after "{", "}" or ";").
@total fn md_stmt_at(t: u64) -> u64 {
    if t == 0 {
        return 1;
    }
    return un_tp(t - 1, P_LB) || un_tp(t - 1, P_RB) || un_tp(t - 1, P_SEMI);
}

// The "=" of an assignment statement at t ("x = e;" or "g[i] = e;"), else 0.
@total fn md_assign_eq(t: u64) -> u64 {
    if t >= MD_TOK16 || un_tk(t) != TK_IDENT || md_stmt_at(t) == 0 {
        return 0;
    }
    if un_tp(t + 1, P_EQ) {
        return t + 1;
    }
    if un_tp(t + 1, P_LS) {
        let r = md_match(t + 1);
        if un_tp(r + 1, P_EQ) {
            return r + 1;
        }
    }
    return 0;
}

// IDENT (, IDENT)* at j0: the token after it, or 0.
@total fn md_list(j0: u64) -> u64 {
    let j = j0;
    let k = 0;
    while k < 4096 && j < MD_TOK16 fuel 4096 {
        if un_tk(j) != TK_IDENT {
            return 0;
        }
        if un_tp(j + 1, P_COMMA) == 0 {
            return j + 1;
        }
        j = j + 2;
        k = k + 1;
    }
    return 0;
}

// Whether name s is a local of the function whose tokens are [a, b) (its
// parameter or some "let s").
@total fn md_has_let(a: u64, b: u64, s: u64) -> u64 {
    let t = a;
    while t < b && t < MD_TOK16 fuel MAX_TOK {
        if md_iskw(t, S_LET) && un_tk(t + 1) == TK_IDENT && un_tv(t + 1) == s {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// ---- words and items ----

@total fn md_spell(y: u64, k: u64) -> u64 {
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    let i = 0;
    let w = 0;
    let ws = 0;
    while i < 160 fuel 160 {
        let c = md_text[i];
        if c == 0 {
            return 0;
        }
        if c == ' ' && ws <= i {
            if w == k {
                let n = i - ws;
                if sym_len[y] != n {
                    return 0;
                }
                let b = sym_start[y];
                if b >= POOL_CAP - 160 {
                    return 0;
                }
                let j = 0;
                while j < n && j < 160 fuel 160 {
                    let q = ws + j;
                    if q >= 160 {
                        return 0;
                    }
                    if sym_pool[b + j] != md_text[q] {
                        return 0;
                    }
                    j = j + 1;
                }
                return 1;
            }
            if w < 64 {
                w = w + 1;
            }
            ws = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Before pass 1 (gn_scan): the words' symbols.
@total fn md_words() -> u64 {
    let y = S_NW_LAST + 1;
    while y < n_sym && y < SYM_CAP fuel SYM_CAP {
        let k = 0;
        while k < MW_N fuel MW_N {
            if md_w[k] == 0 && md_spell(y, k) {
                md_w[k] = y + 1;
            }
            k = k + 1;
        }
        y = y + 1;
    }
    return 0;
}

@total fn md_isw(t: u64, k: u64) -> u64 {
    if k >= 24 {
        fail_at(1, 0);
    }
    let w = md_w[k];
    return w != 0 && un_tk(t) == TK_IDENT && un_tv(t) == w - 1;
}

// "region R allocs by f, g ends by e;" at t: its length in tokens, else 0.
@total fn md_region_at(t: u64) -> u64 {
    if t >= MD_TOK16 || md_w[MW_REGION] == 0 || md_isw(t, MW_REGION) == 0 || un_tk(t + 1) != TK_IDENT {
        return 0;
    }
    if md_isw(t + 2, MW_ALLOCS) == 0 || md_isw(t + 3, MW_BY) == 0 {
        return 0;
    }
    let j = md_list(t + 4);
    if j == 0 || j >= MD_TOK16 || md_isw(j, MW_ENDS) == 0 || md_isw(j + 1, MW_BY) == 0 || un_tk(j + 2) != TK_IDENT || un_tp(j + 3, P_SEMI) == 0 {
        return 0;
    }
    if j < t {
        return 0;
    }
    let d = j - t;
    return d + 4;
}

// "type T = u64 where self OP X (&& self OP X)*;" at t: its length, else 0.
@total fn md_type_at(t: u64) -> u64 {
    if t >= MD_TOK16 || md_w[MW_TYPE] == 0 || md_isw(t, MW_TYPE) == 0 || un_tk(t + 1) != TK_IDENT || un_tp(t + 2, P_EQ) == 0 {
        return 0;
    }
    if md_iskw(t + 3, S_U64) == 0 || md_isw(t + 4, MW_WHERE) == 0 {
        return 0;
    }
    let j = t + 5;
    let k = 0;
    while k < 8 && j < MD_TOK16 fuel 8 {
        if md_isw(j, MW_SELF) == 0 || un_tk(j + 1) != TK_P {
            return 0;
        }
        let op = un_tv(j + 1);
        if op != P_LT && op != P_LE && op != P_GT && op != P_GE {
            return 0;
        }
        if un_tk(j + 2) != TK_NUM && un_tk(j + 2) != TK_IDENT {
            return 0;
        }
        if un_tp(j + 3, P_SEMI) && j >= t {
            let d = j - t;
            return d + 4;
        }
        if un_tp(j + 3, P_ANDAND) == 0 {
            return 0;
        }
        j = j + 4;
        k = k + 1;
    }
    return 0;
}

// An item of this file at t (top level): its length, else 0. parse.tl's
// decls skips it; md_scan reads it.
@total fn md_item_at(t: u64) -> u64 {
    let n = md_region_at(t);
    if n != 0 {
        return n;
    }
    return md_type_at(t);
}

@total fn md_region_decl(t: u64) -> u64 {
    let r = md_nreg;
    let line = md_line(t);
    if r >= MD_REG_MAX || t >= MD_TOK16 {
        fail_at(190, line);
    }
    let n = md_sym(t + 1);
    if n <= S_NW_LAST || md_rof[n] != 0 {
        fail_at(190, line);
    }
    md_rof[n] = r + 1;
    md_rtok[r] = t;
    let bit = 1 << r;
    let j = t + 4;
    let it = 0;
    while it < 4096 && j < MD_TOK16 && un_tk(j) == TK_IDENT fuel 4096 {
        let s = md_sym(j);
        md_ralloc[s] = md_ralloc[s] | bit;
        if un_tp(j + 1, P_COMMA) == 0 {
            // ends by e
            let e = md_sym(j + 3);
            md_rend[e] = md_rend[e] | bit;
            md_nreg = r + 1;
            return 0;
        }
        j = j + 2;
        it = it + 1;
    }
    fail_at(190, line);
    return 0;
}

// A refined type's name: a unit (tl0c/units.tl) of the refinement's index.
@total fn md_type_decl(t: u64) -> u64 {
    let r = md_nty;
    let line = md_line(t);
    if r >= MD_TY_MAX || t >= MD_TOK16 {
        fail_at(190, line);
    }
    let n = md_sym(t + 1);
    if n <= S_NW_LAST || un_kind[n] != 0 || md_tyof[n] != 0 {
        fail_at(190, line);
    }
    un_kind[n] = 1;
    md_tyof[n] = r + 1;
    md_ttok[r] = t;
    md_nty = r + 1;
    return 0;
}

// gn_scan (before pass 1): the words, then the region and type items.
@total fn md_scan() -> u64 {
    md_words();
    if md_w[MW_REGION] == 0 && md_w[MW_TYPE] == 0 {
        return 0;
    }
    let d = 0;
    let t = 0;
    let skip = 0;
    while t < MD_TOK16 && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if t >= skip {
            if un_tp(t, P_LB) {
                if d < MAX_TOK {
                    d = d + 1;
                }
            } else if un_tp(t, P_RB) && d > 0 {
                d = d - 1;
            } else if d == 0 {
                let len = md_region_at(t);
                if len > 0 {
                    md_region_decl(t);
                    skip = t + len;
                } else {
                    len = md_type_at(t);
                    if len > 0 {
                        md_type_decl(t);
                        skip = t + len;
                    }
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// ---- attributes (safety.tl sf_attrs, words 24 mode, 25 atomic, 26 zero_alloc, 27 ghost) ----

@total fn md_attr(k: u64) -> u64 {
    let tq = tp;
    if tq >= MD_TOK16 {
        fail_at(1, 0);
    }
    if k == 0 || k == 3 {
        if un_tp(tq, P_LP) == 0 || un_tp(tq + 1, P_RP) {
            t0_fail(60);
        }
        if k == 0 {
            md_pmode = tq + 2;
        } else {
            md_pghost = tq + 2;
        }
        tp = md_match(tq) + 1;
        return 0;
    }
    if k == 1 {
        md_patomic = 1;
        return 0;
    }
    md_pza = 1;
    if un_tp(tq, P_LP) {
        if md_isw(tq + 1, MW_STRICT) && un_tp(tq + 2, P_RP) {
            md_pza = 2;
        } else if md_isw(tq + 1, MW_RELAXED) && un_tp(tq + 2, P_RP) {
            md_pza = 1;
        } else {
            t0_fail(60);
        }
        tp = tq + 3;
    }
    return 0;
}

@total fn md_reset_p() -> u64 {
    md_pmode = 0;
    md_patomic = 0;
    md_pza = 0;
    md_pghost = 0;
    return 0;
}

// Whether a pending @mode (with no fn-only attribute) may stand before the
// var at j (gens.tl gn_want).
@total fn md_want(j: u64) -> u64 {
    if md_pmode == 0 || md_patomic != 0 || md_pza != 0 || md_pghost != 0 {
        return 0;
    }
    return md_iskw(j, S_VAR);
}

// The contention word at t: its bits + 1 (0: not one).
@total fn md_con_word(t: u64) -> u64 {
    if md_isw(t, MW_UNCONT) {
        return 1;
    }
    if md_isw(t, MW_SHARED) {
        return MD_CONS + 1;
    }
    if md_isw(t, MW_CONT) {
        return MD_CONC + 1;
    }
    return 0;
}

@total fn md_attr_var(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if md_patomic != 0 || md_pza != 0 || md_pghost != 0 {
        t0_fail(60);
    }
    if md_pmode != 0 {
        let t = md_pmode - 1;
        let c = md_con_word(t);
        if c == 0 || un_tp(t + 1, P_RP) == 0 {
            fail_at(190, md_line(t));
        }
        md_vmode[name] = c - 1;
        md_ncon = md_inc(md_ncon);
    }
    md_reset_p();
    return 0;
}

@total fn md_attr_const(name: u64) -> u64 {
    if md_pmode != 0 || md_patomic != 0 || md_pza != 0 || md_pghost != 0 {
        t0_fail(60);
    }
    return 0;
}

@total fn md_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    md_fmode[name] = md_pmode;
    md_fatomic[name] = md_patomic != 0;
    md_fza[name] = md_pza & 3;
    md_fghost[name] = md_pghost;
    if md_pmode != 0 {
        md_nmode = md_inc(md_nmode);
    }
    if md_patomic != 0 {
        md_natomic = md_inc(md_natomic);
    }
    if md_pza != 0 {
        md_nza = md_inc(md_nza);
    }
    md_reset_p();
    return 0;
}

@total fn md_inc(v: u64) -> u64 {
    if v >= T0_U64_MAX {
        fail_at(1, 0);
    }
    return v + 1;
}

// ---- declared modes, before code (gens.tl gn_layout) ----

// The mode words at j (until "," or ")"): md_dv the bits, md_dd the axes.
var md_dv: u64;
var md_dd: u64;
@total fn md_words_at(j0: u64) -> u64 {
    if j0 >= MD_TOK16 {
        fail_at(1, 0);
    }
    let j = j0;
    let v = 0;
    let d = 0;
    let it = 0;
    while it < 16 && un_tk(j) == TK_IDENT fuel 16 {
        let c = md_con_word(j);
        if c != 0 {
            if (d & MDD_CON) != 0 {
                fail_at(190, md_line(j));
            }
            v = v | (c - 1);
            d = d | MDD_CON;
        } else if md_isw(j, MW_LOCAL) || md_isw(j, MW_GLOBAL) {
            if (d & MDD_LOC) != 0 {
                fail_at(190, md_line(j));
            }
            if md_isw(j, MW_LOCAL) {
                v = v | MD_LOC;
            }
            d = d | MDD_LOC;
        } else if md_isw(j, MW_UNIQUE) || md_isw(j, MW_ALIASED) {
            if (d & MDD_UNIQ) != 0 {
                fail_at(190, md_line(j));
            }
            if md_isw(j, MW_UNIQUE) {
                v = v | MD_UNIQ;
            }
            d = d | MDD_UNIQ;
        } else if md_isw(j, MW_ONCE) || md_isw(j, MW_MANY) {
            if (d & MDD_LIN) != 0 {
                fail_at(190, md_line(j));
            }
            if md_isw(j, MW_ONCE) {
                v = v | MD_ONCE;
            }
            d = d | MDD_LIN;
        } else {
            fail_at(190, md_line(j));
        }
        j = j0 + it + 1;
        it = it + 1;
    }
    if j == j0 || (un_tp(j, P_COMMA) == 0 && un_tp(j, P_RP) == 0) {
        fail_at(190, md_line(j0));
    }
    md_dv = v;
    md_dd = d;
    return j;
}

// Whether the type at token t is a linear session state (a state with a
// transition out: tl0c/session.tl's tokens).
@total fn md_linear_ty(t: u64) -> u64 {
    if t == 0 || un_tk(t) != TK_IDENT {
        return 0;
    }
    let y = md_sym(t);
    return un_kind[y] == 3 && ses_lin(y + 1);
}

// The parameter symbol p's index among function i's (md_psym): SF_NONE.
@total fn md_find_param(np: u64, p: u64) -> u64 {
    let q = 0;
    while q < np && q < 256 fuel 256 {
        if md_psym[q] == p {
            return q;
        }
        q = q + 1;
    }
    return SF_NONE;
}

// Function i's @mode and @ghost lists and refined parameters.
@total fn md_fn_layout(i: u64) -> u64 {
    let s = md_fs(i);
    let np = md_params(i);
    let b = md_npm;
    if b >= MD_PM - 256 {
        t0_lim(7);
    }
    md_pmb[s] = b + 1;
    md_nreal[s] = np;
    let k = 0;
    while k < np && k < 256 fuel 256 {
        md_pmv[b + k] = 0;
        md_pmd[b + k] = 0;
        // a refined type
        let ty = md_ptype(i, k);
        let r = 0;
        if ty != 0 && un_tk(ty) == TK_IDENT {
            r = md_tyof[md_sym(ty)];
        }
        md_pty[b + k] = r;
        if r != 0 {
            md_fref[s] = 1;
        }
        k = k + 1;
    }
    md_npm = b + np;
    let t = md_fmode[s];
    if t != 0 {
        md_mode_list(i, s, t - 1, np, b);
    }
    let g = md_fghost[s];
    if g != 0 {
        md_ghost_list(s, g - 1, np);
    }
    return 0;
}

// @mode(p: words, ..., return: words) of function s (index i).
@total fn md_mode_list(i: u64, s: u64, t: u64, np: u64, b: u64) -> u64 {
    if s >= SYM_CAP || b >= MD_PM {
        fail_at(1, 0);
    }
    let j = t;
    let it = 0;
    while it < 256 && j < MD_TOK16 fuel 256 {
        if un_tk(j) != TK_IDENT || un_tp(j + 1, P_COLON) == 0 {
            fail_at(190, md_line(j));
        }
        let p = md_sym(j);
        let e = md_words_at(j + 2);
        if p == S_RETURN {
            if (md_dd & (MDD_UNIQ | MDD_LIN)) != 0 {
                fail_at(190, md_line(j));
            }
            md_rmv[s] = md_dv;
            md_rmd[s] = md_dd & 3;
        } else {
            let found = md_find_param(np, p);
            if found >= 256 {
                fail_at(190, md_line(j));
            }
            let ix = b + found;
            if ix >= MD_PM {
                fail_at(1, 0);
            }
            md_pmv[ix] = md_dv;
            md_pmd[ix] = md_dd & 15;
            if (md_dv & MD_UNIQ) != 0 {
                // unique only on a span parameter
                if md_span_len_tok(s, p) == 0 {
                    fail_at(190, md_line(j));
                }
                md_funiq[s] = 1;
            }
            if (md_dd & MDD_LIN) != 0 {
                let lin = md_linear_ty(md_ptype(i, found));
                if ((md_dv & MD_ONCE) != 0) != lin {
                    fail_at(190, md_line(j));
                }
            }
        }
        if un_tp(e, P_RP) {
            return 0;
        }
        if e >= MD_TOK16 {
            fail_at(1, 0);
        }
        j = e + 1;
        it = it + 1;
    }
    return 0;
}

// @ghost(p, q, ...) of function s: their bits, and the real count.
@total fn md_ghost_list(s: u64, t: u64, np: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let j = t;
    let m = 0;
    let it = 0;
    while it < 64 && j < MD_TOK16 fuel 64 {
        if un_tk(j) != TK_IDENT {
            fail_at(190, md_line(j));
        }
        let k = md_find_param(np, md_sym(j));
        if k >= 64 {
            fail_at(190, md_line(j));
        }
        if ((m >> k) & 1) != 0 {
            fail_at(190, md_line(j));
        }
        m = m | (1 << k);
        md_nghost = md_inc(md_nghost);
        if un_tp(j + 1, P_RP) {
            md_gmask[s] = m;
            let n = 0;
            let q = 0;
            while q < np && q < 64 fuel 64 {
                if ((m >> q) & 1) == 0 {
                    n = md_inc(n);
                }
                q = q + 1;
            }
            md_nreal[s] = n;
            return 0;
        }
        if un_tp(j + 1, P_COMMA) == 0 {
            fail_at(190, md_line(j));
        }
        j = j + 2;
        it = it + 1;
    }
    fail_at(190, md_line(t));
    return 0;
}

// A refined type's bounds from its "self OP X" atoms (consts are known now).
@total fn md_ty_bounds(r: u64) -> u64 {
    if r >= MD_TY_MAX {
        fail_at(1, 0);
    }
    let t = md_ttok[r];
    if t >= MD_TOK16 {
        fail_at(1, 0);
    }
    let lo = 0;
    let hi = T0_U64_MAX;
    let j = t + 5;
    let k = 0;
    while k < 8 && j < MD_TOK16 fuel 8 {
        let op = un_tv(j + 1);
        let v = t0_cval(j + 2);
        if t0_cv_ok == 0 {
            fail_at(190, md_line(j));
        }
        if op == P_LT {
            if v == 0 {
                fail_at(190, md_line(j));
            }
            if v - 1 < hi {
                hi = v - 1;
            }
        } else if op == P_LE {
            if v < hi {
                hi = v;
            }
        } else if op == P_GT {
            if v >= T0_U64_MAX {
                fail_at(190, md_line(j));
            }
            if v + 1 > lo {
                lo = v + 1;
            }
        } else if v > lo {
            lo = v;
        }
        if un_tp(j + 3, P_SEMI) {
            if lo > hi {
                fail_at(190, md_line(t));
            }
            md_tlo[r] = lo;
            md_thi[r] = hi;
            return 0;
        }
        j = j + 4;
        k = k + 1;
    }
    fail_at(190, md_line(t));
    return 0;
}

@total fn md_layout() -> u64 {
    let r = 0;
    while r < md_nty && r < MD_TY_MAX fuel MD_TY_MAX {
        md_ty_bounds(r);
        r = r + 1;
    }
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        md_fn_layout(i);
        i = i + 1;
    }
    return 0;
}

// The declared mode of parameter k of function s (0 none), and its axes.
@total fn md_pv(s: u64, k: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let b = md_pmb[s];
    if b == 0 || k >= fn_np[s] || k >= 256 || b > MD_PM - 256 {
        return 0;
    }
    return md_pmv[b - 1 + k];
}

@total fn md_pd(s: u64, k: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let b = md_pmb[s];
    if b == 0 || k >= fn_np[s] || k >= 256 || b > MD_PM - 256 {
        return 0;
    }
    return md_pmd[b - 1 + k];
}

// Parameter k of function s's refined type + 1 (0: none).
@total fn md_pr(s: u64, k: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let b = md_pmb[s];
    if b == 0 || k >= fn_np[s] || k >= 256 || b > MD_PM - 256 {
        return 0;
    }
    return md_pty[b - 1 + k];
}

// ---- @span lists (tl0c/region.tl's rg_spn) ----

// Pair k of s's @span list: md_sp the parameter symbol, md_sl the length
// token, md_sk its scale (1 without "* K"). 0 when there is none.
var md_sp: u64;
var md_sl: u64;
var md_sk: u64;
@total fn md_span_pair(s: u64, k: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let j = rg_spn[s];
    if j == 0 {
        return 0;
    }
    let n = 0;
    while n < 64 && j < MD_TOK16 fuel 64 {
        if un_tk(j) != TK_IDENT || un_tp(j + 1, P_COMMA) == 0 {
            return 0;
        }
        md_sp = md_sym(j);
        md_sl = j + 2;
        md_sk = 1;
        let e = j + 3;
        if un_tp(e, P_STAR) {
            let kv = t0_cval(e + 1);
            if t0_cv_ok == 0 {
                return 0;
            }
            md_sk = kv;
            e = e + 2;
        }
        if n == k {
            return md_sp != S_RETURN;
        }
        if un_tp(e, P_COMMA) == 0 {
            return 0;
        }
        j = e + 1;
        n = n + 1;
    }
    return 0;
}

// The length token + 1 of s's span parameter p (0: p has no span).
@total fn md_span_len_tok(s: u64, p: u64) -> u64 {
    let k = 0;
    while k < 64 && md_span_pair(s, k) fuel 64 {
        if md_sp == p {
            return md_sl + 1;
        }
        k = k + 1;
    }
    return 0;
}

// ---- the engine: locals' modes inferred, then every sink checked ----

// Per local of the function being scanned: whether it is one, its mode
// bits (md_lv) and the parameters it derives from (md_lp, bit k).
var md_isl: [u8; SYM_CAP];
var md_lv: [u64; SYM_CAP];
var md_lp: [u64; SYM_CAP];
var md_lst: [u64; MD_LOC_MAX];
@capacity(MD_LOC_MAX, fatal) var md_nl: u64;
var md_cur: u64;                 // the function being scanned (fl index)
var md_ev: u64;                  // md_expr's result: mode bits
var md_ep: u64;                  // and parameter bits

@total fn md_pbit(k: u64) -> u64 {
    if k >= 63 {
        return 1 << 63;
    }
    return 1 << k;
}

// A stage (1 const .. 6 dynamic) as its down-closed mask.
@total fn md_stm(st: u64) -> u64 {
    if st == 0 || st > 6 {
        return 0;
    }
    return (1 << st) - 1;
}

@total fn md_local(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if md_isl[n] == 0 {
        let c = md_nl;
        if c >= MD_LOC_MAX {
            t0_lim(7);
            return 0;
        }
        md_lst[c] = n;
        md_nl = c + 1;
        md_isl[n] = 1;
        md_lv[n] = 0;
        md_lp[n] = 0;
    }
    return 0;
}

@total fn md_locals_clear() -> u64 {
    let k = 0;
    while md_nl > 0 && k < MD_LOC_MAX fuel MD_LOC_MAX {
        let c = md_nl - 1;
        md_nl = c;
        if c >= MD_LOC_MAX {
            fail_at(1, 0);
        }
        let n = md_lst[c];
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        md_isl[n] = 0;
        md_lv[n] = 0;
        md_lp[n] = 0;
        k = k + 1;
    }
    return 0;
}

// gens.tl's declared stage of parameter k of function s.
@total fn md_pstage(s: u64, k: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let b = gn_pstb[s];
    if b == 0 || k >= fn_np[s] || k >= 256 || b > 1048576 - 256 {
        return 0;
    }
    return gn_psv[b - 1 + k];
}

// The declared mode bits a parameter starts with: its stage and contention
// (locality and uniqueness are carried by its parameter bit).
@total fn md_param_bits(s: u64, k: u64) -> u64 {
    return (md_pv(s, k) & MD_CONC) | md_stm(md_pstage(s, k));
}

// A call's result: its declared stage (gens), locality (an allocator of a
// region is local to it; a result declared local carries its arguments'
// locality, added by md_expr) and contention.
@total fn md_callres(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let v = md_stm(gn_rst[s]);
    let r = md_ralloc[s];
    if r != 0 {
        v = v | (r << 8);
    }
    return v | (md_rmv[s] & MD_CONC);
}

@total fn md_retloc(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return (md_rmd[s] & MDD_LOC) != 0 && (md_rmv[s] & MD_LOC) != 0;
}

// The mode of the expression tokens [a, b) of the function being scanned:
// the join of what it names. A load's value is data (no locality, no
// contention: memory never holds a local pointer, 191, nor a contended one,
// 195), a call's is its declared result; a call with no declared result
// stage joins its arguments' stages (gens.tl's rule).
@total fn md_expr(a: u64, b: u64) -> u64 {
    return md_expr_d(MD_DEP, a, b);
}

@rec(MD_DEP) fn md_expr_d(dep: u64, a: u64, b: u64) -> u64 {
    if dep == 0 {
        fail_at(1, 0);
    }
    if b > MD_TOK16 {
        fail_at(1, 0);
    }
    let v = 0;
    let p = 0;
    let t = a;
    let skip = 0;
    while t < b fuel MAX_TOK {
        if t >= skip {
            let k = un_tk(t);
            if k == TK_NUM || k == TK_STR {
                v = v | 1;
            } else if k == TK_IDENT && (t == 0 || un_tp(t - 1, P_DOT) == 0) {
                let s = md_sym(t);
                if un_tp(t + 1, P_LP) {
                    let r = md_match(t + 1);
                    skip = r + 1;
                    if sf_user(s) {
                        v = v | md_callres(s);
                        let lr = md_retloc(s);
                        if gn_rst[s] == 0 || lr {
                            md_expr_d(dep - 1, t + 2, r);
                            if gn_rst[s] == 0 {
                                v = v | (md_ev & MD_STG);
                            }
                            if lr {
                                v = v | (md_ev & MD_LOC);
                                p = p | md_ep;
                            }
                        }
                    } else {
                        md_expr_d(dep - 1, t + 2, r);
                        if s == S_LOAD64 || s == S_LOAD8 || s == S_ARENA || s == S_MMAP {
                            v = v | (md_ev & MD_STG);
                        } else {
                            v = v | md_ev;
                            p = p | md_ep;
                        }
                    }
                } else if md_isl[s] {
                    v = v | md_lv[s];
                    p = p | md_lp[s];
                } else if cn_def[s] {
                    v = v | 1;
                } else if gv_def[s] {
                    v = v | md_stm(gn_vstage[s]);
                    if un_tp(t + 1, P_LS) == 0 {
                        v = v | md_vmode[s];
                    }
                }
            }
        }
        t = t + 1;
    }
    md_ev = v;
    md_ep = p;
    return v;
}

// Function i's locals: its parameters (bit k, their declared modes) and
// lets, then their modes joined over every assignment, to a fixed point
// (at most 16 rounds, as gens.tl's stage flow).
@total fn md_begin(i: u64) -> u64 {
    md_locals_clear();
    md_cur = i;
    let s = md_fs(i);
    let np = md_params(i);
    let k = 0;
    while k < np && k < 256 fuel 256 {
        let n = md_psym[k];
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        md_local(n);
        md_lv[n] = md_param_bits(s, k);
        md_lp[n] = md_pbit(k);
        k = k + 1;
    }
    let bs = md_bs(i);
    let be = md_be(i);
    let t = bs;
    while t < be fuel MAX_TOK {
        if md_iskw(t, S_LET) && md_isid(t + 1) {
            md_local(md_sym(t + 1));
        }
        t = t + 1;
    }
    let ch = 1;
    let round = 0;
    while ch && round < 16 fuel 16 {
        ch = 0;
        t = bs;
        while t < be fuel MAX_TOK {
            let n = SYM_CAP;
            let e0 = 0;
            if md_iskw(t, S_LET) && md_isid(t + 1) {
                n = md_sym(t + 1);
                e0 = sf_find_p(t, P_EQ);
                if e0 >= MD_TOK16 {
                    fail_at(1, 0);
                }
                e0 = e0 + 1;
            } else if md_assign_eq(t) == t + 1 && md_isl[md_sym(t)] {
                n = md_sym(t);
                e0 = t + 2;
            }
            if n < SYM_CAP {
                md_expr(e0, md_arg_end(e0, be));
                if (md_lv[n] | md_ev) != md_lv[n] || (md_lp[n] | md_ep) != md_lp[n] {
                    md_lv[n] = md_lv[n] | md_ev;
                    md_lp[n] = md_lp[n] | md_ep;
                    ch = 1;
                }
            }
            t = t + 1;
        }
        round = round + 1;
    }
    return 0;
}

// Submoding: a <= b on every axis.
@total fn md_leq(a: u64, b: u64) -> u64 {
    return (a & not(b)) == 0;
}

// ---- the stage axis (gens.tl's @stage, error 156) ----

// A value of mode v where stage d is declared: 156 unless v's stage <= d.
@total fn md_stage_fail(v: u64, d: u64, line: u64) -> u64 {
    let ns = gn_nsites;
    if ns >= MAX_TOK {
        fail_at(1, 0);
    }
    gn_nsites = ns + 1;
    if md_leq(v & MD_STG, md_stm(d)) == 0 {
        sf_viol(156, line);
    }
    return 0;
}

// Function i's stage flows: locals joined over their assignments, then
// every sink with a declared stage (an argument for a staged parameter, a
// return of a function with a declared result stage, a store to a staged
// global). gens.tl gn_check calls it where gn_stages ran.
@total fn md_stage_flow(i: u64) -> u64 {
    md_begin(i);
    let s = md_fs(i);
    let bs = md_bs(i);
    let be = md_be(i);
    let rs = gn_rst[s];
    let t = bs;
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT {
            let c = md_sym(t);
            let line = md_line(t);
            if un_tp(t + 1, P_LP) && sf_user(c) && gn_fstage[c] != 0 {
                let r = md_match(t + 1);
                let j = t + 2;
                let a = 0;
                while j < r && a < 4096 fuel 4096 {
                    let e = md_arg_end(j, r);
                    let d = md_pstage(c, a);
                    if d != 0 {
                        md_stage_fail(md_expr(j, e), d, line);
                    }
                    j = e + 1;
                    a = a + 1;
                }
            } else if c == S_RETURN && rs != 0 {
                md_stage_fail(md_expr(t + 1, md_arg_end(t + 1, be)), rs, line);
            } else {
                let eq = md_assign_eq(t);
                if eq != 0 && md_isl[c] == 0 && gv_def[c] && gn_vstage[c] != 0 {
                    let v = md_expr(eq + 1, md_arg_end(eq + 1, be));
                    if eq != t + 1 && eq > 0 {
                        v = v | md_expr(t + 2, eq - 1);
                    }
                    md_stage_fail(v, gn_vstage[c], line);
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// ---- locality, contention and uniqueness: md_check from sf_check ----

var md_esc: [u64; SF_FN];        // fn: the parameters that may escape (bit k)
var md_rch: [u8; SF_FN];         // fn: bit r, it may reach region r's ender
var md_dlp: u64;                 // the scanned function's parameters declared local (bits)
var md_sum: u64;                 // 1 while summarising (no errors)
var md_new: u64;                 // escapes found by the summary
var md_onloc: u64;               // locality is checked (a region is declared)
var md_oncon: u64;               // contention is checked

// The scanned function's declared-local parameter bits.
@total fn md_dloc(i: u64) -> u64 {
    let s = md_fs(i);
    let np = fn_np[s];
    let m = 0;
    let k = 0;
    while k < np && k < 256 fuel 256 {
        if (md_pd(s, k) & MDD_LOC) != 0 && (md_pv(s, k) & MD_LOC) != 0 {
            m = m | md_pbit(k);
        }
        k = k + 1;
    }
    return m;
}

// An escape: a value of mode v and parameter bits p reaches a place that
// outlives every region (191 when it is local; in a summary, the
// parameters it derives from escape).
@total fn md_escape(v: u64, p: u64, line: u64) -> u64 {
    if md_onloc == 0 {
        return 0;
    }
    if md_sum {
        md_new = md_new | (p & not(md_dlp));
        return 0;
    }
    md_nloc = md_inc(md_nloc);
    if (v & MD_LOC) != 0 || (p & md_dlp) != 0 {
        sf_viol(191, line);
    }
    return 0;
}

// Whether the scanned function is an @atomic accessor.
@total fn md_atomic_cur() -> u64 {
    return md_fatomic[md_fs(md_cur)] != 0;
}

// A contended value into a place that allows only the bits d (195).
@total fn md_con_into(v: u64, d: u64, line: u64) -> u64 {
    if md_oncon == 0 || md_sum {
        return 0;
    }
    md_ncon = md_inc(md_ncon);
    if md_leq(v & MD_CONC, d & MD_CONC) == 0 {
        sf_viol(195, line);
    }
    return 0;
}

// A load (st 0) or store (st 1) through an address of mode v: 194 for a
// contended one, or a store through a shared one, outside @atomic.
@total fn md_con_access(v: u64, st: u64, line: u64) -> u64 {
    if md_oncon == 0 || md_sum || md_atomic_cur() {
        return 0;
    }
    let c = v & MD_CONC;
    md_ncon = md_inc(md_ncon);
    if c == MD_CONC || (c != 0 && st) {
        sf_viol(194, line);
    }
    return 0;
}

// Whether function index c may reach an ender of a region in the bits r.
@total fn md_reaches(c: u64, r: u64) -> u64 {
    if c >= SF_FN {
        fail_at(1, 0);
    }
    return (md_rch[c] & r) != 0;
}

// The region bits of a value's locality (unshifted), and every region's.
@total fn md_regs(v: u64) -> u64 {
    return (v & MD_LOC) >> 8;
}

@total fn md_allregs() -> u64 {
    let n = md_nreg;
    if n > MD_REG_MAX {
        fail_at(1, 0);
    }
    return (1 << n) - 1;
}

// The call whose callee is s at t, "(" at t + 1 and ")" at r: its arguments
// against the callee's parameter modes.
@total fn md_call(s: u64, t: u64, r: u64) -> u64 {
    let line = md_line(t);
    let user = sf_user(s);
    let c = 0;
    if user {
        c = sf_fn_of(s);
    }
    if r >= MD_TOK16 {
        fail_at(1, 0);
    }
    let j = t + 2;
    let k = 0;
    while j < r && k < 4096 fuel 4096 {
        let e = md_arg_end(j, r);
        md_expr(j, e);
        let v = md_ev;
        let p = md_ep;
        if user {
            let pd = md_pd(s, k);
            let pv = md_pv(s, k);
            if md_onloc {
                let dl = (pd & MDD_LOC) != 0 && (pv & MD_LOC) != 0;
                let dg = (pd & MDD_LOC) != 0 && (pv & MD_LOC) == 0;
                if dg || (dl == 0 && (md_esc[c] & md_pbit(k)) != 0) {
                    md_escape(v, p, line);
                }
                // 192: a local value handed to a call that may end its
                // region, unless the callee declares it local (it checks
                // its own reads then)
                if dl == 0 && md_sum == 0 {
                    let rr = md_regs(v);
                    if (p & md_dlp) != 0 {
                        rr = rr | md_allregs();
                    }
                    if rr != 0 && md_reaches(c, rr) {
                        sf_viol(192, line);
                    }
                }
            }
            // an @atomic accessor hands its contended words to raw helpers
            // (span_ld64): its body is the audited boundary
            if md_atomic_cur() == 0 {
                md_con_into(v, pv, line);
            }
        } else if s == S_STORE64 || s == S_STORE8 {
            if k == 0 {
                md_con_access(v, 1, line);
            } else {
                md_escape(v, p, line);
                md_con_into(v, 0, line);
            }
        } else if s == S_LOAD64 || s == S_LOAD8 {
            if k == 0 {
                md_con_access(v, 0, line);
            }
        } else if s == S_SYSCALL6 || s == S_CALL2 || s == S_MPROTECT || s == S_WRITE || s == S_READ {
            // a raw address handed to the kernel or an indirect call:
            // contended memory only from @atomic code
            md_con_access(v, 1, line);
            if s == S_CALL2 {
                md_escape(v, p, line);
            }
        }
        j = e + 1;
        k = k + 1;
    }
    return 0;
}

// Function i's sinks for locality and contention (md_sum: summary only).
@total fn md_sinks(i: u64) -> u64 {
    md_begin(i);
    let s = md_fs(i);
    md_dlp = md_dloc(i);
    let bs = md_bs(i);
    let be = md_be(i);
    let rloc = md_retloc(s);
    let t = bs;
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && (t == 0 || un_tp(t - 1, P_DOT) == 0) {
            let c = md_sym(t);
            let line = md_line(t);
            if un_tp(t + 1, P_LP) {
                md_call(c, t, md_match(t + 1));
            } else if c == S_RETURN {
                let e = md_arg_end(t + 1, be);
                md_expr(t + 1, e);
                let v = md_ev;
                let p = md_ep;
                if rloc {
                    // a local result carries its arguments' locality only:
                    // nothing local from elsewhere
                    if md_onloc && md_sum == 0 && (v & MD_LOC) != 0 {
                        sf_viol(191, line);
                    }
                } else {
                    md_escape(v, p, line);
                }
                // an @atomic accessor's declared result is its claim (an
                // owned slice of shared memory is uncontended to its owner)
                if md_atomic_cur() == 0 || (md_rmd[s] & MDD_CON) == 0 {
                    md_con_into(v, md_rmv[s], line);
                }
            } else if md_isl[c] == 0 && gv_def[c] {
                let eq = md_assign_eq(t);
                if un_tp(t + 1, P_LS) && md_vmode[c] != 0 {
                    // an element of a contended (or shared) global array
                    md_con_access(md_vmode[c], eq != 0, line);
                }
                if eq != 0 {
                    md_expr(eq + 1, md_arg_end(eq + 1, be));
                    let v = md_ev;
                    let p = md_ep;
                    md_escape(v, p, line);
                    md_con_into(v, md_vmode[c], line);
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Which functions may reach each region's ender (call-graph closure).
@total fn md_reach() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        md_rch[i] = md_rend[md_fs(i)];
        i = i + 1;
    }
    let ch = 1;
    let round = 0;
    while ch && round < 4096 fuel 4096 {
        ch = 0;
        i = 0;
        while i < n_fl && i < SF_FN fuel SF_FN {
            let m = md_rch[i];
            let e = sf_ef[i];
            let ee = sf_eend(i);
            while e < ee fuel SF_MAXE {
                let y = sf_edge[e];
                if y >= SF_FN {
                    fail_at(1, 0);
                }
                m = m | md_rch[y];
                e = e + 1;
            }
            if m != md_rch[i] {
                md_rch[i] = m;
                ch = 1;
            }
            i = i + 1;
        }
        round = round + 1;
    }
    return 0;
}

// The escape summaries to a fixed point: a parameter escapes when it may
// reach a global, memory, a non-local result or an escaping parameter.
@total fn md_summaries() -> u64 {
    md_sum = 1;
    let ch = 1;
    let round = 0;
    while ch && round < 256 fuel 256 {
        ch = 0;
        let k = 0;
        while k < sf_nord && k < SF_FN fuel SF_FN {
            let i = sf_ord[k];
            if i >= SF_FN {
                fail_at(1, 0);
            }
            md_new = 0;
            md_sinks(i);
            if (md_esc[i] | md_new) != md_esc[i] {
                md_esc[i] = md_esc[i] | md_new;
                ch = 1;
            }
            k = k + 1;
        }
        round = round + 1;
    }
    md_sum = 0;
    return 0;
}

// 192: a read of a local value after a call that may reach its region's
// ender, with no new value since (text order; a loop whose body may reach
// the ender makes a value from before the loop stale throughout it).
@total fn md_stale(i: u64) -> u64 {
    let bs = md_bs(i);
    let be = md_be(i);
    let t = bs;
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && t > 0 && un_tp(t - 1, P_DOT) == 0 {
            let x = md_sym(t);
            let isdef = md_iskw(t - 1, S_LET);
            if md_isl[x] && isdef == 0 && md_assign_eq(t) != t + 1 {
                let rr = md_regs(md_lv[x]);
                if (md_lp[x] & md_dlp) != 0 {
                    rr = rr | md_allregs();
                }
                if rr != 0 && md_stale_at(i, x, t, rr) {
                    sf_viol(192, md_line(t));
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether a call in (a, b) may reach an ender of the regions rr (a call
// whose ")" comes at or after b is the one reading x in its arguments:
// those run before it).
@total fn md_ender_in(a: u64, b: u64, rr: u64) -> u64 {
    if a >= MD_TOK16 || b > MD_TOK16 {
        fail_at(1, 0);
    }
    let t = a + 1;
    while t < b fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && un_tp(t + 1, P_LP) && sf_user(md_sym(t)) {
            if md_reaches(sf_fn_of(md_sym(t)), rr) && md_match(t + 1) < b {
                return 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether the read of x at t is stale: the last definition of x before t
// (a let, an assignment, or the function's start for a parameter) and t
// have an ender call between them, or an enclosing loop that starts after
// that definition reaches an ender.
@total fn md_stale_at(i: u64, x: u64, t: u64, rr: u64) -> u64 {
    let bs = md_bs(i);
    if t > MD_TOK16 {
        fail_at(1, 0);
    }
    let d = bs;
    let j = bs;
    while j < t fuel MAX_TOK {
        if (md_iskw(j, S_LET) && md_isid(j + 1) && un_tv(j + 1) == x) || (md_isid(j) && un_tv(j) == x && md_assign_eq(j) == j + 1) {
            d = sf_find_p(j, P_SEMI);
        }
        j = j + 1;
    }
    if d >= t {
        return 0;
    }
    if md_ender_in(d, t, rr) {
        return 1;
    }
    // enclosing loops that start after d
    j = d;
    while j < t fuel MAX_TOK {
        if md_iskw(j, S_WHILE) {
            let lb = sf_find_p(j, P_LB);
            let le = md_match(lb);
            if lb < t && le > t && md_ender_in(j, le, rr) {
                return 1;
            }
        }
        j = j + 1;
    }
    return 0;
}

// ---- uniqueness: a unique span argument overlaps no other span argument ----

// An argument's address form: md_ab its root (a symbol + 1: a global array,
// a local holding a fresh allocation, a parameter), md_ak the root's kind
// (1 global array, 2 fresh, 3 parameter), md_as its offset's symbol (+ 1,
// 0 none) and md_ac the offset's constant.
var md_ab: u64;
var md_ak: u64;
var md_as: u64;
var md_ac: u64;

// A let x's initializer when x is a local assigned once (by its let, never
// after) in function i: the token after its "=", else 0.
@total fn md_stable_let(i: u64, x: u64) -> u64 {
    let bs = md_bs(i);
    let be = md_be(i);
    let at = 0;
    let n = 0;
    let t = bs;
    while t < be fuel MAX_TOK {
        if md_isid(t) && un_tv(t) == x && t > 0 {
            if md_iskw(t - 1, S_LET) {
                n = md_inc(n);
                at = t + 2;
            } else if md_assign_eq(t) == t + 1 {
                return 0;
            }
        }
        t = t + 1;
    }
    if n != 1 || at == 0 || un_tp(at - 1, P_EQ) == 0 {
        return 0;
    }
    return at;
}

// The form of the tokens [a, b): "X", "X + Y" or "X + Y + Z" (Y, Z a number,
// const or local), X a root or a stable local whose initializer has a form.
@total fn md_form(i: u64, a: u64, b: u64) -> u64 {
    return md_form_d(8, i, a, b);
}

@rec(8) fn md_form_d(dep: u64, i: u64, a: u64, b: u64) -> u64 {
    if dep == 0 || a >= b || b > MD_TOK16 || un_tk(a) != TK_IDENT {
        return 0;
    }
    let x = md_sym(a);
    let off_s = 0;
    let off_c = 0;
    let j = a + 1;
    let it = 0;
    while j < b && it < 2 fuel 2 {
        if un_tp(j, P_PLUS) == 0 || j + 1 >= b {
            return 0;
        }
        let y = j + 1;
        let v = t0_cval(y);
        if un_tk(y) == TK_NUM || (t0_cv_ok && md_isid(y) && md_isl[md_sym(y)] == 0) {
            if v > 0x100000000 || off_c > 0x100000000 {
                return 0;
            }
            off_c = off_c + v;
        } else if md_isid(y) && md_isl[md_sym(y)] && off_s == 0 {
            off_s = md_sym(y) + 1;
        } else {
            return 0;
        }
        j = j + 2;
        it = it + 1;
    }
    if j != b {
        return 0;
    }
    if md_isl[x] == 0 {
        if gv_def[x] && ty_kind[gv_ty[x]] == TYK_ARR {
            md_ab = x + 1;
            md_ak = 1;
            md_as = off_s;
            md_ac = off_c;
            return 1;
        }
        return 0;
    }
    if md_pidx(i, x) != SF_NONE {
        md_ab = x + 1;
        md_ak = 3;
        md_as = off_s;
        md_ac = off_c;
        return 1;
    }
    let at = md_stable_let(i, x);
    if at == 0 {
        return 0;
    }
    if at >= MD_TOK16 {
        return 0;
    }
    let e = md_arg_end(at, md_be(i));
    // a fresh allocation: arena_alloc(n), mmap(n) or a region's allocator
    if md_isid(at) && un_tp(at + 1, P_LP) && md_match(at + 1) + 1 == e {
        let f = md_sym(at);
        if f == S_ARENA || f == S_MMAP || md_ralloc[f] != 0 {
            md_ab = x + 1;
            md_ak = 2;
            md_as = off_s;
            md_ac = off_c;
            return 1;
        }
        return 0;
    }
    if md_form_d(dep - 1, i, at, e) == 0 {
        return 0;
    }
    if off_s != 0 && md_as != 0 {
        return 0;
    }
    if off_s != 0 {
        md_as = off_s;
    }
    let ac = md_ac;
    if ac > 0x100000000 || off_c > 0x100000000 {
        return 0;
    }
    md_ac = ac + off_c;
    return 1;
}

// A length (tokens [a, b) of an argument): md_ls its symbol + 1 (a local)
// or 0, md_lc its constant.
var md_ls: u64;
var md_lc: u64;
@total fn md_len(a: u64, b: u64) -> u64 {
    if b != a + 1 {
        return 0;
    }
    let v = t0_cval(a);
    if un_tk(a) == TK_NUM || (t0_cv_ok && md_isid(a) && md_isl[md_sym(a)] == 0) {
        md_ls = 0;
        md_lc = v;
        return 1;
    }
    if md_isid(a) && md_isl[md_sym(a)] {
        md_ls = md_sym(a) + 1;
        md_lc = 0;
        return 1;
    }
    return 0;
}

// Whether a + la <= b (symbolic offsets: a symbol + 1 and a constant each).
@total fn md_le(as1: u64, ac1: u64, ls1: u64, lc1: u64, bs1: u64, bc1: u64) -> u64 {
    if as1 != 0 && ls1 != 0 {
        return 0;
    }
    if as1 > SYM_CAP || ls1 > SYM_CAP || ac1 > 0x100000000 || lc1 > 0x100000000 {
        return 0;
    }
    if as1 + ls1 != bs1 {
        return 0;
    }
    return ac1 + lc1 <= bc1;
}

// Whether s's parameter of index k is declared unique.
@total fn md_puniq(s: u64, k: u64) -> u64 {
    return k != SF_NONE && (md_pv(s, k) & MD_UNIQ) != 0;
}

// Whether two span arguments (forms and lengths) are disjoint. Two roots
// of kind global array or fresh allocation with different names are
// different objects; a fresh allocation is disjoint from any parameter; the
// caller's own unique parameter is disjoint from its other span
// parameters; one root with offsets that end before the other begins.
@total fn md_disjoint(i: u64, ab: u64, ak: u64, as1: u64, ac: u64, als: u64, alc: u64, bb: u64, bk: u64, bs1: u64, bc: u64, bls: u64, blc: u64) -> u64 {
    if ab == bb {
        return md_le(as1, ac, als, alc, bs1, bc) || md_le(bs1, bc, bls, blc, as1, ac);
    }
    if (ak == 1 || ak == 2) && (bk == 1 || bk == 2) {
        return 1;
    }
    if (ak == 2 && bk == 3) || (ak == 3 && bk == 2) {
        return 1;
    }
    if ak == 3 && bk == 3 && ab != 0 && bb != 0 {
        let s = md_fs(i);
        let ua = md_puniq(s, md_pidx(i, ab - 1)) && md_span_len_tok(s, bb - 1) != 0;
        let ub = md_puniq(s, md_pidx(i, bb - 1)) && md_span_len_tok(s, ab - 1) != 0;
        return ua || ub;
    }
    return 0;
}

// The argument tokens of call (lp, rp) number k: md_xa, md_xb.
var md_xa: u64;
var md_xb: u64;
@total fn md_arg(lp: u64, rp: u64, k: u64) -> u64 {
    if rp > MD_TOK16 {
        fail_at(1, 0);
    }
    let j = lp + 1;
    let n = 0;
    while j < rp && n < 4096 fuel 4096 {
        let e = md_arg_end(j, rp);
        if n == k {
            md_xa = j;
            md_xb = e;
            return 1;
        }
        j = e + 1;
        n = n + 1;
    }
    return 0;
}

// The argument for span pair q of callee c at call (lp, rp): its form and
// length into the md_q* globals; 0 when either has none.
var md_qb: u64;
var md_qk: u64;
var md_qs: u64;
var md_qc: u64;
var md_qls: u64;
var md_qlc: u64;
@total fn md_span_arg(i: u64, c: u64, q: u64, lp: u64, rp: u64) -> u64 {
    if md_span_pair(c, q) == 0 {
        return 0;
    }
    let ps = md_sp;
    let lt = md_sl;
    let sk = md_sk;
    let ci = sf_fn_of(c);
    // the callee's parameter index of the span and of its length
    let pk = md_pidx(ci, ps);
    let lk = SF_NONE;
    if md_isid(lt) {
        lk = md_pidx(ci, md_sym(lt));
    }
    if pk == SF_NONE || md_arg(lp, rp, pk) == 0 {
        return 0;
    }
    if md_form(i, md_xa, md_xb) == 0 {
        return 0;
    }
    md_qb = md_ab;
    md_qk = md_ak;
    md_qs = md_as;
    md_qc = md_ac;
    if lk != SF_NONE {
        if md_arg(lp, rp, lk) == 0 || md_len(md_xa, md_xb) == 0 {
            return 0;
        }
    } else {
        let v = t0_cval(lt);
        if t0_cv_ok == 0 {
            return 0;
        }
        md_ls = 0;
        md_lc = v;
    }
    if sk != 1 {
        if md_ls != 0 || sk > 65536 || md_lc > 0x100000000 {
            return 0;
        }
        md_lc = md_lc * sk;
    }
    md_qls = md_ls;
    md_qlc = md_lc;
    return 1;
}

// Every call in function i to a function with a unique span parameter:
// that argument is disjoint from every other span argument (193).
@total fn md_unique_calls(i: u64) -> u64 {
    let bs = md_bs(i);
    let be = md_be(i);
    let any = 0;
    let t = bs;
    while t < be fuel MAX_TOK {
        if md_isid(t) && md_funiq[md_sym(t)] {
            any = 1;
        }
        t = t + 1;
    }
    if any == 0 {
        return 0;
    }
    md_begin(i);
    t = bs;
    while t < be fuel MAX_TOK {
        if md_isid(t) && (t == 0 || un_tp(t - 1, P_DOT) == 0) {
            let c = md_sym(t);
            if md_funiq[c] && sf_user(c) {
                if un_tp(t + 1, P_LP) == 0 {
                    // its address taken: calls through it are not checked
                    sf_viol(193, md_line(t));
                } else {
                    md_unique_call(i, c, t + 1, md_match(t + 1), md_line(t));
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

@total fn md_unique_call(i: u64, c: u64, lp: u64, rp: u64, line: u64) -> u64 {
    md_nuniq = md_inc(md_nuniq);
    let ci = sf_fn_of(c);
    let q = 0;
    while q < 64 && md_span_pair(c, q) fuel 64 {
        if md_puniq(c, md_pidx(ci, md_sp)) {
            if md_span_arg(i, c, q, lp, rp) == 0 {
                sf_viol(193, line);
                return 0;
            }
            let ab = md_qb;
            let ak = md_qk;
            let as1 = md_qs;
            let ac = md_qc;
            let als = md_qls;
            let alc = md_qlc;
            let o = 0;
            while o < 64 && md_span_pair(c, o) fuel 64 {
                if o != q {
                    if md_span_arg(i, c, o, lp, rp) == 0 {
                        sf_viol(193, line);
                        return 0;
                    }
                    if md_disjoint(i, ab, ak, as1, ac, als, alc, md_qb, md_qk, md_qs, md_qc, md_qls, md_qlc) == 0 {
                        sf_viol(193, line);
                        return 0;
                    }
                }
                o = o + 1;
            }
        }
        q = q + 1;
    }
    return 0;
}

// ---- unique spans in the code generator (gen.tl gen_call, gen_func_body) ----
//
// In a function with a unique span parameter P of a constant length L
// (@span(P, L) @mode(P: unique)), each load64(P) or load64(P + C) with
// C + 8 <= L that the body names at least twice gets a hidden local (a
// frame slot, which the register allocator may give a register): the first
// load keeps its value there, and a later one reads it back while nothing
// since may have written P's bytes. What may: a call (inlined ones too), a
// store to a global, a syscall, call2 or read, and a store64/store8 whose
// address is not Q or Q + K for another span parameter Q of constant length
// with K + width <= its length (P's callers proved P overlaps no other span
// argument, 193, so such a store leaves P's bytes alone: the noalias fact);
// and a label bound since (another path joins there). A store through P
// itself drops P's keys only. Inlined bodies keep nothing (their names are
// the callee's).
const MD_CSE_MAX = 16;
@capacity(MD_CSE_MAX, drop) var md_cse_n: u64;
var md_cse_p: [u64; MD_CSE_MAX];     // key k: P's symbol
var md_cse_c: [u64; MD_CSE_MAX];     // its offset C
var md_cse_cnt: [u64; MD_CSE_MAX];   // loads naming it
var md_cse_d: [u64; MD_CSE_MAX];     // its hidden local's displacement
var md_cse_at: [u64; MD_CSE_MAX];    // asm_len after its value was kept (0 none)
var md_cse_ep: [u64; MD_CSE_MAX];    // the epoch it was kept in
var md_cse_epoch: u64;
var md_cse_fn: u64;                  // the function's symbol
var md_cse_lb: u64;                  // its body's tokens
var md_cse_rb: u64;
var md_cf_p: u64;                    // md_cse_form: P, C and the token after ")"
var md_cf_c: u64;
var md_cf_e: u64;

// The constant length of function s's span parameter p (0: none, or not a
// constant): its @span pair "p, N" or "p, N * K", N and K numbers or consts.
@total fn md_cse_splen(s: u64, p: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let j = rg_spn[s];
    if j == 0 {
        return 0;
    }
    let n = 0;
    while n < 64 && j < MD_TOK8 fuel 64 {
        if tok_kind[j] != TK_IDENT || tok_kind[j + 1] != TK_P || tok_val[j + 1] != P_COMMA {
            return 0;
        }
        let e = j + 3;
        let len = t0_cval(j + 2);
        let ok = t0_cv_ok;
        if tok_kind[e] == TK_P && tok_val[e] == P_STAR {
            let k = t0_cval(e + 1);
            if t0_cv_ok == 0 || k > 65536 || len > 0x100000000 {
                ok = 0;
            } else {
                len = len * k;
            }
            e = e + 2;
        }
        if tok_val[j] == p {
            if ok == 0 || len > 0x100000000 {
                return 0;
            }
            return len;
        }
        if tok_kind[e] != TK_P || tok_val[e] != P_COMMA {
            return 0;
        }
        j = e + 1;
        n = n + 1;
    }
    return 0;
}

// Whether function i's parameter p is declared unique.
@total fn md_cse_uniq(i: u64, p: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let b = md_pmb[s];
    if b == 0 || b > 1048576 {
        return 0;
    }
    let t = md_ft(i);
    t = t + 1;
    let k = 0;
    let np = fn_np[s];
    while k < np && k < 256 && t < MD_TOK8 fuel 256 {
        let q = b - 1 + k;
        if q >= 1048576 {
            fail_at(1, 0);
        }
        if tok_val[t] == p && tok_kind[t] == TK_IDENT {
            return (md_pmv[q] & MD_UNIQ) != 0;
        }
        // name : type [,]: a type is a name or [ ... ]
        t = t + 2;
        if tok_kind[t] == TK_P && tok_val[t] == P_LS {
            t = sf_match(t);
            if t >= MD_TOK8 {
                return 0;
            }
        }
        t = t + 1;
        if tok_kind[t] == TK_P && tok_val[t] == P_COMMA {
            t = t + 1;
        }
        k = k + 1;
    }
    return 0;
}

// The tokens at t: "P )" or "P + C )" (C a number or const): md_cf_p, md_cf_c
// and md_cf_e (the token after ")"); 0 when they are not.
@total fn md_cse_form(t: u64) -> u64 {
    if t >= MD_TOK4 || tok_kind[t] != TK_IDENT {
        return 0;
    }
    md_cf_p = tok_val[t];
    if tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_RP {
        md_cf_c = 0;
        md_cf_e = t + 2;
        return 1;
    }
    if tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_PLUS || tok_kind[t + 3] != TK_P || tok_val[t + 3] != P_RP {
        return 0;
    }
    let c = t0_cval(t + 2);
    if t0_cv_ok == 0 {
        return 0;
    }
    md_cf_c = c;
    md_cf_e = t + 4;
    return 1;
}

// The key index + 1 of P, C (0: none).
@total fn md_cse_find(p: u64, c: u64) -> u64 {
    let k = 0;
    while k < md_cse_n && k < MD_CSE_MAX fuel MD_CSE_MAX {
        if md_cse_p[k] == p && md_cse_c[k] == c {
            return k + 1;
        }
        k = k + 1;
    }
    return 0;
}

// Whether the body [lb, rb) declares a local named p (it would shadow P).
@total fn md_cse_shadow(lb: u64, rb: u64, p: u64) -> u64 {
    let t = lb;
    while t < rb && t < T0_TOK1 fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && tok_val[t] == S_LET && tok_kind[t + 1] == TK_IDENT && tok_val[t + 1] == p {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// gen_func_body, before the body: function i's keys and hidden locals.
@total fn md_cse_begin(i: u64) -> u64 {
    md_cse_n = 0;
    let ep = md_cse_epoch;
    if ep >= T0_U64_MAX {
        fail_at(1, 0);
    }
    md_cse_epoch = ep + 1;
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    md_cse_fn = s;
    if md_funiq[s] == 0 {
        return 0;
    }
    let lb = sf_find_p(fl_tok[i], P_LB);
    let rb = sf_match(lb);
    md_cse_lb = lb;
    md_cse_rb = rb;
    let t = lb;
    while t < rb && t < T0_TOK2 fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && tok_val[t] == S_LOAD64 && tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_LP && md_cse_form(t + 2) {
            let k = md_cse_find(md_cf_p, md_cf_c);
            if k != 0 {
                if k > MD_CSE_MAX {
                    fail_at(1, 0);
                }
                let c1 = md_cse_cnt[k - 1];
                if c1 < MAX_TOK {
                    md_cse_cnt[k - 1] = c1 + 1;
                }
            } else if md_cse_n < MD_CSE_MAX {
                let len = md_cse_splen(s, md_cf_p);
                if md_cse_uniq(i, md_cf_p) && len >= 8 && md_cf_c <= len - 8 && md_cse_shadow(lb, rb, md_cf_p) == 0 {
                    let n = md_cse_n;
                    md_cse_p[n] = md_cf_p;
                    md_cse_c[n] = md_cf_c;
                    md_cse_cnt[n] = 1;
                    md_cse_n = n + 1;
                }
            }
        }
        t = t + 1;
    }
    // keep the keys named twice or more, each with a hidden local
    let m = 0;
    let k = 0;
    while k < md_cse_n && k < MD_CSE_MAX && m <= k fuel MD_CSE_MAX {
        if md_cse_cnt[k] >= 2 {
            md_cse_p[m] = md_cse_p[k];
            md_cse_c[m] = md_cse_c[k];
            md_cse_d[m] = gen_slot();
            md_cse_at[m] = 0;
            m = m + 1;
        }
        k = k + 1;
    }
    md_cse_n = m;
    if m != 0 {
        // a label here, so asm_bound_at belongs to this pass: gen_func's
        // first pass left its own last bind there (md_cse_hit)
        asm_bind(asm_label());
    }
    return 0;
}

// gen_call at load64's arguments (t): its key + 1 when it names one.
@total fn md_cse_key(t: u64) -> u64 {
    if md_cse_n == 0 || md_cse_form(t) == 0 {
        return 0;
    }
    return md_cse_find(md_cf_p, md_cf_c);
}

// Whether key k's kept value may be read here (asm_len now): kept in this
// epoch, and no label bound since (bound is asm_bound_at, the last bind's
// position + 1; md_cse_begin binds one at the body's start, so it is never
// left over from gen_func's first pass, whose code was rewound).
@total fn md_cse_hit(k: u64, bound: u64, now: u64) -> u64 {
    if k >= MD_CSE_MAX || now >= T0_U64_MAX {
        fail_at(1, 0);
    }
    let at = md_cse_at[k];
    return at != 0 && md_cse_ep[k] == md_cse_epoch && bound <= at && at <= now;
}

// Key k's value was just kept (asm_len now at).
@total fn md_cse_kept(k: u64, at: u64) -> u64 {
    if k >= MD_CSE_MAX {
        fail_at(1, 0);
    }
    md_cse_at[k] = at;
    md_cse_ep[k] = md_cse_epoch;
    return 0;
}

@total fn md_cse_disp(k: u64) -> u64 {
    if k >= MD_CSE_MAX {
        fail_at(1, 0);
    }
    return md_cse_d[k];
}

// The token after the ")" of the load md_cse_key last matched.
@total fn md_cse_end() -> u64 {
    return md_cf_e;
}

// Every kept value is gone (a call, a store to a global, a syscall).
@total fn md_cse_all() -> u64 {
    if md_cse_n == 0 {
        return 0;
    }
    let ep = md_cse_epoch;
    if ep >= T0_U64_MAX {
        fail_at(1, 0);
    }
    md_cse_epoch = ep + 1;
    return 0;
}

// gen_call of n with its arguments at t (not load64): what it may write.
@total fn md_cse_call(n: u64, t: u64) -> u64 {
    if md_cse_n == 0 {
        return 0;
    }
    if n == S_STORE64 || n == S_STORE8 {
        let w = 8;
        if n == S_STORE8 {
            w = 1;
        }
        // the address: "Q ," or "Q + K ,"
        if t >= MD_TOK4 || tok_kind[t] != TK_IDENT {
            return md_cse_all();
        }
        let q = tok_val[t];
        let c = 0;
        if tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_PLUS && tok_kind[t + 3] == TK_P && tok_val[t + 3] == P_COMMA {
            c = t0_cval(t + 2);
            if t0_cv_ok == 0 {
                return md_cse_all();
            }
        } else if tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_COMMA {
            return md_cse_all();
        }
        let len = md_cse_splen(md_cse_fn, q);
        if len < w || c > len - w || md_cse_shadow(md_cse_lb, md_cse_rb, q) {
            return md_cse_all();
        }
        // a store within Q's span: Q's own keys go
        let k = 0;
        while k < md_cse_n && k < MD_CSE_MAX fuel MD_CSE_MAX {
            if md_cse_p[k] == q {
                md_cse_at[k] = 0;
            }
            k = k + 1;
        }
        return 0;
    }
    if n == S_SYSCALL6 || n == S_READ || n == S_CALL2 || n == S_MPROTECT || n == S_ARGV || n > S_NW_LAST {
        return md_cse_all();
    }
    return 0;
}

// ---- @zero_alloc (196) ----

var md_zs: [u8; SF_FN];          // strict: may allocate on some path
var md_zr: [u8; SF_FN];          // relaxed: on a path that does not end in a call that never returns
var md_zls: [u64; SF_FN];        // the first strict site's line + 1
var md_zlr: [u64; SF_FN];        // the first relaxed site's line + 1
var md_nzsite: u64;

// Whether the call at t (an identifier before "(") allocates by itself:
// arena_alloc, arena_reserve, mmap, call2 (anything), or syscall6 whose
// number is mmap (9), brk (12), mremap (25) or not a constant.
@total fn md_za_site(t: u64) -> u64 {
    if t >= MD_TOK16 || md_isid(t) == 0 || un_tp(t + 1, P_LP) == 0 {
        return 0;
    }
    let s = md_sym(t);
    if s == S_ARENA || s == S_ARENA_RESERVE || s == S_MMAP || s == S_CALL2 {
        return 1;
    }
    if s != S_SYSCALL6 {
        return 0;
    }
    let v = t0_cval(t + 2);
    if t0_cv_ok == 0 || un_tp(t + 3, P_COMMA) == 0 {
        return 1;
    }
    return v == 9 || v == 12 || v == 25;
}

// Whether function index c never returns (safety.tl's divergence).
@total fn md_noret(c: u64) -> u64 {
    if c >= SF_FN {
        fail_at(1, 0);
    }
    return sf_noret[c] != 0;
}

// The "{" of the innermost block of function i around token t, from the
// body's own "{" at bs (bs itself when t is at the top level).
@total fn md_block_of(bs: u64, t: u64) -> u64 {
    if t > MD_TOK16 || t <= bs {
        return bs;
    }
    let j = t - 1;
    let d = 0;
    let k = 0;
    while j > bs && k < MAX_TOK fuel MAX_TOK {
        if un_tp(j, P_RB) {
            if d < MAX_TOK {
                d = d + 1;
            }
        } else if un_tp(j, P_LB) {
            if d == 0 {
                return j;
            }
            d = d - 1;
        }
        j = j - 1;
        k = k + 1;
    }
    return bs;
}

// Whether the block [lb, rb] (rb its "}") ends in a statement that is a
// call that never returns: "... ; f(...); }".
@total fn md_ends_noret(lb: u64, rb: u64) -> u64 {
    if rb >= MD_TOK16 || lb >= MD_TOK16 || rb < lb + 4 {
        return 0;
    }
    if un_tp(rb - 1, P_SEMI) == 0 || un_tp(rb - 2, P_RP) == 0 {
        return 0;
    }
    // the "(" of that call: the first token of the statement + 1
    let j = rb - 2;
    let d = 0;
    let k = 0;
    while j > lb && k < MAX_TOK fuel MAX_TOK {
        if un_tp(j, P_RP) {
            if d < MAX_TOK {
                d = d + 1;
            }
        } else if un_tp(j, P_LP) {
            if d == 0 {
                fail_at(1, 0);
            }
            d = d - 1;
            if d == 0 {
                let f = j - 1;
                if f <= lb || md_isid(f) == 0 || md_stmt_at(f) == 0 {
                    return 0;
                }
                let s = md_sym(f);
                if s == S_EXIT {
                    return 1;
                }
                return sf_user(s) && md_noret(sf_fn_of(s));
            }
        }
        j = j - 1;
        k = k + 1;
    }
    return 0;
}

// Whether the site at t in function i lies on a path that ends in a call
// that never returns: some enclosing block, from t to its end, has no
// return, break or continue and ends in such a call, and every block
// between them is an if's (not a loop's) and the function's body is not.
@total fn md_exit_path(i: u64, t: u64) -> u64 {
    let bs = md_bs(i);
    let pos = t;
    let k = 0;
    while k < 64 fuel 64 {
        let lb = md_block_of(bs, pos);
        let rb = md_match(lb);
        // nothing between t and the block's end leaves it another way
        let j = t;
        while j < rb fuel MAX_TOK {
            if md_iskw(j, S_RETURN) || md_iskw(j, S_BREAK) || md_iskw(j, S_CONTINUE) {
                return 0;
            }
            j = j + 1;
        }
        if md_ends_noret(lb, rb) {
            return 1;
        }
        if lb <= bs {
            return 0;
        }
        // a loop's body runs again: not an exit path
        let st = lb;
        let q = 0;
        while st > bs && md_stmt_at(st) == 0 && q < 4096 fuel 4096 {
            st = st - 1;
            q = q + 1;
        }
        if md_iskw(st, S_WHILE) {
            return 0;
        }
        pos = lb;
        k = k + 1;
    }
    return 0;
}

// Function i's summaries from its sites and its callees' (1 when changed).
@total fn md_za_summ(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let zs = md_zs[i];
    let zr = md_zr[i];
    let ls = md_zls[i];
    let lr = md_zlr[i];
    let bs = md_bs(i);
    let be = md_be(i);
    let t = bs;
    while t < be fuel MAX_TOK {
        if md_isid(t) && un_tp(t + 1, P_LP) && (t == 0 || un_tp(t - 1, P_DOT) == 0) {
            let s = md_sym(t);
            let a = md_za_site(t);
            let rs = 0;
            let rr = 0;
            if a {
                rs = 1;
                rr = 1;
            } else if sf_user(s) {
                let c = sf_fn_of(s);
                rs = md_zs[c];
                rr = md_zr[c] && md_noret(c) == 0;
            }
            if rs && zs == 0 {
                zs = 1;
                ls = md_line(t) + 1;
            }
            if rr && zr == 0 && md_exit_path(i, t) == 0 {
                zr = 1;
                lr = md_line(t) + 1;
            }
        }
        t = t + 1;
    }
    let ch = zs != md_zs[i] || zr != md_zr[i];
    md_zs[i] = zs;
    md_zr[i] = zr;
    md_zls[i] = ls;
    md_zlr[i] = lr;
    return ch;
}

@total fn md_za_check() -> u64 {
    if md_nza == 0 {
        return 0;
    }
    let ch = 1;
    let round = 0;
    while ch && round < 256 fuel 256 {
        ch = 0;
        let k = 0;
        while k < sf_nord && k < SF_FN fuel SF_FN {
            if md_za_summ(sf_ord[k]) {
                ch = 1;
            }
            k = k + 1;
        }
        round = round + 1;
    }
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let m = md_fza[md_fs(i)];
        if (m == 2 && md_zs[i]) || (m == 1 && md_zr[i]) {
            md_nzsite = md_inc(md_nzsite);
            let l = md_zlr[i];
            if m == 2 {
                l = md_zls[i];
            }
            if l == 0 {
                fail_at(1, 0);
            }
            md_za_fail(i, l - 1);
        }
        i = i + 1;
    }
    return 0;
}

// 196 for function i at line l (the site, or the call that reaches one);
// tlc check0 lists every such site of the function, not only the first.
@total fn md_za_fail(i: u64, l: u64) -> u64 {
    sf_viol(196, l);
    if sf_rep == 0 {
        return 0;
    }
    let strict = md_fza[md_fs(i)] == 2;
    let bs = md_bs(i);
    let be = md_be(i);
    let t = bs;
    while t < be fuel MAX_TOK {
        if md_isid(t) && un_tp(t + 1, P_LP) && (t == 0 || un_tp(t - 1, P_DOT) == 0) && md_line(t) != l {
            let s = md_sym(t);
            let a = md_za_site(t);
            if a == 0 && sf_user(s) {
                let c = sf_fn_of(s);
                if strict {
                    a = md_zs[c];
                } else {
                    a = md_zr[c] && md_noret(c) == 0;
                }
            }
            if a && (strict || md_exit_path(i, t) == 0) {
                sf_viol(196, md_line(t));
            }
        }
        t = t + 1;
    }
    return 0;
}

// ---- ghosts (197) ----

// Whether the expression tokens [a, b) can have no effect and cannot trap
// on memory: no call but pure arithmetic intrinsics, no load.
@total fn md_ghost_pure(a: u64, b: u64) -> u64 {
    let t = a;
    while t < b && t < MD_TOK16 fuel MAX_TOK {
        if md_isid(t) && un_tp(t + 1, P_LP) {
            let s = md_sym(t);
            if s != S_WADD && s != S_WSUB && s != S_WMUL && s != S_MULHI && s != S_ROTL && s != S_ROTR && s != S_NOT && s != S_BSWAP && s != S_SAR && s != S_SLT {
                return 0;
            }
        }
        t = t + 1;
    }
    return 1;
}

// Whether "let x = ghost(" starts at t (a ghost let).
@total fn md_ghost_let_at(t: u64) -> u64 {
    return t < MD_TOK16 && md_iskw(t, S_LET) && md_isid(t + 1) && un_tp(t + 2, P_EQ) && md_isw(t + 3, MW_GHOST) && un_tp(t + 4, P_LP);
}

// Whether s names a ghost of function i: a ghost parameter or a ghost let.
@total fn md_ghost_named(i: u64, s: u64) -> u64 {
    if i >= MAX_FN || n_fl == 0 {
        return 0;
    }
    let f = md_fs(i);
    if md_gmask[f] != 0 {
        let k = md_pidx(i, s);
        if k < 64 && ((md_gmask[f] >> k) & 1) != 0 {
            return 1;
        }
    }
    if md_w[MW_GHOST] == 0 {
        return 0;
    }
    let lb = sf_find_p(md_ft(i), P_LB);
    let rb = md_match(lb);
    let t = lb;
    while t < rb fuel MAX_TOK {
        if md_ghost_let_at(t) && un_tv(t + 1) == s {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// Whether argument k of a call to s is erased (a ghost parameter's).
@total fn md_ghost_arg(s: u64, k: u64) -> u64 {
    if s >= SYM_CAP || k >= 64 {
        return 0;
    }
    return ((md_gmask[s] >> k) & 1) != 0;
}

// The token after the argument at t (its "," or ")"): an erased one.
@total fn md_arg_skip(t: u64) -> u64 {
    return md_arg_end(t, MD_TOK16);
}

// At t, after a let's "=": "ghost(e);" gives the token after its ";" (the
// code generator skips the let), else 0.
@total fn md_ghost_end(t: u64) -> u64 {
    if t >= MD_TOK16 || md_isw(t, MW_GHOST) == 0 || un_tp(t + 1, P_LP) == 0 {
        return 0;
    }
    let r = md_match(t + 1);
    if un_tp(r + 1, P_SEMI) == 0 {
        fail_at(197, md_line(t));
    }
    return r + 2;
}

// Whether a call of n is the ghost(e) marker, not a function of the
// program (the checker values it as e).
@total fn md_ghost_fn(n: u64) -> u64 {
    let w = md_w[MW_GHOST];
    if w == 0 || n >= SYM_CAP || n != w - 1 {
        return 0;
    }
    return sf_user(n) == 0;
}

// The real argument count of a call to s (the code generator's).
@total fn md_np(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if md_gmask[s] == 0 {
        return fn_np[s];
    }
    return md_nreal[s];
}

// 197: a ghost argument or ghost let that could have an effect, a ghost
// function's address taken, a ghost let's name declared again.
@total fn md_ghost_check() -> u64 {
    if md_nghost == 0 && md_w[MW_GHOST] == 0 {
        return 0;
    }
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let bs = md_bs(i);
        let be = md_be(i);
        let t = bs;
        while t < be fuel MAX_TOK {
            if md_ghost_let_at(t) {
                let r = md_match(t + 4);
                if md_ghost_pure(t + 5, r) == 0 || un_tp(r + 1, P_SEMI) == 0 {
                    sf_viol(197, md_line(t));
                }
                // one name: a real let of it elsewhere would be shadowed
                let x = md_sym(t + 1);
                let j = bs;
                while j < be fuel MAX_TOK {
                    if j != t && md_iskw(j, S_LET) && md_isid(j + 1) && un_tv(j + 1) == x {
                        sf_viol(197, md_line(j));
                    }
                    j = j + 1;
                }
            } else if md_isid(t) && (t == 0 || un_tp(t - 1, P_DOT) == 0) {
                let c = md_sym(t);
                if md_gmask[c] != 0 && sf_user(c) {
                    if un_tp(t + 1, P_LP) == 0 {
                        sf_viol(197, md_line(t));
                    } else {
                        let r = md_match(t + 1);
                        let j = t + 2;
                        let k = 0;
                        while j < r && k < 4096 fuel 4096 {
                            let e = md_arg_end(j, r);
                            if md_ghost_arg(c, k) && md_ghost_pure(j, e) == 0 {
                                sf_viol(197, md_line(t));
                            }
                            j = e + 1;
                            k = k + 1;
                        }
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- refinements (198) ----

// Parameter k of function s: its refinement's bounds + 1 (0: none).
@total fn md_ty_hi1(s: u64, k: u64) -> u64 {
    let r = md_pr(s, k);
    if r == 0 || r > MD_TY_MAX {
        return 0;
    }
    let h = md_thi[r - 1];
    if h >= T0_U64_MAX {
        return 0;
    }
    return h + 1;
}

@total fn md_ty_lo(s: u64, k: u64) -> u64 {
    let r = md_pr(s, k);
    if r == 0 || r > MD_TY_MAX {
        return 0;
    }
    return md_tlo[r - 1];
}

// A call to function index j whose argument intervals start at base (the
// safety walk's sf_asl/sf_ash): each argument for a refined parameter is
// proven in its type's range (198, in every function).
@total fn md_ty_site(j: u64, base: u64, na: u64, line: u64) -> u64 {
    let s = md_fs(j);
    if md_fref[s] == 0 {
        return 0;
    }
    if base >= SF_ARGS {
        fail_at(1, 0);
    }
    let k = 0;
    while k < na && k < 256 fuel 256 {
        let h = md_ty_hi1(s, k);
        if h != 0 {
            let ix = base + k;
            if ix >= SF_ARGS {
                fail_at(1, 0);
            }
            md_nrsite = md_inc(md_nrsite);
            if sf_ash[ix] >= h || sf_asl[ix] < md_ty_lo(s, k) {
                sf_viol(198, line);
            }
        }
        k = k + 1;
    }
    return 0;
}

// A refined function's address taken: its calls would not be proven (198).
@total fn md_ty_check() -> u64 {
    if md_nty == 0 {
        return 0;
    }
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let bs = md_bs(i);
        let be = md_be(i);
        let t = bs;
        while t < be fuel MAX_TOK {
            if md_isid(t) && un_tp(t + 1, P_LP) == 0 && (t == 0 || un_tp(t - 1, P_DOT) == 0) {
                let c = md_sym(t);
                if md_fref[c] && sf_user(c) {
                    sf_viol(198, md_line(t));
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- the pass: sf_check, after gn_check ----

@total fn md_check() -> u64 {
    md_onloc = md_nreg != 0;
    md_oncon = md_ncon != 0;
    let anyuniq = 0;
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let s = md_fs(i);
        if md_fatomic[s] || (md_rmv[s] & MD_CONC) != 0 {
            md_oncon = 1;
        }
        if md_funiq[s] {
            anyuniq = 1;
        }
        i = i + 1;
    }
    // the region items name functions
    let r = 0;
    while r < md_nreg && r < MD_REG_MAX fuel MD_REG_MAX {
        let t = md_rtok[r];
        let e = t + md_region_at(t);
        let j = t + 4;
        while j < e && j < MD_TOK16 fuel MAX_TOK {
            if md_isid(j) && md_isw(j, MW_ENDS) == 0 && md_isw(j, MW_BY) == 0 && sf_user(md_sym(j)) == 0 {
                fail_at(190, md_line(t));
            }
            j = j + 1;
        }
        r = r + 1;
    }
    if anyuniq {
        i = 0;
        while i < n_fl && i < SF_FN fuel SF_FN {
            md_unique_calls(i);
            i = i + 1;
        }
    }
    if md_onloc || md_oncon {
        if md_onloc {
            md_reach();
            md_summaries();
        }
        i = 0;
        while i < n_fl && i < SF_FN fuel SF_FN {
            md_sinks(i);
            if md_onloc {
                md_stale(i);
            }
            i = i + 1;
        }
    }
    md_za_check();
    md_ghost_check();
    md_ty_check();
    md_locals_clear();
    return 0;
}

// ---- tlc check0 ----

@total fn md_say(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 192 fuel 192 {
        if md_txt[i] == '|' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 192 && md_txt[i] != '|' && md_txt[i] != 0 fuel 192 {
        put(md_txt[i]);
        i = i + 1;
    }
    return 0;
}

@total fn md_report() -> u64 {
    if md_nreg == 0 && md_nmode == 0 && md_natomic == 0 && md_nza == 0 && md_ncon == 0 && md_nghost == 0 && md_nty == 0 {
        return 0;
    }
    md_say(0);
    put_num(md_nreg);
    md_say(1);
    put_num(md_nmode);
    md_say(2);
    put_num(md_natomic);
    md_say(3);
    put_num(md_nza);
    md_say(4);
    put_num(md_nloc);
    md_say(5);
    put_num(md_ncon);
    md_say(6);
    put_num(md_nuniq);
    md_say(7);
    put_num(md_nghost);
    md_say(8);
    put_num(md_nty);
    md_say(9);
    put_num(md_nrsite);
    md_say(10);
    put(10);
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
