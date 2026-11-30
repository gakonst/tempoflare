// tl0c generations and binding-time stages (docs/HILLCLIMB.md 3.4 and 3.5;
// "Implemented: gens" there has the rules, the error numbers and the
// measurements). Four forms:
//
//     gen Sx ends by sx_reset grows by sx_init, sx_slot protects sx_n, sx_ah_set reads sx_sto;
//                        a generation: its data (the protected globals and
//                        writer functions) is written only by the ender,
//                        the growers and helpers only they call (151); the
//                        read list is data its pure functions may read
//                        whose writes are not checked (audited). An
//                        optional "counter C" after the ender names the
//                        generation's counter, which only the ender writes.
//     unit SxEnt@Sx;     a value indexed by the generation (an entry
//                        index): read after a call that may reach the
//                        ender, it is 154; stored into a global, an array
//                        element or memory that is not a @cache(Sx), 155
//     @pure_in(Sx) fn f  f reads only the generation's data, consts and its
//                        own scratch (a global only Sx's pure functions
//                        name), writes only that scratch, calls only quiet
//                        functions (no stores, no I/O but exit), other
//                        @pure_in(Sx) functions and the helpers it lists
//                        (@pure_in(Sx, keccak256): trusted pure hashes),
//                        and cannot reach the ender (152, 153). When every
//                        parameter is staged at block or earlier (below) it
//                        is memoised: the compiler keeps its last non-zero
//                        result and arguments and empties them when the
//                        ender returns (gen.tl, gn_emit_memo, gn_emit_clear)
//     @cache(Sx) var c   a cache of the generation's values, emptied by the
//                        compiler when the ender returns
//     @stage(block) var g, @stage(x: tx, return: block) fn f
//                        binding times const < fork < chain < block < tx <
//                        dynamic: a value of a stage flows only where that
//                        stage or a later one is declared (156); values
//                        nobody staged are unknown and go anywhere (as
//                        plain u64 does for units)
//
// Like units (units.tl) the forms are zero-cost where no function is
// memoised and no cache is declared: the ELF is the one the program without
// them compiles to.

const GN_MAX = 4;             // generations in a program
const GN_PB = 47;             // the parameter bits of a taint mask: 0..46, 47 for the rest
const GN_LOC = 1048576;       // locals marked per function (undo list)
const GN_MEMO_MAX = 4096;     // memoised functions
const GN_CACHE_WORDS = 64;    // a @cache's size in words
const GN_DEPTH = 2 * ASM_MAX_DEPTH;  // gn_emask_d/gn_cmask_d: two levels a nested call
const GN_RDEP = 4098;         // gn_reads_d: it stops at level 4097

// Words: gen ends by grows protects reads counter fork chain block tx dynamic.
const GW_GEN = 0;
const GW_ENDS = 1;
const GW_BY = 2;
const GW_GROWS = 3;
const GW_PROT = 4;
const GW_READS = 5;
const GW_COUNTER = 6;
const GW_FORK = 7;
const GW_CHAIN = 8;
const GW_BLOCK = 9;
const GW_TX = 10;
const GW_DYNAMIC = 11;
const GW_N = 12;
var gn_text: [u8; 96] = "gen ends by grows protects reads counter fork chain block tx dynamic ";
var gn_w: [u64; 16];          // word k's symbol + 1 (0: never spelled)

// The generations.
@capacity(GN_MAX, fatal) var gn_n: u64;
var gn_name: [u64; GN_MAX];
var gn_tok: [u64; GN_MAX];
var gn_ender: [u64; GN_MAX];  // symbol
var gn_ctr: [u64; GN_MAX];    // counter symbol + 1, 0 none
var gn_of: [u8; SYM_CAP];     // a generation's symbol: its index + 1
var gn_grow: [u8; SYM_CAP];   // bit g: a grower of generation g
var gn_prot: [u8; SYM_CAP];   // bit g: protected by generation g
var gn_rd: [u8; SYM_CAP];     // bit g: on generation g's read list
var gn_ug: [u64; SYM_CAP];    // a unit "U@G": G's symbol + 1

// Attributes: pending while sf_attrs reads them, then per item.
var gn_ppure: u64;
var gn_pstage: u64;
var gn_pcache: u64;
var gn_fpure: [u64; SYM_CAP];  // fn: token + 1 inside its @pure_in(...)
var gn_fstage: [u64; SYM_CAP]; // fn: token + 1 inside its @stage(...)
var gn_vstage: [u8; SYM_CAP];  // var or const: its stage (0 unknown)
var gn_vcache: [u64; SYM_CAP]; // var: its @cache generation's symbol + 1
var gn_fgen: [u8; SYM_CAP];    // fn: its @pure_in generation + 1
var gn_rst: [u8; SYM_CAP];     // fn: its declared result stage (0 none)
var gn_pstb: [u64; SYM_CAP];   // fn: its parameters' stages at gn_psv[gn_pstb[s] - 1 ..]
var gn_psv: [u8; 1048576];
var gn_npsv: u64;

// Memoised functions: their slots (result, then each argument).
var gn_maddr: [u64; SYM_CAP];
var gn_mlist: [u64; GN_MEMO_MAX];
@capacity(GN_MEMO_MAX, fatal) var gn_nmemo: u64;
var gn_mrdy: u64;

// Per function index: effects (1 a global write, 2 a memory store, 4 I/O),
// quiet, the generations whose ender it may reach, the parameters it writes
// through, loads through, and that flow into its result (with the
// protected and scratch bits of generation g at 48 + g and 52 + g).
var gn_fx: [u8; SF_FN];
var gn_q: [u8; SF_FN];
var gn_rch: [u8; SF_FN];
var gn_pw: [u64; SF_FN];
var gn_pl: [u64; SF_FN];
var gn_rp: [u64; SF_FN];
var gn_aw: [u8; SF_FN];        // bit g: may write generation g's data
var gn_asg: [u8; SYM_CAP];     // a global some function assigns
var gn_scr: [u8; SYM_CAP];     // bit g: a scratch of generation g's pure functions
var gn_gnp: [u8; SYM_CAP];     // a global some function that is not @pure_in names
var gn_gpg: [u8; SYM_CAP];     // bits: the generations whose pure functions name it (+16 seen)

// Locals of the function being scanned: their taint mask and stage.
var gn_isl: [u8; SYM_CAP];
var gn_lm: [u64; SYM_CAP];
var gn_ls: [u8; SYM_CAP];
var gn_lst: [u64; GN_LOC];
@capacity(GN_LOC, fatal) var gn_nl: u64;

// The units pass's generation stamps (units.tl): per generation the calls
// so far that may reach its ender, per local the count when it got a value.
var gn_ngen: [u64; GN_MAX];
var gn_lgen: [u64; SYM_CAP];

// check0's counts.
@capacity(SYM_CAP, fatal) var gn_npure: u64;
@capacity(SYM_CAP, fatal) var gn_ncache: u64;
@capacity(SYM_CAP, fatal) var gn_nstaged: u64;
@capacity(MAX_TOK, fatal) var gn_nsites: u64;
var gn_txt: [u8; 96] = "gens: | generations, | pure, | memoised, | caches, | staged, | stage sites|";

// ---- words and items ----

fn gn_spell(y: u64, k: u64) -> u64 {
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    let i = 0;
    let w = 0;
    let ws = 0;
    while i < 96 fuel 96 {
        let c = gn_text[i];
        if c == 0 {
            return 0;
        }
        if c == ' ' {
            if w == k {
                if ws > i {
                    fail_at(1, 0);
                }
                let n = i - ws;
                if sym_len[y] != n {
                    return 0;
                }
                let b = sym_start[y];
                let j = 0;
                while j < n && j < 96 fuel 96 {
                    let pj = b + j;
                    let q = ws + j;
                    if b >= POOL_CAP || pj >= POOL_CAP || q >= 96 {
                        fail_at(1, 0);
                    }
                    if sym_pool[pj] != gn_text[q] {
                        return 0;
                    }
                    j = j + 1;
                }
                return 1;
            }
            if w >= 96 {
                fail_at(1, 0);
            }
            w = w + 1;
            ws = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Before pass 1 (units.tl un_scan): the words' symbols.
fn gn_words() -> u64 {
    let y = S_NW_LAST + 1;
    while y < n_sym fuel SYM_CAP {
        let k = 0;
        while k < GW_N fuel GW_N {
            if gn_w[k] == 0 && gn_spell(y, k) {
                gn_w[k] = y + 1;
            }
            k = k + 1;
        }
        y = y + 1;
    }
    return 0;
}

fn gn_isw(t: u64, k: u64) -> u64 {
    let w = gn_w[k];
    return w != 0 && un_tk(t) == TK_IDENT && un_tv(t) == w - 1;
}

// The stage word at token t: 1 const .. 6 dynamic, 0 none.
fn gn_stage_at(t: u64) -> u64 {
    if un_tk(t) != TK_IDENT {
        return 0;
    }
    if un_tv(t) == S_CONST {
        return 1;
    }
    let k = GW_FORK;
    while k <= GW_DYNAMIC fuel GW_N {
        if gn_isw(t, k) {
            return k - GW_FORK + 2;
        }
        k = k + 1;
    }
    return 0;
}

// IDENT (, IDENT)* at j0: the token after it, or 0.
fn gn_list(j0: u64) -> u64 {
    let j = j0;
    let k = 0;
    while k < MAX_TOK fuel MAX_TOK {
        if j >= MAX_TOK || un_tk(j) != TK_IDENT {
            return 0;
        }
        j = j + 1;
        if un_tp(j, P_COMMA) == 0 {
            return j;
        }
        j = j + 1;
        k = k + 1;
    }
    return 0;
}

// The length in tokens of a gen item at t (at the top level), else 0.
fn gn_item_at(t: u64) -> u64 {
    if gn_w[GW_GEN] == 0 || gn_w[GW_ENDS] == 0 || t >= MAX_TOK {
        return 0;
    }
    if gn_isw(t, GW_GEN) == 0 || un_tk(t + 1) != TK_IDENT || gn_isw(t + 2, GW_ENDS) == 0 || gn_isw(t + 3, GW_BY) == 0 || un_tk(t + 4) != TK_IDENT {
        return 0;
    }
    let j = t + 5;
    if gn_isw(j, GW_COUNTER) && un_tk(j + 1) == TK_IDENT {
        j = j + 2;
    }
    if gn_isw(j, GW_GROWS) && gn_isw(j + 1, GW_BY) {
        j = gn_list(j + 2);
        if j <= t || j >= MAX_TOK {
            return 0;
        }
    }
    if gn_isw(j, GW_PROT) {
        j = gn_list(j + 1);
        if j <= t || j >= MAX_TOK {
            return 0;
        }
    }
    if gn_isw(j, GW_READS) {
        j = gn_list(j + 1);
        if j <= t || j >= MAX_TOK {
            return 0;
        }
    }
    if un_tp(j, P_SEMI) == 0 {
        return 0;
    }
    if j < t {
        fail_at(1, 0);
    }
    return j - t + 1;
}

// Mark the names of a list at j0 (k 0 grows, 1 protects, 2 reads) with bit.
fn gn_mark(j0: u64, k: u64, bit: u64) -> u64 {
    let j = j0;
    let it = 0;
    while it < MAX_TOK && j < MAX_TOK && un_tk(j) == TK_IDENT fuel MAX_TOK {
        let s = un_tv(j);
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if k == 0 {
            gn_grow[s] = gn_grow[s] | bit;
        } else if k == 1 {
            gn_prot[s] = gn_prot[s] | bit;
        } else {
            gn_rd[s] = gn_rd[s] | bit;
        }
        j = j + 1;
        if un_tp(j, P_COMMA) == 0 {
            return j;
        }
        j = j + 1;
        it = it + 1;
    }
    return j;
}

// un_scan: the gen item at t.
fn gn_decl(t: u64) -> u64 {
    let g = gn_n;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let line = tok_line[t];
    if g >= GN_MAX {
        fail_at(150, line);
    }
    let n = un_tv(t + 1);
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if n <= S_NW_LAST || gn_of[n] != 0 || un_kind[n] != 0 {
        fail_at(150, line);
    }
    gn_of[n] = g + 1;
    gn_name[g] = n;
    gn_tok[g] = t;
    gn_ender[g] = un_tv(t + 4);
    gn_ctr[g] = 0;
    let bit = 1 << g;
    let j = t + 5;
    if gn_isw(j, GW_COUNTER) {
        let c = un_tv(j + 1);
        if c >= SYM_CAP {
            fail_at(1, 0);
        }
        gn_ctr[g] = c + 1;
        j = j + 2;
    }
    if gn_isw(j, GW_GROWS) {
        j = gn_mark(j + 2, 0, bit);
    }
    if j >= MAX_TOK {
        fail_at(1, 0);
    }
    if gn_isw(j, GW_PROT) {
        j = gn_mark(j + 1, 1, bit);
    }
    if j >= MAX_TOK {
        fail_at(1, 0);
    }
    if gn_isw(j, GW_READS) {
        j = gn_mark(j + 1, 2, bit);
    }
    gn_n = g + 1;
    return 0;
}

// parse.tl decls, after un_scan: the gen items (at the top level).
fn gn_scan() -> u64 {
    md_scan();
    gn_words();
    if gn_w[GW_GEN] == 0 {
        return 0;
    }
    let d = 0;
    let t = 0;
    // Each turn takes a token at least, so the tokens bound the loop.
    let it = 0;
    while it < MAX_TOK && t < MAX_TOK && un_tk(t) != TK_EOF fuel MAX_TOK {
        it = it + 1;
        if un_tp(t, P_LB) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if un_tp(t, P_RB) && d > 0 {
            d = d - 1;
        } else if d == 0 {
            let len = gn_item_at(t);
            if len > 0 {
                if len >= MAX_TOK {
                    fail_at(1, 0);
                }
                gn_decl(t);
                t = t + len - 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// The generation index + 1 of unit u (a symbol + 1), 0 when it has none.
@total fn gn_ugen(u: u64) -> u64 {
    if u == 0 || u > SYM_CAP {
        return 0;
    }
    let gs = gn_ug[u - 1];
    if gs == 0 || gs > SYM_CAP {
        return 0;
    }
    let g = gn_of[gs - 1];
    if g > GN_MAX {
        return 0;
    }
    return g;
}

// ---- attributes (safety.tl sf_attrs, words 22 pure_in, 23 stage, 24 cache) ----

fn gn_attr(k: u64) -> u64 {
    if tk_is_p(P_LP) == 0 {
        t0_fail(60);
    }
    let tq = tp;
    if tq >= MAX_TOK {
        fail_at(1, 0);
    }
    if k == 2 {
        if un_tk(tq + 1) != TK_IDENT || un_tp(tq + 2, P_RP) == 0 {
            t0_fail(60);
        }
        let c = un_tv(tq + 1);
        if c >= SYM_CAP {
            fail_at(1, 0);
        }
        gn_pcache = c + 1;
        tp = tq + 3;
        return 0;
    }
    if un_tk(tq + 1) != TK_IDENT {
        t0_fail(60);
    }
    if k == 0 {
        gn_ppure = tq + 2;
    } else {
        gn_pstage = tq + 2;
    }
    tp = sf_match(tq) + 1;
    return 0;
}

fn gn_reset_p() -> u64 {
    md_reset_p();
    gn_ppure = 0;
    gn_pstage = 0;
    gn_pcache = 0;
    return 0;
}

// Whether a pending @stage with no function attribute may stand before the
// keyword at j (var or const).
fn gn_want(j: u64) -> u64 {
    if md_want(j) {
        return 1;
    }
    if gn_pstage == 0 || gn_ppure != 0 {
        return 0;
    }
    if un_tk(j) == TK_IDENT && (un_tv(j) == S_VAR || un_tv(j) == S_CONST) {
        return 1;
    }
    return 0;
}

// @stage(s) on a var or const: s.
fn gn_stage1() -> u64 {
    let t = gn_pstage;
    if t == 0 {
        return 0;
    }
    let s = gn_stage_at(t - 1);
    if s == 0 || un_tp(t, P_RP) == 0 {
        tp = t - 1;
        t0_fail(60);
    }
    return s;
}

fn gn_attr_var(name: u64) -> u64 {
    md_attr_var(name);
    if gn_ppure != 0 {
        t0_fail(60);
    }
    if name >= SYM_CAP || gn_ncache >= SYM_CAP || gn_nstaged >= SYM_CAP {
        fail_at(1, 0);
    }
    gn_vstage[name] = gn_stage1();
    gn_vcache[name] = gn_pcache;
    if gn_pcache != 0 {
        gn_ncache = gn_ncache + 1;
    }
    if gn_pstage != 0 {
        gn_nstaged = gn_nstaged + 1;
    }
    gn_reset_p();
    return 0;
}

fn gn_attr_const(name: u64) -> u64 {
    md_attr_const(name);
    if gn_pcache != 0 || gn_ppure != 0 {
        t0_fail(60);
    }
    if name >= SYM_CAP || gn_nstaged >= SYM_CAP {
        fail_at(1, 0);
    }
    gn_vstage[name] = gn_stage1();
    if gn_pstage != 0 {
        gn_nstaged = gn_nstaged + 1;
    }
    gn_reset_p();
    return 0;
}

fn gn_attr_fn(name: u64) -> u64 {
    md_attr_fn(name);
    if gn_pcache != 0 {
        t0_fail(60);
    }
    if name >= SYM_CAP || gn_npure >= SYM_CAP || gn_nstaged >= SYM_CAP {
        fail_at(1, 0);
    }
    gn_fpure[name] = gn_ppure;
    gn_fstage[name] = gn_pstage;
    if gn_ppure != 0 {
        gn_npure = gn_npure + 1;
    }
    if gn_pstage != 0 {
        gn_nstaged = gn_nstaged + 1;
    }
    gn_reset_p();
    return 0;
}

// ---- functions' generation and stages, and the memo slots (before code) ----

// Function s's @pure_in generation + 1 (0: none), 150 for an unknown one.
fn gn_pure_gen(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let t = gn_fpure[s];
    if t == 0 {
        return 0;
    }
    let p = t - 1;
    let y = un_tv(p);
    if p >= MAX_TOK || y >= SYM_CAP {
        fail_at(1, 0);
    }
    let g = gn_of[y];
    if g == 0 {
        fail_at(150, tok_line[p]);
    }
    return g;
}

// Whether symbol c is among function s's @pure_in helpers.
fn gn_helper(s: u64, c: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let t = gn_fpure[s];
    if t == 0 {
        return 0;
    }
    let j = t;
    let it = 0;
    while it < 64 && j < MAX_TOK && un_tp(j, P_COMMA) fuel 64 {
        if un_tk(j + 1) == TK_IDENT && un_tv(j + 1) == c {
            return 1;
        }
        j = j + 2;
        it = it + 1;
    }
    return 0;
}

// The stage function s's @stage gives its parameter named p (0: none), and
// with p = S_RETURN its result.
fn gn_fstage_of(s: u64, p: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let t = gn_fstage[s];
    if t == 0 {
        return 0;
    }
    let j = t - 1;
    let it = 0;
    while it < 256 fuel 256 {
        if j >= MAX_TOK {
            fail_at(1, 0);
        }
        if un_tk(j) != TK_IDENT || un_tp(j + 1, P_COLON) == 0 {
            fail_at(60, tok_line[j]);
        }
        let st = gn_stage_at(j + 2);
        if st == 0 {
            fail_at(60, tok_line[j]);
        }
        if un_tv(j) == p {
            return st;
        }
        j = j + 3;
        if un_tp(j, P_COMMA) == 0 {
            return 0;
        }
        j = j + 1;
        it = it + 1;
    }
    return 0;
}

// Function i's parameter symbols, in order, into gn_psym (their count).
var gn_psym: [u64; 256];
fn gn_params(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let t = fl_tok[i];
    if t >= MAX_TOK || un_tp(t, P_LP) == 0 {
        fail_at(1, 0);
    }
    let j = t + 1;
    let k = 0;
    while k < 256 && j < MAX_TOK && un_tp(j, P_RP) == 0 fuel 256 {
        gn_psym[k] = un_tv(j);
        k = k + 1;
        // name : type [,]: a type is a name or [ ... ]
        j = j + 2;
        if un_tp(j, P_LS) {
            j = sf_match(j) + 1;
        } else {
            j = j + 1;
        }
        if un_tp(j, P_COMMA) {
            j = j + 1;
        }
    }
    return k;
}

// At the start of parse.tl layout_vars: each function's generation,
// parameter and result stages, and the memo slots, first in the data so
// every slot is a disp32.
fn gn_layout() -> u64 {
    gn_mrdy = 1;
    // declared modes (tl0c/modes.tl), before code: the code generator
    // reads unique parameters, refinements and ghosts
    md_layout();
    if gn_npure == 0 && gn_nstaged == 0 {
        return 0;
    }
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let g = gn_pure_gen(s);
        if g > GN_MAX {
            fail_at(1, 0);
        }
        gn_fgen[s] = g;
        let np = gn_params(i);
        let b = gn_npsv;
        if np > 256 || b >= 1048576 || np + b >= 1048576 {
            t0_lim(7);
        }
        gn_pstb[s] = b + 1;
        let all = 1;
        let k = 0;
        while k < np && k < 256 fuel 256 {
            let st = gn_fstage_of(s, gn_psym[k]);
            let q = b + k;
            if q >= 1048576 || st > 7 {
                fail_at(1, 0);
            }
            gn_psv[q] = st;
            if st == 0 || st > 4 {
                all = 0;
            }
            k = k + 1;
        }
        gn_npsv = b + np;
        let rs = gn_fstage_of(s, S_RETURN);
        if rs > 7 {
            fail_at(1, 0);
        }
        gn_rst[s] = rs;
        if g != 0 && all && np <= 3 {
            let n = gn_nmemo;
            if n >= GN_MEMO_MAX {
                t0_lim(7);
            }
            gn_mlist[n] = s;
            gn_nmemo = n + 1;
            let at = round_up(data_size, 8);
            if at >= 0x6fff0000 {
                fail_at(157, gn_fn_line(i));
            }
            let end = at + 8 * (np + 1);
            if end >= 0x6fff0000 {
                fail_at(157, gn_fn_line(i));
            }
            gn_maddr[s] = T0_DATA_BASE + at;
            data_size = end;
        }
        i = i + 1;
    }
    return 0;
}

// Whether s is a generation's ender (its body is never inlined: the code
// that empties the memos and caches is in its epilogue).
@total fn gn_is_ender(s: u64) -> u64 {
    let g = 0;
    while g < gn_n && g < GN_MAX fuel GN_MAX {
        if gn_ender[g] == s {
            return 1;
        }
        g = g + 1;
    }
    return 0;
}

// gen.tl il_can: memoised functions are never inlined, nor an ender with
// memos or caches to empty (a program with neither compiles as before).
@total fn gn_noinline(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return gn_maddr[s] != 0 || ((gn_nmemo != 0 || gn_ncache != 0) && gn_is_ender(s));
}

// ---- code (gen.tl) ----

// op r, [disp32] with REX.W: modrm reg r (below 8), SIB 0x25 (no base or
// index), a below 2^31.
@total fn gn_abs(op: u64, r: u64, a: u64) -> u64 {
    if op > 255 || r > 7 || a >= 0x7fff0000 {
        fail_at(1, 0);
    }
    asm_b2(0x48, op);
    asm_byte((r << 3) | 4);
    asm_byte(0x25);
    asm_u32(a);
    return 0;
}

// gen_func: function s's entry is its memo; returns the label its body
// binds. The arguments are in registers (np <= 3: argument k in register
// np - 1 - k, of rax, rcx, rdx; register r's slot is at a + 8 + 8 * r);
// rsi and rdi hold nothing across a call.
//
//     mov rsi, [res]; test rsi, rsi; jz miss
//     cmp r, [slot r]; jne miss           (each argument's register)
//     mov rax, rsi; ret
//   miss:
//     push the arguments (and one more when their count is even, so the
//     body's stack has the alignment a direct call gives it)
//     call body; test rax, rax; jz drop
//     pop each argument into its slot; mov [res], rax; ret
//   drop:
//     add rsp, 8 * pushed; ret
@total fn gn_emit_memo(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let a = gn_maddr[s];
    let np = fn_np[s];
    if a >= 0x7fff0000 || np > 3 {
        fail_at(1, 0);
    }
    let body = asm_label();
    let miss = asm_label();
    let drop = asm_label();
    asm_bind(fn_label[s]);
    gn_abs(0x8b, RSI, a);
    asm_b3(0x48, 0x85, 0xf6);
    asm_jcc(CC_E, miss);
    let r = 0;
    while r < np && r < 3 fuel 3 {
        gn_abs(0x3b, r, a + 8 + 8 * r);
        asm_jcc(CC_NE, miss);
        r = r + 1;
    }
    asm_b3(0x48, 0x89, 0xf0);
    asm_ret();
    asm_bind(miss);
    // push rdx, rcx, rax (the arguments in order)
    r = np;
    while r > 0 && r <= 3 fuel 3 {
        r = r - 1;
        asm_byte(0x50 + r);
    }
    let pad = 0;
    if (np & 1) == 0 {
        pad = 1;
        asm_byte(0x50);
    }
    asm_call(body);
    asm_b3(0x48, 0x85, 0xc0);
    asm_jcc(CC_E, drop);
    if pad == 1 {
        asm_b3(0x48, 0x83, 0xc4);
        asm_byte(8);
    }
    // pop rax's argument first (pushed last)
    r = 0;
    while r < np && r < 3 fuel 3 {
        asm_byte(0x5f);
        gn_abs(0x89, RDI, a + 8 + 8 * r);
        r = r + 1;
    }
    gn_abs(0x89, RAX, a);
    asm_ret();
    asm_bind(drop);
    asm_b3(0x48, 0x83, 0xc4);
    asm_byte(8 * (np + pad));
    asm_ret();
    return body;
}

// Function s is memoised (gen.tl gen_func).
@total fn gn_memo_on(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return gn_maddr[s] != 0;
}

// gen_func_body, at the return of function s: when s ends a generation,
// empty its memos (their results) and its caches. rax (the result) is
// untouched.
@total fn gn_emit_clear(s: u64) -> u64 {
    if gn_mrdy == 0 || gn_n == 0 {
        return 0;
    }
    let g = 0;
    while g < gn_n && g < GN_MAX fuel GN_MAX {
        if gn_ender[g] == s {
            let k = 0;
            while k < gn_nmemo && k < GN_MEMO_MAX fuel GN_MEMO_MAX {
                let m = gn_mlist[k];
                if m >= SYM_CAP {
                    fail_at(1, 0);
                }
                if gn_fgen[m] == g + 1 {
                    gn_clear_word(gn_maddr[m]);
                }
                k = k + 1;
            }
            let v = 0;
            while v < n_vr && v < MAX_VR fuel MAX_VR {
                let n = vr_sym[v];
                if n >= SYM_CAP {
                    fail_at(1, 0);
                }
                let c = gn_vcache[n];
                if c != 0 && c <= SYM_CAP && gn_of[c - 1] == g + 1 {
                    let sz = ty_size(gv_ty[n]);
                    if sz > 8 * GN_CACHE_WORDS {
                        fail_at(150, vr_line[v]);
                    }
                    let base = gv_addr[n];
                    if base >= 0x100000000000 {
                        fail_at(1, 0);
                    }
                    let w = 0;
                    while 8 * w < sz && w < GN_CACHE_WORDS fuel GN_CACHE_WORDS {
                        gn_clear_word(base + 8 * w);
                        w = w + 1;
                    }
                }
                v = v + 1;
            }
        }
        g = g + 1;
    }
    return 0;
}

// movabs rsi, a; mov qword [rsi], 0.
@total fn gn_clear_word(a: u64) -> u64 {
    asm_mov_imm(RSI, a);
    asm_b3(0x48, 0xc7, 0x06);
    asm_u32(0);
    return 0;
}

// ---- token helpers over function bodies ----

// The end of the expression or argument starting at t: the first ",", ";",
// or unmatched ")", "]" or "}" at depth 0 (not past e).
fn gn_arg_end(t: u64, e: u64) -> u64 {
    let j = t;
    let d = 0;
    while j < e && j < MAX_TOK fuel MAX_TOK {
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

// Mark symbol n a local of the function being scanned (mask m).
fn gn_local(n: u64, m: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if gn_isl[n] == 0 {
        if gn_nl >= GN_LOC {
            t0_lim(7);
        }
        gn_lst[gn_nl] = n;
        gn_nl = gn_nl + 1;
        gn_isl[n] = 1;
        gn_lm[n] = 0;
        gn_ls[n] = 0;
    }
    gn_lm[n] = gn_lm[n] | m;
    return 0;
}

fn gn_locals_clear() -> u64 {
    while gn_nl > 0 fuel GN_LOC {
        gn_nl = gn_nl - 1;
        let n = gn_lst[gn_nl];
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        gn_isl[n] = 0;
        gn_lm[n] = 0;
        gn_ls[n] = 0;
    }
    return 0;
}

fn gn_pbit(k: u64) -> u64 {
    if k >= GN_PB {
        return 1 << GN_PB;
    }
    return 1 << k;
}

const GN_PMASK = 281474976710655;   // bits 0..47: parameters

// The protected and scratch bits of a global's name.
fn gn_gbits(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return (gn_prot[s] << 48) | (gn_scr[s] << 52);
}

// The taint of global s named at token t: the bits of an address only, a
// global array named whole (an argument naming one passes its address) or a
// pointer global (@range(2^47), the tree's mark of an arena or mmap
// address); an element or a counter is a value, not where data lives.
fn gn_gtaint(s: u64, t: u64) -> u64 {
    if un_tp(t + 1, P_LS) {
        return 0;
    }
    if ty_kind[gv_ty[s]] != TYK_ARR && sf_vrng[s] != SF_ADDR_TOP + 1 {
        return 0;
    }
    return gn_gbits(s);
}

// The taint mask of the expression tokens [a, b) in the function being
// scanned: what its value may be derived from (a load's value is data,
// not the pointer it loaded through).
fn gn_emask(a: u64, b: u64) -> u64 {
    return gn_emask_d(GN_DEPTH, a, b);
}

// gn_emask with a depth budget dep: each level is a call nested in an
// argument, which the parser's own depth (ASM_MAX_DEPTH) already bounds.
@rec(GN_DEPTH) fn gn_emask_d(dep: u64, a: u64, b: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let m = 0;
    let t = a;
    let it = 0;
    while it < MAX_TOK && t < b && t < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        if un_tk(t) == TK_IDENT {
            let s = un_tv(t);
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            if un_tp(t + 1, P_LP) {
                let e = sf_match(t + 1);
                m = m | gn_cmask_d(dep - 1, s, t + 1, e);
                t = e + 1;
                continue;
            }
            if t == 0 || un_tp(t - 1, P_DOT) == 0 {
                if gn_isl[s] {
                    m = m | gn_lm[s];
                } else if gv_def[s] {
                    m = m | gn_gtaint(s, t);
                }
            }
        }
        t = t + 1;
    }
    return m;
}

// The mask of a call to s whose "(" is at lp and ")" at rp.
@rec(GN_DEPTH) fn gn_cmask_d(dep: u64, s: u64, lp: u64, rp: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if s == S_LOAD64 || s == S_LOAD8 {
        return 0;
    }
    if lp >= MAX_TOK {
        fail_at(1, 0);
    }
    let user = sf_user(s);
    let r = 0;
    if user {
        r = gn_rp[sf_fn_of(s)];
    }
    let m = r & not(GN_PMASK);
    let j = lp + 1;
    let k = 0;
    while j < rp && k < 4096 fuel 4096 {
        let e = gn_arg_end(j, rp);
        if e >= MAX_TOK {
            fail_at(1, 0);
        }
        if user == 0 || (r & gn_pbit(k)) != 0 {
            m = m | gn_emask_d(dep - 1, j, e);
        }
        j = e + 1;
        k = k + 1;
    }
    return m;
}

// The mask of argument k of the call whose "(" is at lp and ")" at rp.
fn gn_argmask(lp: u64, rp: u64, k: u64) -> u64 {
    if lp >= MAX_TOK {
        fail_at(1, 0);
    }
    let j = lp + 1;
    let i = 0;
    while j < rp && i < 4096 fuel 4096 {
        let e = gn_arg_end(j, rp);
        if i == k {
            return gn_emask(j, e);
        }
        if e >= MAX_TOK {
            fail_at(1, 0);
        }
        j = e + 1;
        i = i + 1;
    }
    return 0;
}

// Whether token t starts a statement (after "{", "}" or ";").
fn gn_stmt_at(t: u64) -> u64 {
    if t == 0 {
        return 1;
    }
    return un_tp(t - 1, P_LB) || un_tp(t - 1, P_RB) || un_tp(t - 1, P_SEMI);
}

// The "=" of an assignment statement at t ("x = e;" or "g[i] = e;"), else 0.
fn gn_assign_eq(t: u64) -> u64 {
    if un_tk(t) != TK_IDENT || gn_stmt_at(t) == 0 {
        return 0;
    }
    if un_tp(t + 1, P_EQ) {
        return t + 1;
    }
    if un_tp(t + 1, P_LS) {
        let r = sf_match(t + 1);
        if un_tp(r + 1, P_EQ) {
            return r + 1;
        }
    }
    return 0;
}

// Function i's parameters (mask bit k) and lets (0) as the locals.
fn gn_marklocals(i: u64) -> u64 {
    gn_locals_clear();
    let np = gn_params(i);
    let k = 0;
    while k < np fuel 256 {
        gn_local(gn_psym[k], gn_pbit(k));
        k = k + 1;
    }
    let t = sf_bs[i];
    let be = sf_be[i];
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && un_tv(t) == S_LET {
            gn_local(un_tv(t + 1), 0);
        }
        t = t + 1;
    }
    return 0;
}

// Begin function i: its locals, then their masks joined over every
// assignment, to a fixed point.
fn gn_fn_begin(i: u64) -> u64 {
    gn_marklocals(i);
    let bs = sf_bs[i];
    let be = sf_be[i];
    let t = bs;
    let round = 0;
    let ch = 1;
    while ch && round < 64 fuel 64 {
        ch = 0;
        round = round + 1;
        t = bs;
        while t < be fuel MAX_TOK {
            let n = SYM_CAP;
            let e0 = 0;
            let v = SYM_CAP;
            if un_tk(t) == TK_IDENT {
                v = un_tv(t);
                if v >= SYM_CAP {
                    fail_at(1, 0);
                }
            }
            if v == S_LET {
                n = un_tv(t + 1);
                let q = sf_find_p(t, P_EQ);
                if q >= MAX_TOK {
                    fail_at(1, 0);
                }
                e0 = q + 1;
            } else if v < SYM_CAP && gn_assign_eq(t) == t + 1 && gn_isl[v] {
                n = v;
                e0 = t + 2;
            }
            if n < SYM_CAP {
                let e1 = gn_arg_end(e0, be);
                let m = gn_emask(e0, e1);
                if (gn_lm[n] | m) != gn_lm[n] {
                    gn_lm[n] = gn_lm[n] | m;
                    ch = 1;
                }
            }
            t = t + 1;
        }
    }
    return 0;
}

// The intrinsics that write memory at their first argument (store64,
// store8, store32, store64_nt and the wide forms vcopy and vzero) and
// those that read memory at it (load64, load8, load32, viszero, veq);
// vcopy and veq also read at their second. Each is a store or a load of
// every summary and check here.
@total fn gn_st(s: u64) -> u64 {
    return s == S_STORE64 || s == S_STORE8 || s == S_STORE32 || s == S_STORE64_NT || s == S_VCOPY || s == S_VZERO;
}

@total fn gn_ld(s: u64) -> u64 {
    return s == S_LOAD64 || s == S_LOAD8 || s == S_LOAD32 || s == S_VISZERO || s == S_VEQ;
}

@total fn gn_ld2(s: u64) -> u64 {
    return s == S_VCOPY || s == S_VEQ;
}

fn gn_io(s: u64) -> u64 {
    return s == S_READ || s == S_WRITE || s == S_ARENA || s == S_MMAP || s == S_ARGV || s == S_MPROTECT || s == S_CALL2 || s == S_SYSCALL6 || s == S_ARENA_RESERVE || s == S_ADC || s == S_SBB || s == S_MFENCE || s == S_SFENCE || s == S_PAUSE || s == S_RDTSC || s == S_FENCE_SL;
}

// One round of function i's summaries: 1 when one changed.
fn gn_summ(i: u64) -> u64 {
    gn_fn_begin(i);
    let bs = sf_bs[i];
    let be = sf_be[i];
    let pw = gn_pw[i];
    let pl = gn_pl[i];
    let rp = gn_rp[i];
    let fx = gn_fx[i];
    let t = bs;
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT {
            let s = un_tv(t);
            if un_tp(t + 1, P_LP) {
                let r = sf_match(t + 1);
                if gn_st(s) {
                    pw = pw | (gn_argmask(t + 1, r, 0) & GN_PMASK);
                    fx = fx | 2;
                    if gn_ld2(s) {
                        pl = pl | (gn_argmask(t + 1, r, 1) & GN_PMASK);
                    }
                } else if gn_ld(s) {
                    pl = pl | (gn_argmask(t + 1, r, 0) & GN_PMASK);
                    if gn_ld2(s) {
                        pl = pl | (gn_argmask(t + 1, r, 1) & GN_PMASK);
                    }
                } else if gn_io(s) {
                    fx = fx | 4;
                } else if sf_user(s) {
                    let c = sf_fn_of(s);
                    let cw = gn_pw[c];
                    let cl = gn_pl[c];
                    if (cw | cl) != 0 {
                        let k = 0;
                        let j = t + 2;
                        while j < r && k < 4096 fuel 4096 {
                            let e = gn_arg_end(j, r);
                            if e >= MAX_TOK {
                                fail_at(1, 0);
                            }
                            if ((cw | cl) & gn_pbit(k)) != 0 {
                                let am = gn_emask(j, e) & GN_PMASK;
                                if (cw & gn_pbit(k)) != 0 {
                                    pw = pw | am;
                                }
                                if (cl & gn_pbit(k)) != 0 {
                                    pl = pl | am;
                                }
                            }
                            j = e + 1;
                            k = k + 1;
                        }
                    }
                }
            } else if s == S_RETURN {
                let e = gn_arg_end(t + 1, be);
                rp = rp | gn_emask(t + 1, e);
            } else if s < SYM_CAP && gn_assign_eq(t) != 0 && gn_isl[s] == 0 && gv_def[s] {
                fx = fx | 1;
                gn_asg[s] = 1;
            }
        }
        t = t + 1;
    }
    let ch = pw != gn_pw[i] || pl != gn_pl[i] || rp != gn_rp[i] || fx != gn_fx[i];
    gn_pw[i] = pw;
    gn_pl[i] = pl;
    gn_rp[i] = rp;
    gn_fx[i] = fx;
    return ch;
}

// ---- the checks ----

fn gn_fn_line(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let t = fl_tok[i];
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_line[t];
}

// The generations' names resolve (150).
fn gn_resolve() -> u64 {
    let g = 0;
    while g < gn_n fuel GN_MAX {
        let t = gn_tok[g];
        let line = tok_line[t];
        let bit = 1 << g;
        if sf_user(gn_ender[g]) == 0 {
            fail_at(150, line);
        }
        let cs = gn_ctr[g];
        if cs > SYM_CAP {
            fail_at(1, 0);
        }
        if cs != 0 && gv_def[cs - 1] == 0 {
            fail_at(150, line);
        }
        let len = gn_item_at(t);
        if t >= MAX_TOK || len >= MAX_TOK {
            fail_at(1, 0);
        }
        let j = t + 5;
        let end = t + len;
        while j < end && j < MAX_TOK fuel MAX_TOK {
            if un_tk(j) == TK_IDENT && (un_tp(j + 1, P_COMMA) || un_tp(j + 1, P_SEMI)) {
                let s = un_tv(j);
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                if (gn_grow[s] & bit) != 0 && sf_user(s) == 0 {
                    fail_at(150, line);
                }
                if (gn_prot[s] & bit) != 0 && sf_user(s) == 0 && gv_def[s] == 0 {
                    fail_at(150, line);
                }
                if (gn_rd[s] & bit) != 0 && gv_def[s] == 0 {
                    fail_at(150, line);
                }
            }
            j = j + 1;
        }
        g = g + 1;
    }
    // every "U@G" and every @cache names a generation
    let y = 0;
    while y < n_sym && y < SYM_CAP fuel SYM_CAP {
        let gs = gn_ug[y];
        if gs > SYM_CAP {
            fail_at(1, 0);
        }
        if gs != 0 && gn_of[gs - 1] == 0 {
            let dt = un_dtok[y];
            if dt >= MAX_TOK {
                fail_at(1, 0);
            }
            fail_at(150, tok_line[dt]);
        }
        y = y + 1;
    }
    let v = 0;
    while v < n_vr && v < MAX_VR fuel MAX_VR {
        let n = vr_sym[v];
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        let c = gn_vcache[n];
        if c > SYM_CAP {
            fail_at(1, 0);
        }
        if c != 0 && gn_of[c - 1] == 0 {
            fail_at(150, vr_line[v]);
        }
        v = v + 1;
    }
    return 0;
}

// Whether s is a local or parameter name in function i (a parameter, or
// some "let s").
fn gn_isl_any(i: u64, s: u64) -> u64 {
    let np = gn_params(i);
    let k = 0;
    while k < np && k < 256 fuel 256 {
        if gn_psym[k] == s {
            return 1;
        }
        k = k + 1;
    }
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[i];
    let be = sf_be[i];
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && un_tv(t) == S_LET && un_tk(t + 1) == TK_IDENT && un_tv(t + 1) == s {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// Callers: function x's at gn_rcl[gn_rcb[x] .. gn_rcb[x + 1]].
var gn_rcb: [u64; 65537];
var gn_rcf: [u64; SF_FN];
var gn_rcl: [u64; SF_MAXE];
fn gn_callers() -> u64 {
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let b = sf_ef[i];
        let en = sf_en[i];
        if b >= SF_MAXE || en > SF_MAXE {
            fail_at(1, 0);
        }
        let k = b;
        while k < b + en && k < SF_MAXE fuel SF_MAXE {
            let c = sf_edge[k];
            if c >= SF_FN {
                fail_at(1, 0);
            }
            let n = gn_rcb[c + 1];
            if n >= SF_MAXE {
                fail_at(1, 0);
            }
            gn_rcb[c + 1] = n + 1;
            k = k + 1;
        }
        i = i + 1;
    }
    i = 1;
    while i <= n_fl && i <= MAX_FN fuel 65537 {
        let a = gn_rcb[i];
        let p = gn_rcb[i - 1];
        if a > SF_MAXE || p > SF_MAXE {
            fail_at(1, 0);
        }
        gn_rcb[i] = a + p;
        i = i + 1;
    }
    i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let b = sf_ef[i];
        let en = sf_en[i];
        if b >= SF_MAXE || en > SF_MAXE {
            fail_at(1, 0);
        }
        let k = b;
        while k < b + en && k < SF_MAXE fuel SF_MAXE {
            let c = sf_edge[k];
            if c >= SF_FN {
                fail_at(1, 0);
            }
            let f = gn_rcf[c];
            let at = gn_rcb[c];
            if f >= SF_MAXE || at >= SF_MAXE {
                fail_at(1, 0);
            }
            let q = at + f;
            if q >= SF_MAXE {
                fail_at(1, 0);
            }
            gn_rcl[q] = i;
            gn_rcf[c] = f + 1;
            k = k + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether every caller of function x may write bit's data (one at least).
fn gn_callers_all(x: u64, bit: u64) -> u64 {
    if x >= SF_FN {
        fail_at(1, 0);
    }
    let b = gn_rcb[x];
    let e = gn_rcb[x + 1];
    if e == b {
        return 0;
    }
    let k = b;
    while k < e && k < SF_MAXE fuel SF_MAXE {
        let c = gn_rcl[k];
        if c >= SF_FN {
            fail_at(1, 0);
        }
        if (gn_aw[c] & bit) == 0 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Which generations' enders each function may reach, which functions may
// write each generation's data, quiet functions and the scratch globals.
fn gn_graph() -> u64 {
    gn_callers();
    let g = 0;
    while g < gn_n fuel GN_MAX {
        let bit = 1 << g;
        let e = sf_fn_of(gn_ender[g]);
        gn_rch[e] = gn_rch[e] | bit;
        gn_aw[e] = gn_aw[e] | bit;
        let i = 0;
        while i < n_fl && i < MAX_FN fuel MAX_FN {
            let fs = fl_sym[i];
            if fs >= SYM_CAP {
                fail_at(1, 0);
            }
            if (gn_grow[fs] & bit) != 0 {
                gn_aw[i] = gn_aw[i] | bit;
            }
            i = i + 1;
        }
        g = g + 1;
    }
    // reach and quiet, to a fixed point over the call graph
    let i = 0;
    while i < n_fl fuel MAX_FN {
        gn_q[i] = (gn_fx[i] & 7) == 0;
        i = i + 1;
    }
    let ch = 1;
    let round = 0;
    while ch && round < SF_FN fuel SF_FN {
        ch = 0;
        round = round + 1;
        let x = 0;
        while x < sf_nord fuel SF_FN {
            i = sf_ord[x];
            let b = sf_ef[i];
            let e = b + sf_en[i];
            let k = b;
            while k < e && k < SF_MAXE fuel SF_MAXE {
                let c = sf_edge[k];
                if (gn_rch[c] | gn_rch[i]) != gn_rch[i] {
                    gn_rch[i] = gn_rch[i] | gn_rch[c];
                    ch = 1;
                }
                if gn_q[i] && gn_q[c] == 0 {
                    gn_q[i] = 0;
                    ch = 1;
                }
                k = k + 1;
            }
            x = x + 1;
        }
    }
    // writers: a helper all of whose callers may write may write
    ch = 1;
    round = 0;
    while ch && round < SF_FN fuel SF_FN {
        ch = 0;
        round = round + 1;
        g = 0;
        while g < gn_n fuel GN_MAX {
            let bit = 1 << g;
            i = 0;
            while i < n_fl fuel MAX_FN {
                if (gn_aw[i] & bit) == 0 && gn_callers_all(i, bit) {
                    gn_aw[i] = gn_aw[i] | bit;
                    ch = 1;
                }
                i = i + 1;
            }
            g = g + 1;
        }
    }
    // scratch: a global that only one generation's pure functions name
    i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let fs = fl_sym[i];
        if fs >= SYM_CAP {
            fail_at(1, 0);
        }
        let gp = gn_fgen[fs];
        if gp > GN_MAX {
            fail_at(1, 0);
        }
        gn_marklocals(i);
        let t = sf_bs[i];
        let be = sf_be[i];
        while t < be fuel MAX_TOK {
            if un_tk(t) == TK_IDENT {
                let s = un_tv(t);
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                if gv_def[s] && gn_isl[s] == 0 {
                    if gp == 0 {
                        gn_gnp[s] = 1;
                    } else {
                        gn_gpg[s] = gn_gpg[s] | (1 << (gp - 1)) | 16;
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    let y = 0;
    while y < n_sym fuel SYM_CAP {
        let p = gn_gpg[y] & 15;
        if gn_gnp[y] == 0 && p != 0 && (p & (p - 1)) == 0 && gn_prot[y] == 0 && gn_rd[y] == 0 {
            gn_scr[y] = p;
        }
        y = y + 1;
    }
    return 0;
}

// 151: writes of a generation's data outside its writers, in function i.
fn gn_writes(i: u64) -> u64 {
    let all = (1 << gn_n) - 1;
    let not = all & not(gn_aw[i]);
    if not == 0 {
        return 0;
    }
    gn_fn_begin(i);
    let t = sf_bs[i];
    let be = sf_be[i];
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT {
            let s = un_tv(t);
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            let line = tok_line[t];
            if un_tp(t + 1, P_LP) {
                let r = sf_match(t + 1);
                if gn_st(s) {
                    let am = gn_argmask(t + 1, r, 0);
                    if ((am >> 48) & not) != 0 {
                        sf_viol(151, line);
                    }
                } else if sf_user(s) {
                    if (gn_prot[s] & not) != 0 {
                        sf_viol(151, line);
                    }
                    let cw = gn_pw[sf_fn_of(s)];
                    if cw != 0 {
                        let k = 0;
                        let j = t + 2;
                        while j < r && k < 4096 fuel 4096 {
                            let e = gn_arg_end(j, r);
                            if e >= MAX_TOK {
                                fail_at(1, 0);
                            }
                            if (cw & gn_pbit(k)) != 0 && ((gn_emask(j, e) >> 48) & not) != 0 {
                                sf_viol(151, line);
                            }
                            j = e + 1;
                            k = k + 1;
                        }
                    }
                }
            } else if gn_assign_eq(t) != 0 && gn_isl[s] == 0 && gv_def[s] {
                if (gn_prot[s] & not) != 0 {
                    sf_viol(151, line);
                }
                let g = 0;
                while g < gn_n fuel GN_MAX {
                    if gn_ctr[g] == s + 1 && ((not >> g) & 1) != 0 {
                        sf_viol(151, line);
                    }
                    g = g + 1;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether global s is one a pure function of generation g may read: the
// generation's data or read list, its scratch, or a global nobody assigns.
fn gn_readable(s: u64, g: u64) -> u64 {
    if s >= SYM_CAP || g >= GN_MAX {
        fail_at(1, 0);
    }
    let bit = 1 << g;
    return (gn_prot[s] & bit) != 0 || (gn_rd[s] & bit) != 0 || (gn_scr[s] & bit) != 0 || gn_asg[s] == 0;
}

// 153 for the globals function i names, and its quiet callees' (once each).
var gn_seen: [u64; SF_FN];
@capacity(MAX_FN, fatal) var gn_stamp: u64;
fn gn_reads(i: u64, g: u64, line: u64, lv: u64) -> u64 {
    return gn_reads_d(GN_RDEP, i, g, line, lv);
}

// gn_reads with a depth budget dep: the walk stops at level 4097 (lv), so
// GN_RDEP is never spent.
@rec(GN_RDEP) fn gn_reads_d(dep: u64, i: u64, g: u64, line: u64, lv: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if i >= SF_FN {
        fail_at(1, 0);
    }
    if gn_seen[i] == gn_stamp || lv > 4096 {
        return 0;
    }
    gn_seen[i] = gn_stamp;
    let t = sf_bs[i];
    let be = sf_be[i];
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && (t == 0 || un_tp(t - 1, P_DOT) == 0) {
            let s = un_tv(t);
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            let l = line;
            if lv == 0 {
                l = tok_line[t];
            }
            if un_tp(t + 1, P_LP) {
                if sf_user(s) {
                    let c = sf_fn_of(s);
                    if gn_fgen[s] == 0 && gn_q[c] {
                        gn_reads_d(dep - 1, c, g, l, lv + 1);
                    }
                }
            } else if gv_def[s] && gn_isl_any(i, s) == 0 && gn_readable(s, g) == 0 {
                sf_viol(153, l);
            }
        }
        t = t + 1;
    }
    return 0;
}

fn gn_all_early(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let b = gn_pstb[s];
    if b == 0 || b > 1048576 {
        return 0;
    }
    let k = 0;
    while k < fn_np[s] && k < 4096 fuel 4096 {
        let q = b - 1 + k;
        if q >= 1048576 {
            fail_at(1, 0);
        }
        let st = gn_psv[q];
        if st == 0 || st > 4 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// 152, 153 and 157 for a @pure_in function i.
fn gn_pure(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let g1 = gn_fgen[s];
    if g1 == 0 {
        return 0;
    }
    if g1 > GN_MAX {
        fail_at(1, 0);
    }
    let g = g1 - 1;
    let bit = 1 << g;
    if (gn_rch[i] & bit) != 0 {
        sf_viol(152, gn_fn_line(i));
    }
    gn_fn_begin(i);
    let t = sf_bs[i];
    let be = sf_be[i];
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT {
            let c = un_tv(t);
            if c >= SYM_CAP {
                fail_at(1, 0);
            }
            let line = tok_line[t];
            if un_tp(t + 1, P_LP) {
                let r = sf_match(t + 1);
                if gn_st(c) {
                    if ((gn_argmask(t + 1, r, 0) >> 52) & bit) == 0 {
                        sf_viol(152, line);
                    }
                } else if gn_io(c) {
                    sf_viol(152, line);
                } else if sf_user(c) {
                    if gn_fgen[c] != g1 && gn_helper(s, c) == 0 && gn_q[sf_fn_of(c)] == 0 {
                        sf_viol(152, line);
                    }
                }
            } else if gn_assign_eq(t) != 0 && gn_isl[c] == 0 && gv_def[c] && (gn_scr[c] & bit) == 0 {
                sf_viol(152, line);
            }
        }
        t = t + 1;
    }
    if gn_stamp >= MAX_FN {
        fail_at(1, 0);
    }
    gn_stamp = gn_stamp + 1;
    gn_reads(i, g, gn_fn_line(i), 0);
    // a memoised function's key is its arguments: values, never loaded through
    if gn_maddr[s] != 0 && (gn_pl[i] != 0 || rg_spn[s] != 0) {
        sf_viol(157, gn_fn_line(i));
    }
    // every parameter early enough to memoise, but more than three of them
    if gn_maddr[s] == 0 && fn_np[s] > 3 && gn_all_early(s) {
        sf_viol(157, gn_fn_line(i));
    }
    return 0;
}

// ---- stages (156): tl0c/modes.tl md_stage_flow, the stage axis ----

// From sf_check (tl0c/safety.tl), after the call graph and before the
// units pass: the summaries, then 150 to 153, 156 and 157.
fn gn_check() -> u64 {
    if gn_n == 0 && gn_npure == 0 && gn_nstaged == 0 && gn_ncache == 0 {
        return 0;
    }
    gn_resolve();
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if gn_fpure[s] != 0 && gn_fgen[s] == 0 {
            fail_at(150, gn_fn_line(i));
        }
        i = i + 1;
    }
    if gn_n != 0 {
        let ch = 1;
        let round = 0;
        while ch && round < 64 fuel 64 {
            ch = 0;
            round = round + 1;
            let k = 0;
            while k < sf_nord fuel SF_FN {
                if gn_summ(sf_ord[k]) {
                    ch = 1;
                }
                k = k + 1;
            }
        }
        gn_graph();
    }
    i = 0;
    while i < n_fl fuel MAX_FN {
        if gn_n != 0 {
            gn_writes(i);
            gn_pure(i);
        }
        if gn_nstaged != 0 {
            // the stage axis of tl0c/modes.tl (156)
            md_stage_flow(i);
        }
        i = i + 1;
    }
    gn_locals_clear();
    return 0;
}

// ---- the units pass (units.tl): 154 and 155 ----

// A call to n: one more for each generation whose ender it may reach.
fn gn_call_ends(n: u64) -> u64 {
    if gn_n == 0 || sf_user(n) == 0 {
        return 0;
    }
    let r = gn_rch[sf_fn_of(n)];
    let g = 0;
    while g < gn_n fuel GN_MAX {
        if ((r >> g) & 1) != 0 {
            let n = gn_ngen[g];
            if n >= T0_U64_MAX {
                fail_at(1, 0);
            }
            gn_ngen[g] = n + 1;
        }
        g = g + 1;
    }
    return 0;
}

// The loop whose condition starts at t: its body's ender calls count at
// its entry (its next turn runs past them).
fn gn_loop_ends(t: u64) -> u64 {
    if gn_n == 0 {
        return 0;
    }
    let b = t;
    while b < MAX_TOK && un_tk(b) != TK_EOF && un_tp(b, P_LB) == 0 fuel MAX_TOK {
        b = b + 1;
    }
    if un_tp(b, P_LB) == 0 {
        return 0;
    }
    let e = sf_match(b);
    let k = b;
    while k < e fuel MAX_TOK {
        if un_tk(k) == TK_IDENT && un_tp(k + 1, P_LP) {
            gn_call_ends(un_tv(k));
        }
        k = k + 1;
    }
    return 0;
}

fn gn_fstart() -> u64 {
    let g = 0;
    while g < GN_MAX fuel GN_MAX {
        gn_ngen[g] = 0;
        g = g + 1;
    }
    return 0;
}

// Local n got a value of unit u now.
@total fn gn_bind(n: u64, u: u64) -> u64 {
    let g = gn_ugen(u);
    if g != 0 && g <= GN_MAX && n < SYM_CAP {
        gn_lgen[n] = gn_ngen[g - 1];
    }
    return 0;
}

// A read of local n of unit u: 154 when an ender call came since its value.
@total fn gn_stale(n: u64, u: u64, line: u64) -> u64 {
    let g = gn_ugen(u);
    if g != 0 && g <= GN_MAX && n < SYM_CAP && gn_lgen[n] < gn_ngen[g - 1] {
        // 212 for an authorization the ender revokes (tl0c/taint.tl)
        un_fail(tn_auth_code(u, 154, 212), line);
    }
    return 0;
}

// A value of unit u stored into global x (its symbol + 1; 0: memory): 155
// unless x is a @cache of u's generation.
fn gn_store(x: u64, u: u64, line: u64) -> u64 {
    let g = gn_ugen(u);
    if g == 0 {
        return 0;
    }
    if x > SYM_CAP {
        fail_at(1, 0);
    }
    if x != 0 {
        let c = gn_vcache[x - 1];
        if c > SYM_CAP {
            fail_at(1, 0);
        }
        if c != 0 && gn_of[c - 1] == g {
            return 0;
        }
    }
    un_fail(tn_auth_code(u, 155, 213), line);
    return 0;
}

// ---- tlc check0 ----

fn gn_say(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 96 fuel 96 {
        if gn_txt[i] == '|' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 96 && gn_txt[i] != '|' && gn_txt[i] != 0 fuel 96 {
        put(gn_txt[i]);
        i = i + 1;
    }
    return 0;
}

fn gn_report() -> u64 {
    if gn_n == 0 && gn_npure == 0 && gn_nstaged == 0 && gn_ncache == 0 {
        return 0;
    }
    gn_say(0);
    put_num(gn_n);
    gn_say(1);
    put_num(gn_npure);
    gn_say(2);
    put_num(gn_nmemo);
    gn_say(3);
    put_num(gn_ncache);
    gn_say(4);
    put_num(gn_nstaged);
    gn_say(5);
    put_num(gn_nsites);
    gn_say(6);
    put(10);
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
