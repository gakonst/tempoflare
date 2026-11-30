// tvx source side (prefix tvs_): tl0 semantics of a function body, run
// symbolically over tvx terms on the current path, straight from tl0c's
// token table (the same tokens gen.tl compiled). Fragment v1: loop-free
// bodies with lets, assignments, if/else, return, + - * & | ^ << >> (checked
// traps), comparisons, && || !, consts, direct calls (opaque, or inlined
// where cost.tl's IC_INL events say tl0c inlined them), global scalars and
// arrays (u64 and u8, bounds traps), load*/store*, bufaddr, wadd/wsub/wmul
// and the other arithmetic intrinsics, exit. Anything else stops the run
// with TVO_SKIP and a reason (tvs_rname).
//
// A trap the x86 side checked was decided by it first (it runs first on
// the path), so the source sees it settled. A trap x86 has no check for
// is decided from the path when it can be; else, when tl0c's checker
// proved it unreachable (sf_pvs == 4 at its token), it is assumed false
// (tvs_nassume counts it); else the source forks on it and its trap path
// will not match x86.

const TVS_DEP = 200;
const TVS_ENV = 4096;

// skip reasons (tvs_rname)
const TSR_WHILE = 1;
const TSR_STRUCT = 2;
const TSR_DIV = 3;
const TSR_INTR = 4;
const TSR_SPAN = 5;
const TSR_DEEP = 6;
const TSR_NAME = 7;
const TSR_SYNTAX = 8;
const TSR_ENV = 9;
const TSR_STR = 10;
const TSR_ARR = 11;
const TSR_BREAK = 12;
const TSR_CALL = 13;
const TSR_NORET = 14;
const TSR_AMBIG = 15;

var tvs_msgs: [u8; 256] = "ok|while|struct|div-const|intrinsic|span-entry|deep|name|syntax|env|string|array-arg|break|call|noret|inline-ambiguous|";

var tvs_tp: u64;        // the current token
var tvs_fn: u64;        // the function index being validated
var tvs_st: u64;        // nonzero once the run stopped (outcome set)
var tvs_rflag: u64;     // a return was executed (in the current body)
var tvs_rv: u64;        // its value
var tvs_nassume: u64;   // checker facts assumed on this path
// locals: symbol and term, innermost last; tvs_eb is the current body's base
var tvs_es: [u64; TVS_ENV];
var tvs_ev: [u64; TVS_ENV];
var tvs_en: u64;
var tvs_eb: u64;
// symbol -> fn index + 1
var tvs_fidx: [u64; SYM_CAP];
// the intrinsic name stopped on
var tvs_isym: u64;
// the trap that ended the run was a body check (an operator, index or
// intrinsic check, which no checker proof note covers), not an entry check
var tvs_tforked: u64;
// the path's facts the x86 run left (tvp_lp[0..tvs_xnl))
var tvs_xnl: u64;
// the trap that ended the run was a body check on a value loaded from memory
var tvs_tglob: u64;
// eqx mode (src-tl/tvx/eq.tl sets it): every call is inlined except to
// symbols with tvs_eqo[s] != 0, constant divisors are exact UDIV terms,
// viszero(a, n) for a constant n in 8..64, n % 8 == 0, is
// BOOL(EQ(OR of its 8-byte loads)), and a u64 global's load is bounded by
// the checker's invariant of it (sf_ghi: its @range, its stores).
var tvs_eqx: u64;
var tvs_eqo: [u8; SYM_CAP];
// eqx word predicates: a call to s with tvs_eqw[s] == 1 (w_eq(a, b)) or 2
// (w_is_zero(a)) is BOOL(EQ(W(a) - W(b))) or BOOL(EQ(W(a))), W(x) the
// opaque word unknown at address term x (tvt_havoc(3, x)): the word
// contracts as predicates over shared word unknowns.
var tvs_eqw: [u8; SYM_CAP];

@total fn tvs_kind(t: u64) -> u64 {
    if t >= MAX_TOK {
        return 0;
    }
    return tok_kind[t];
}

@total fn tvs_val(t: u64) -> u64 {
    if t >= MAX_TOK {
        return 0;
    }
    return tok_val[t];
}

@total fn tvs_isp(t: u64, p: u64) -> u64 {
    return tvs_kind(t) == TK_P && tvs_val(t) == p;
}

@total fn tvs_iskw(t: u64, s: u64) -> u64 {
    return tvs_kind(t) == TK_IDENT && tvs_val(t) == s;
}

fn tvs_adv() -> u64 {
    let t = tvs_tp;
    if t < MAX_TOK {
        tvs_tp = t + 1;
    }
    return 0;
}

fn tvs_stop(r: u64) -> u64 {
    if tvs_st == 0 {
        tvs_st = 1;
        tvc_out(TVC_SRC, TVO_SKIP, r);
    }
    return 0;
}

fn tvs_eatp(p: u64) -> u64 {
    if tvs_isp(tvs_tp, p) {
        tvs_adv();
        return 1;
    }
    return 0;
}

fn tvs_wantp(p: u64) -> u64 {
    if tvs_eatp(p) == 0 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    return 1;
}

// Build the symbol -> fn index map (once).
fn tvs_init() -> u64 {
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let s = fl_sym[i];
        if s < SYM_CAP {
            tvs_fidx[s] = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- locals ----

fn tvs_bind(s: u64, v: u64) -> u64 {
    let n = tvs_en;
    if n >= TVS_ENV {
        tvs_stop(TSR_ENV);
        return 0;
    }
    tvs_es[n] = s;
    tvs_ev[n] = v;
    tvs_en = n + 1;
    return 0;
}

// The slot + 1 of local s in the current body, 0 if none.
fn tvs_local(s: u64) -> u64 {
    let n = tvs_en;
    if n > TVS_ENV {
        return 0;
    }
    let q = 0;
    while q < TVS_ENV fuel TVS_ENV {
        if n <= tvs_eb || n == 0 {
            return 0;
        }
        n = n - 1;
        if tvs_es[n] == s {
            return n + 1;
        }
        q = q + 1;
    }
    return 0;
}

// Global scalar loads of this path (symbol, value), for the checker's
// bound on each global (@range, or infer.tl's bound on every store:
// safety.tl sf_ghi), which gen.tl's elided checks may rest on.
const TVS_GL = 64;
var tvs_gls: [u64; TVS_GL];
var tvs_glv: [u64; TVS_GL];
var tvs_gln: u64;
var tvs_glused: u64;

fn tvs_glnote(s: u64, v: u64) -> u64 {
    let n = tvs_gln;
    if n >= TVS_GL {
        return 0;
    }
    tvs_gls[n] = s;
    tvs_glv[n] = v;
    tvs_gln = n + 1;
    return 0;
}

// Assume the checker's bound of every global loaded so far (each counted):
// 1 if one contradicts the path (the path is not a run: TVO_DEAD).
fn tvs_glassume() -> u64 {
    let n = tvs_gln;
    let i = tvs_glused;
    while i < n && i < TVS_GL fuel TVS_GL {
        let g = tvs_gls[i];
        if g < SYM_CAP {
            let hi = sf_ghi(g);
            if hi < TVT_MAXK {
                let p = tvt_ult(tvs_glv[i], tvt_k(hi + 1));
                let kv = tvp_known(p);
                if kv == 0 {
                    tvs_nassume = wadd(tvs_nassume, 1);
                    tvs_st = 1;
                    tvc_out(TVC_SRC, TVO_DEAD, 0);
                    return 1;
                }
                if kv == 2 {
                    tvp_assume(p);
                    tvs_nassume = wadd(tvs_nassume, 1);
                }
            }
        }
        i = i + 1;
    }
    tvs_glused = n;
    return 0;
}

// ---- traps ----

// The source traps when p holds at token tok (the checker's proof note
// for the check is sf_pvs[tok]): 1 if this path traps (the run stops).
fn tvs_trap(p: u64, tok: u64) -> u64 {
    if tvs_st != 0 {
        return 1;
    }
    let v = tvp_known(p);
    if v != 0 && tvs_glused < tvs_gln {
        // the globals' checker bounds first
        if tvs_glassume() {
            return 1;
        }
        v = tvp_known(p);
    }
    if v == 1 && tok < MAX_TOK && sf_pvs[tok] == 4 {
        // the path traps where the checker proved no trap: the path
        // contradicts a checker fact (not a run under the facts)
        tvs_nassume = wadd(tvs_nassume, 1);
        tvs_st = 1;
        tvc_out(TVC_SRC, TVO_DEAD, 0);
        return 1;
    }
    if v == 2 && tok < MAX_TOK && sf_pvs[tok] == 4 {
        tvp_assume(tvt_notp(p));
        tvs_nassume = wadd(tvs_nassume, 1);
        return 0;
    }
    if v == 2 {
        v = tvp_decide(p);
    }
    if v == 1 {
        // a body check (not an @pre/@span entry check)
        // and x86 never tested it (its predicate is not among the facts
        // of the x86 run: a flipped or wrong check still fails)
        tvs_tforked = tok < MAX_TOK && tvp_among(tvt_pbase(p), tvs_xnl) == 0;
        tvs_tglob = tok < MAX_TOK && tvt_hasload(6, tvt_pbase(p));
        tvs_st = 1;
        tvc_out(TVC_SRC, TVO_TRAP, 0);
        return 1;
    }
    return 0;
}

// ---- expressions ----

@total fn tvs_binop(t: u64) -> u64 {
    if tvs_kind(t) != TK_P {
        return 0;
    }
    let p = tvs_val(t);
    if p == P_OROR {
        return 1;
    }
    if p == P_ANDAND {
        return 2;
    }
    if p == P_EQEQ || p == P_NE || p == P_LT || p == P_LE || p == P_GT || p == P_GE {
        return 3;
    }
    if p == P_PIPE {
        return 4;
    }
    if p == P_CARET {
        return 5;
    }
    if p == P_AMP {
        return 6;
    }
    if p == P_SHL || p == P_SHR {
        return 7;
    }
    if p == P_PLUS || p == P_MINUS {
        return 8;
    }
    if p == P_STAR || p == P_SLASH || p == P_PCT {
        return 9;
    }
    return 0;
}

// a op b for a non-short-circuit operator p at token t.
fn tvs_apply(p: u64, a: u64, b: u64, t: u64) -> u64 {
    if p == P_PLUS {
        if tvs_trap(tvt_cadd(a, b), t) {
            return 0;
        }
        return tvt_add(a, b);
    }
    if p == P_MINUS {
        if tvs_trap(tvt_ult(a, b), t) {
            return 0;
        }
        return tvt_sub(a, b);
    }
    if p == P_STAR {
        if tvs_trap(tvt_cmul(a, b), t) {
            return 0;
        }
        return tvt_mul(a, b);
    }
    if p == P_SLASH || p == P_PCT {
        // a constant divisor: tl0c's multiply sequences meet UDIV through
        // tvx/intr.tl's rewrites
        if tvs_trap(tvt_eq(b, tvt_k(0)), t) {
            return 0;
        }
        if p == P_SLASH {
            return tvt_udiv(a, b);
        }
        return tvt_urem(a, b);
    }
    if p == P_SHL || p == P_SHR {
        if tvs_trap(tvt_shbad(b), t) {
            return 0;
        }
        if p == P_SHL {
            return tvt_shl(a, b);
        }
        return tvt_shr(a, b);
    }
    if p == P_AMP {
        return tvt_and(a, b);
    }
    if p == P_PIPE {
        return tvt_or(a, b);
    }
    if p == P_CARET {
        return tvt_xor(a, b);
    }
    if p == P_EQEQ {
        return tvt_bool(tvt_eq(a, b));
    }
    if p == P_NE {
        return tvt_bool(tvt_ne(a, b));
    }
    if p == P_LT {
        return tvt_bool(tvt_ult(a, b));
    }
    if p == P_LE {
        return tvt_bool(tvt_ule(a, b));
    }
    if p == P_GT {
        return tvt_bool(tvt_ugt(a, b));
    }
    if p == P_GE {
        return tvt_bool(tvt_uge(a, b));
    }
    tvs_stop(TSR_SYNTAX);
    return 0;
}

// Skip an expression at precedence >= min without evaluating it (the
// right side of a short-circuited && or ||): to the token where a
// binary operator of lower precedence, ')', ',', ';', ']' or '{' at depth
// 0 is.
fn tvs_skipexpr(min: u64) -> u64 {
    let q = 0;
    while q < MAX_TOK fuel MAX_TOK {
        let t = tvs_tp;
        if t >= MAX_TOK - 1 {
            tvs_stop(TSR_SYNTAX);
            return 0;
        }
        if tvs_isp(t, P_LP) || tvs_isp(t, P_LS) {
            let e = sf_match(t);
            if e <= t || e >= MAX_TOK - 1 {
                tvs_stop(TSR_SYNTAX);
                return 0;
            }
            tvs_tp = e + 1;
        } else if tvs_isp(t, P_RP) || tvs_isp(t, P_COMMA) || tvs_isp(t, P_SEMI) || tvs_isp(t, P_RS) || tvs_isp(t, P_LB) || tvs_kind(t) == TK_EOF {
            return 0;
        } else {
            let b = tvs_binop(t);
            if b != 0 && b < min {
                return 0;
            }
            tvs_tp = t + 1;
        }
        q = q + 1;
    }
    return 0;
}

@rec(TVS_DEP) fn tvs_expr(dep: u64, min: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let a = tvs_unary(dep - 1);
    let q = 0;
    while q < MAX_TOK fuel MAX_TOK {
        if tvs_st != 0 {
            return 0;
        }
        let t = tvs_tp;
        let b = tvs_binop(t);
        if b == 0 || b < min {
            return a;
        }
        let p = tvs_val(t);
        tvs_adv();
        if p == P_ANDAND || p == P_OROR {
            // a's truth decides whether the right side runs
            let c = tvp_decide(tvt_ne(a, tvt_k(0)));
            if (p == P_ANDAND && c == 0) || (p == P_OROR && c == 1) {
                tvs_skipexpr(b + 1);
                a = tvt_k(c);
            } else {
                let r = tvs_expr(dep - 1, b + 1);
                a = tvt_bool(tvt_ne(r, tvt_k(0)));
            }
        } else {
            let r = tvs_expr(dep - 1, b + 1);
            if tvs_st != 0 {
                return 0;
            }
            a = tvs_apply(p, a, r, t);
        }
        q = q + 1;
    }
    return a;
}

// The global array element place a[i] at "[" token lb: its address (or
// 0 with tvs_st set), element size in tvs_esz.
var tvs_esz: u64;
@rec(TVS_DEP) fn tvs_index(dep: u64, s: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let lb = tvs_tp;
    tvs_adv();
    if s >= SYM_CAP || gv_def[s] == 0 {
        tvs_stop(TSR_NAME);
        return 0;
    }
    let ty = gv_ty[s];
    if ty >= MAX_TY || ty_kind[ty] != TYK_ARR {
        tvs_stop(TSR_STRUCT);
        return 0;
    }
    let e = ty_a[ty];
    let n = ty_b[ty];
    if e != TY_U64 && e != TY_U8 {
        tvs_stop(TSR_STRUCT);
        return 0;
    }
    let i = tvs_expr(dep - 1, 1);
    if tvs_st != 0 {
        return 0;
    }
    tvs_wantp(P_RS);
    if tvs_isp(tvs_tp, P_DOT) || tvs_isp(tvs_tp, P_LS) {
        tvs_stop(TSR_STRUCT);
        return 0;
    }
    if tvs_trap(tvt_uge(i, tvt_k(n)), lb) {
        return 0;
    }
    tvs_esz = 8;
    if e == TY_U8 {
        tvs_esz = 1;
    }
    return tvt_add(tvt_k(gv_addr[s]), tvt_scale(i, tvs_esz));
}

@rec(TVS_DEP) fn tvs_unary(dep: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let t = tvs_tp;
    if tvs_eatp(P_BANG) {
        let v = tvs_unary(dep - 1);
        return tvt_bool(tvt_eq(v, tvt_k(0)));
    }
    let k = tvs_kind(t);
    if k == TK_NUM {
        tvs_adv();
        return tvt_k(tvs_val(t));
    }
    if tvs_eatp(P_LP) {
        let v = tvs_expr(dep - 1, 1);
        tvs_wantp(P_RP);
        return v;
    }
    if k != TK_IDENT {
        if k == TK_STR {
            tvs_stop(TSR_STR);
        } else {
            tvs_stop(TSR_SYNTAX);
        }
        return 0;
    }
    let s = tvs_val(t);
    tvs_adv();
    if tvs_isp(tvs_tp, P_LP) {
        return tvs_call(dep - 1, s);
    }
    if tvs_isp(tvs_tp, P_LS) {
        let a = tvs_index(dep - 1, s);
        if tvs_st != 0 {
            return 0;
        }
        return tvc_load(TVC_SRC, a, tvs_esz);
    }
    if tvs_isp(tvs_tp, P_DOT) {
        tvs_stop(TSR_STRUCT);
        return 0;
    }
    let l = tvs_local(s);
    if l != 0 && l <= TVS_ENV {
        return tvs_ev[l - 1];
    }
    if s < SYM_CAP && cn_def[s] != 0 {
        return tvt_k(cn_val[s]);
    }
    if s < SYM_CAP && gv_def[s] != 0 {
        let ty = gv_ty[s];
        if ty == TY_U64 {
            let gv = tvc_load(TVC_SRC, tvt_k(gv_addr[s]), 8);
            tvs_glnote(s, gv);
            if tvs_eqx != 0 && tvt_isk(gv) == 0 {
                // the checker's invariant of the global (@range, stores)
                tvp_bound(gv, 0, sf_ghi(s));
                tvs_nassume = wadd(tvs_nassume, 1);
            }
            return gv;
        }
        if ty == TY_U8 {
            return tvc_load(TVC_SRC, tvt_k(gv_addr[s]), 1);
        }
        if ty < MAX_TY && ty_kind[ty] == TYK_ARR {
            // a global array as an argument: its address (gen_byte_buf)
            return tvt_k(gv_addr[s]);
        }
        tvs_stop(TSR_ARR);
        return 0;
    }
    tvs_stop(TSR_NAME);
    return 0;
}

// Arguments of an intrinsic call (after its "("): up to 3 into tvs_a0..2,
// their count.
var tvs_a0: u64;
var tvs_a1: u64;
var tvs_a2: u64;
@rec(TVS_DEP) fn tvs_iargs(dep: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let n = 0;
    let q = 0;
    let v0 = 0;
    let v1 = 0;
    let v2 = 0;
    while q < 4 fuel 4 {
        if tvs_st != 0 {
            return n;
        }
        if tvs_eatp(P_RP) {
            tvs_a0 = v0;
            tvs_a1 = v1;
            tvs_a2 = v2;
            return n;
        }
        if n > 0 {
            if tvs_wantp(P_COMMA) == 0 {
                return n;
            }
        }
        let v = tvs_expr(dep - 1, 1);
        if n == 0 {
            v0 = v;
        } else if n == 1 {
            v1 = v;
        } else if n == 2 {
            v2 = v;
        }
        n = n + 1;
        q = q + 1;
    }
    tvs_stop(TSR_SYNTAX);
    return n;
}

// bufaddr(g): g's address.
fn tvs_bufaddr() -> u64 {
    let t = tvs_tp;
    if t >= MAX_TOK - 4 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    let s = tvs_val(t);
    if tvs_kind(t) != TK_IDENT || s >= SYM_CAP || gv_def[s] == 0 || tvs_isp(t + 1, P_RP) == 0 {
        tvs_stop(TSR_INTR);
        return 0;
    }
    tvs_tp = t + 1;
    return tvt_k(gv_addr[s]);
}

// Was the call whose first argument token is at inlined (an IC_INL event
// of this function names it)?
fn tvs_inlined(s: u64, at: u64) -> u64 {
    if tvs_eqx != 0 {
        return s < SYM_CAP && tvs_eqo[s] == 0;
    }
    let i = tvs_fn;
    if i >= MAX_FN {
        return 0;
    }
    let e0 = ic_f0[i];
    let e1 = ic_f1[i];
    if e0 == 0 || e1 > IC_CAP {
        return 0;
    }
    let e = e0 - 1;
    let ni = 0;
    let nc = 0;
    while e < e1 fuel IC_CAP {
        if ic_ea[e] == s && ic_et[e] == at {
            if ic_ek[e] == IC_INL {
                ni = 1;
            }
            if ic_ek[e] == IC_CALL {
                nc = 1;
            }
        }
        e = e + 1;
    }
    if ni != 0 && nc != 0 {
        // the site was inlined in one copy and called in another: which
        // one this run meets is not recorded
        tvs_stop(TSR_AMBIG);
        return 0;
    }
    return ni;
}

// Function f's (index) "{" token and its parameters bound from tvs_cargs
// (an inlined call) or as tvt_param (cargs == 0); 0 on error.
const TVS_CAV = 4096;
var tvs_cav: [u64; TVS_CAV];
var tvs_cn: u64;
fn tvs_params(f: u64, inl: u64, cb: u64) -> u64 {
    if f >= MAX_FN {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let s = fl_sym[f];
    let t = fl_tok[f];
    if t >= MAX_TOK - 4 || tvs_isp(t, P_LP) == 0 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    t = t + 1;
    let k = 0;
    let nk = 0;
    let q = 0;
    while q < 64 fuel 64 {
        if t >= MAX_TOK - 4 {
            tvs_stop(TSR_SYNTAX);
            return 0;
        }
        if tvs_isp(t, P_RP) {
            break;
        }
        let ps = tvs_val(t);
        if tvs_kind(t) != TK_IDENT || tvs_isp(t + 1, P_COLON) == 0 {
            tvs_stop(TSR_SYNTAX);
            return 0;
        }
        // skip the type to "," or ")" at depth 0
        let u = t + 2;
        let w = 0;
        while w < 256 fuel 256 {
            if u >= MAX_TOK - 1 {
                tvs_stop(TSR_SYNTAX);
                return 0;
            }
            if tvs_isp(u, P_LS) || tvs_isp(u, P_LP) {
                let m = sf_match(u);
                if m <= u || m >= MAX_TOK - 1 {
                    tvs_stop(TSR_SYNTAX);
                    return 0;
                }
                u = m + 1;
            } else if tvs_isp(u, P_COMMA) || tvs_isp(u, P_RP) {
                break;
            } else {
                u = u + 1;
            }
            w = w + 1;
        }
        if md_ghost_arg(s, k) == 0 {
            if inl {
                let ci = wadd(cb, nk);
                if ci < TVS_CAV {
                    tvs_bind(ps, tvs_cav[ci]);
                }
            } else {
                tvs_bind(ps, tvt_param(nk));
            }
            nk = wadd(nk, 1);
        }
        k = k + 1;
        t = u;
        if tvs_isp(t, P_COMMA) {
            t = t + 1;
        }
        q = q + 1;
    }
    // to the body's "{"
    let w = 0;
    while w < 64 fuel 64 {
        if t >= MAX_TOK - 1 {
            tvs_stop(TSR_SYNTAX);
            return 0;
        }
        if tvs_isp(t, P_LB) {
            return t;
        }
        t = t + 1;
        w = w + 1;
    }
    tvs_stop(TSR_SYNTAX);
    return 0;
}

// Function f's @span lengths on entry, as gen.tl t0_span_entry checks
// them: @span(p, n * K) with n a parameter traps when n > 2^47 / K. The
// parameters are the run's (inl 0) or the inlined call's arguments at
// tvs_cav[cb..].
fn tvs_span(f: u64, inl: u64, cb: u64) -> u64 {
    if f >= MAX_FN {
        return 0;
    }
    let y = fl_sym[f];
    if y >= SYM_CAP {
        return 0;
    }
    let np = fn_np[y];
    let t = rg_spn[y];
    if t == 0 || t >= MAX_TOK {
        return 0;
    }
    let e = sf_match(t - 1);
    let g = 0;
    while g < 256 && t < MAX_TOK - 8 && t + 2 < e fuel 256 {
        g = g + 1;
        let pk = SF_NONE;
        if sf_iskw(t, S_RETURN) == 0 {
            pk = rg_pof(f, tok_val[t]);
        }
        let lk = rg_slen(f, t + 2);
        let nk = rg_sc;
        let ss = rg_ss;
        let sw = rg_sw;
        if pk != SF_NONE && lk == 2 && nk < np && nk < 64 && ss >= 1 && ss <= RG_SMAX {
            // the non-ghost index of parameter nk
            let j = 0;
            let ng = 0;
            while j < nk && j < 64 fuel 64 {
                if md_ghost_arg(y, j) == 0 {
                    ng = wadd(ng, 1);
                }
                j = j + 1;
            }
            let v = tvt_param(ng);
            if inl {
                let ci = wadd(cb, ng);
                if ci >= TVS_CAV {
                    tvs_stop(TSR_SPAN);
                    return 0;
                }
                v = tvs_cav[ci];
            }
            if tvs_trap(tvt_ult(tvt_k(SF_ADDR_TOP / ss), v), MAX_TOK) {
                return 0;
            }
        }
        let st = 4;
        if sw == 3 {
            st = 6;
        }
        t = t + st;
    }
    return 0;
}

// Function f's @pre, when tl0c checks it on entry (sf_pv_ck): its
// condition false traps.
@rec(TVS_DEP) fn tvs_pre(dep: u64, f: u64) -> u64 {
    if dep == 0 || f >= MAX_FN {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let s = fl_sym[f];
    if s >= SYM_CAP {
        return 0;
    }
    let ps = sf_pret[s];
    if sf_pv_ck(f) == 0 {
        // every call proved it: a checker fact, assumed (each && operand)
        if ps == 0 || ps >= MAX_TOK {
            return 0;
        }
        let t1 = tvs_tp;
        tvs_tp = ps;
        let q = 0;
        while q < 64 fuel 64 {
            let v = tvs_expr(dep - 1, 3);
            if tvs_st != 0 {
                return 0;
            }
            let p = tvt_ne(v, tvt_k(0));
            let kv = tvp_known(p);
            if kv == 0 {
                // the path contradicts the checker's fact: not a run
                tvs_st = 1;
                tvs_nassume = wadd(tvs_nassume, 1);
                tvc_out(TVC_SRC, TVO_DEAD, 0);
                return 0;
            }
            if kv == 2 {
                tvp_assume(p);
                tvs_nassume = wadd(tvs_nassume, 1);
            }
            if tvs_eatp(P_ANDAND) == 0 {
                break;
            }
            q = q + 1;
        }
        tvs_tp = t1;
        return 0;
    }
    if ps == 0 || ps >= MAX_TOK {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    let t0 = tvs_tp;
    tvs_tp = ps;
    let v = tvs_expr(dep - 1, 1);
    tvs_tp = t0;
    if tvs_st != 0 {
        return 0;
    }
    tvs_trap(tvt_eq(v, tvt_k(0)), MAX_TOK);
    return 0;
}

// A call of s at its "(": an intrinsic, an inlined body or an opaque call.
@rec(TVS_DEP) fn tvs_call(dep: u64, s: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let lp = tvs_tp;
    tvs_adv();
    let at = tvs_tp;
    let fx = 0;
    if s < SYM_CAP {
        fx = tvs_fidx[s];
    }
    if fx != 0 {
        let f = fx - 1;
        // the arguments, left to right (ghost ones erased)
        let k = 0;
        let nk = 0;
        let q = 0;
        let inl = tvs_inlined(s, at);
        let cb = tvs_cn;
        while q < 64 fuel 64 {
            if tvs_st != 0 {
                return 0;
            }
            if tvs_eatp(P_RP) {
                break;
            }
            if k > 0 {
                if tvs_wantp(P_COMMA) == 0 {
                    return 0;
                }
            }
            if md_ghost_arg(s, k) {
                tvs_tp = md_arg_skip(tvs_tp);
            } else {
                let v = tvs_expr(dep - 1, 1);
                if tvs_st != 0 {
                    return 0;
                }
                let ci = wadd(cb, nk);
                if ci >= TVS_CAV {
                    tvs_stop(TSR_ENV);
                    return 0;
                }
                tvs_cav[ci] = v;
                tvs_cn = ci + 1;
                nk = wadd(nk, 1);
            }
            k = k + 1;
            q = q + 1;
        }
        if nk > 64 {
            tvs_stop(TSR_CALL);
            return 0;
        }
        if tvs_eqx != 0 && s < SYM_CAP && tvs_eqw[s] != 0 && wadd(nk, tvs_eqw[s]) == 3 && cb < TVS_CAV - 1 {
            tvs_cn = cb;
            let wa = tvt_havoc(3, tvs_cav[cb]);
            if tvs_eqw[s] == 2 {
                return tvt_bool(tvt_eq(wa, tvt_k(0)));
            }
            return tvt_bool(tvt_eq(wa, tvt_havoc(3, tvs_cav[cb + 1])));
        }
        if inl == 0 {
            // the arguments, pushed only now (nested calls pushed theirs)
            let j = 0;
            while j < nk && j < 64 fuel 64 {
                let ci = wadd(cb, j);
                if ci < TVS_CAV {
                    tvc_arg(TVC_SRC, tvs_cav[ci]);
                }
                j = j + 1;
            }
            tvs_cn = cb;
            let res = tvc_eff_call(TVC_SRC, f);
            if rc_noret(s) {
                // a callee that never returns ends the path
                tvs_st = 1;
                tvc_out(TVC_SRC, TVO_NORET, res);
            }
            return res;
        }
        // the callee's body, its parameters bound, the caller's locals hidden
        let eb0 = tvs_eb;
        let en0 = tvs_en;
        let tp0 = tvs_tp;
        tvs_eb = en0;
        let b = tvs_params(f, 1, cb);
        if tvs_st != 0 || b == 0 {
            return 0;
        }
        tvs_pre(dep - 1, f);
        if s < SYM_CAP && sf_pv_sck(f) && sf_pv_cs(at) == 0 && rg_spn[s] != 0 {
            tvs_span(f, 1, cb);
        }
        if tvs_st != 0 {
            return 0;
        }
        tvs_tp = b;
        tvs_rflag = 0;
        tvs_rv = tvt_k(0);
        tvs_adv();
        // an accessor guard the checker proved false at this call is not
        // compiled (gen.tl t0_gd_skip): assumed false here
        let nt = 0;
        if lp >= 1 {
            nt = lp - 1;
        }
        if nt < MAX_TOK && sf_pvs[nt] == 4 && f < SF_FN && sf_bs[f] == b && sf_gd_fn(f) && sf_gdz > b + 1 && sf_gdz < MAX_TOK {
            tvs_tp = sf_gdz;
            tvs_nassume = wadd(tvs_nassume, 1);
        }
        tvs_body(dep - 1);
        let r = tvs_rv;
        if tvs_rflag == 0 {
            r = tvt_k(0);
        }
        tvs_rflag = 0;
        tvs_eb = eb0;
        tvs_en = en0;
        tvs_tp = tp0;
        tvs_cn = cb;
        return r;
    }
    // intrinsics
    if s == S_BUFADDR {
        let v = tvs_bufaddr();
        tvs_wantp(P_RP);
        return v;
    }
    // system intrinsics, call2, prefetch (tvx/intr.tl)
    if tvi_src(dep - 1, s, lp) {
        return tvi_res;
    }
    let ok = s == S_EXIT || s == S_WADD || s == S_WSUB || s == S_WMUL || s == S_SAR || s == S_SLT || s == S_NEG || s == S_NOT || s == S_ROTL || s == S_ROTR || s == S_BSWAP || s == S_MULHI || s == S_LOAD8 || s == S_LOAD32 || s == S_LOAD64 || s == S_STORE8 || s == S_STORE32 || s == S_STORE64 || (tvs_eqx != 0 && s == S_VISZERO);
    if ok == 0 {
        tvs_isym = s;
        tvs_stop(TSR_INTR);
        return 0;
    }
    let n = tvs_iargs(dep - 1);
    if tvs_st != 0 {
        return 0;
    }
    let a = tvs_a0;
    let b = tvs_a1;
    if s == S_EXIT && n == 1 {
        tvs_st = 1;
        tvc_out(TVC_SRC, TVO_EXIT, a);
        return 0;
    }
    if n == 1 {
        if s == S_NEG {
            return tvt_neg(a);
        }
        if s == S_NOT {
            return tvt_not(a);
        }
        if s == S_BSWAP {
            return tvt_bswap(a);
        }
        if s == S_LOAD8 {
            return tvc_load(TVC_SRC, a, 1);
        }
        if s == S_LOAD32 {
            return tvc_load(TVC_SRC, a, 4);
        }
        if s == S_LOAD64 {
            return tvc_load(TVC_SRC, a, 8);
        }
    }
    if n == 2 && s == S_VISZERO {
        let vn = tvt_kval(b);
        if tvt_isk(b) == 0 || vn < 8 || vn > 64 || (vn & 7) != 0 {
            tvs_isym = s;
            tvs_stop(TSR_INTR);
            return 0;
        }
        let acc = tvc_load(TVC_SRC, a, 8);
        let j = 8;
        while j < vn fuel 8 {
            acc = tvt_or(acc, tvc_load(TVC_SRC, tvt_add(a, tvt_k(j)), 8));
            j = j + 8;
        }
        return tvt_bool(tvt_eq(acc, tvt_k(0)));
    }
    if n == 2 {
        if s == S_WADD {
            return tvt_add(a, b);
        }
        if s == S_WSUB {
            return tvt_sub(a, b);
        }
        if s == S_WMUL {
            return tvt_mul(a, b);
        }
        if s == S_MULHI {
            return tvt_mulhi(a, b);
        }
        if s == S_SLT {
            return tvt_bool(tvt_slt(a, b));
        }
        if s == S_SAR || s == S_ROTL || s == S_ROTR {
            if tvs_trap(tvt_shbad(b), lp) {
                return 0;
            }
            if s == S_SAR {
                return tvt_sar(a, b);
            }
            if s == S_ROTL {
                return tvt_rotl(a, b);
            }
            return tvt_rotr(a, b);
        }
        if s == S_STORE8 {
            if tvs_trap(tvt_ult(tvt_k(255), b), lp) {
                return 0;
            }
            tvc_eff_store(TVC_SRC, a, 1, b);
            return b;
        }
        if s == S_STORE32 {
            if tvs_trap(tvt_ult(tvt_k(0xffffffff), b), lp) {
                return 0;
            }
            tvc_eff_store(TVC_SRC, a, 4, b);
            return b;
        }
        if s == S_STORE64 {
            tvc_eff_store(TVC_SRC, a, 8, b);
            return b;
        }
    }
    tvs_stop(TSR_SYNTAX);
    return 0;
}

// ---- statements ----

// Skip the block at "{" (tvs_tp) to after its "}".
fn tvs_skipblock() -> u64 {
    let t = tvs_tp;
    if tvs_isp(t, P_LB) == 0 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    let e = sf_match(t);
    if e <= t || e >= MAX_TOK - 1 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    tvs_tp = e + 1;
    return 0;
}

// The block at "{": its statements until a return (tvs_rflag) or a stop;
// tvs_tp after its "}" (when it ran to the end).
@rec(TVS_DEP) fn tvs_block(dep: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    if tvs_wantp(P_LB) == 0 {
        return 0;
    }
    return tvs_body(dep - 1);
}

// The statements of a block whose "{" is behind, to its "}".
@rec(TVS_DEP) fn tvs_body(dep: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let en0 = tvs_en;
    let q = 0;
    while q < MAX_TOK fuel MAX_TOK {
        if tvs_st != 0 || tvs_rflag != 0 {
            return 0;
        }
        if tvs_eatp(P_RB) {
            tvs_en = en0;
            return 0;
        }
        tvs_stmt(dep - 1);
        q = q + 1;
    }
    tvs_stop(TSR_SYNTAX);
    return 0;
}

// if cond { } [else if ... | else { }]
@rec(TVS_DEP) fn tvs_if(dep: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let c = tvs_expr(dep - 1, 1);
    if tvs_st != 0 {
        return 0;
    }
    let v = tvp_decide(tvt_ne(c, tvt_k(0)));
    if v == 1 {
        tvs_block(dep - 1);
        if tvs_st != 0 || tvs_rflag != 0 {
            return 0;
        }
        // skip the else chain
        let q = 0;
        while q < 4096 fuel 4096 {
            if tvs_iskw(tvs_tp, S_ELSE) == 0 {
                return 0;
            }
            tvs_adv();
            if tvs_iskw(tvs_tp, S_IF) {
                tvs_adv();
                tvs_skipexpr(1);
            }
            tvs_skipblock();
            if tvs_st != 0 {
                return 0;
            }
            q = q + 1;
        }
        return 0;
    }
    tvs_skipblock();
    if tvs_st != 0 {
        return 0;
    }
    if tvs_iskw(tvs_tp, S_ELSE) {
        tvs_adv();
        if tvs_iskw(tvs_tp, S_IF) {
            tvs_adv();
            return tvs_if(dep - 1);
        }
        tvs_block(dep - 1);
    }
    return 0;
}

@rec(TVS_DEP) fn tvs_stmt(dep: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let t = tvs_tp;
    if t >= MAX_TOK - 4 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    if tvs_iskw(t, S_LET) {
        tvs_adv();
        let n = tvs_val(tvs_tp);
        tvs_adv();
        if tvs_eatp(P_COLON) {
            // the type, to "="
            let w = 0;
            while w < 64 && tvs_isp(tvs_tp, P_EQ) == 0 fuel 64 {
                tvs_adv();
                w = w + 1;
            }
        }
        tvs_wantp(P_EQ);
        let ge = md_ghost_end(tvs_tp);
        if ge != 0 {
            tvs_tp = ge;
            return 0;
        }
        let v = tvs_expr(dep - 1, 1);
        tvs_wantp(P_SEMI);
        if tvs_st == 0 {
            tvs_bind(n, v);
        }
        return 0;
    }
    if tvs_iskw(t, S_IF) {
        tvs_adv();
        return tvs_if(dep - 1);
    }
    if tvs_iskw(t, S_WHILE) {
        tvs_stop(TSR_WHILE);
        return 0;
    }
    if tvs_iskw(t, S_BREAK) || tvs_iskw(t, S_CONTINUE) {
        tvs_stop(TSR_BREAK);
        return 0;
    }
    if tvs_iskw(t, S_RETURN) {
        tvs_adv();
        let v = tvt_k(0);
        if tvs_eatp(P_SEMI) == 0 {
            v = tvs_expr(dep - 1, 1);
            tvs_wantp(P_SEMI);
        }
        if tvs_st == 0 {
            tvs_rflag = 1;
            tvs_rv = v;
        }
        return 0;
    }
    if tvs_isp(t, P_LB) {
        return tvs_block(dep - 1);
    }
    // assignment to a name or an element, or an expression statement
    if tvs_kind(t) == TK_IDENT && tvs_isp(t + 1, P_EQ) {
        let s = tvs_val(t);
        tvs_tp = t + 2;
        let l = tvs_local(s);
        let v = tvs_expr(dep - 1, 1);
        tvs_wantp(P_SEMI);
        if tvs_st != 0 {
            return 0;
        }
        if l != 0 && l <= TVS_ENV {
            tvs_ev[l - 1] = v;
            return 0;
        }
        if s < SYM_CAP && gv_def[s] != 0 {
            let ty = gv_ty[s];
            if ty == TY_U64 {
                tvc_eff_store(TVC_SRC, tvt_k(gv_addr[s]), 8, v);
                return 0;
            }
            if ty == TY_U8 {
                // the u8 store's check has no proof note (gen.tl:8930)
                if tvs_trap(tvt_ult(tvt_k(255), v), MAX_TOK) {
                    return 0;
                }
                tvc_eff_store(TVC_SRC, tvt_k(gv_addr[s]), 1, v);
                return 0;
            }
        }
        tvs_stop(TSR_NAME);
        return 0;
    }
    if tvs_kind(t) == TK_IDENT && tvs_isp(t + 1, P_LS) {
        let e = sf_match(t + 1);
        if e > t && e < MAX_TOK - 1 && tvs_isp(e + 1, P_EQ) {
            let s = tvs_val(t);
            tvs_tp = t + 1;
            let a = tvs_index(dep - 1, s);
            if tvs_st != 0 {
                return 0;
            }
            let sz = tvs_esz;
            tvs_wantp(P_EQ);
            let v = tvs_expr(dep - 1, 1);
            tvs_wantp(P_SEMI);
            if tvs_st != 0 {
                return 0;
            }
            if sz == 1 {
                if tvs_trap(tvt_ult(tvt_k(255), v), MAX_TOK) {
                    return 0;
                }
            }
            tvc_eff_store(TVC_SRC, a, sz, v);
            return 0;
        }
    }
    tvs_expr(dep - 1, 1);
    if tvs_isp(tvs_tp, P_EQ) {
        tvs_stop(TSR_STRUCT);
        return 0;
    }
    tvs_wantp(P_SEMI);
    return 0;
}

// Run function i's source on the current path: one tvc_out(TVC_SRC, ..).
fn tvs_run(i: u64) -> u64 {
    tvs_fn = i;
    tvs_st = 0;
    tvs_rflag = 0;
    tvs_rv = 0;
    tvs_en = 0;
    tvs_eb = 0;
    tvs_cn = 0;
    tvs_nassume = 0;
    tvs_isym = 0;
    tvs_tforked = 0;
    tvs_tglob = 0;
    tvs_gln = 0;
    tvs_glused = 0;
    if i >= MAX_FN {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    let b = tvs_params(i, 0, 0);
    if tvs_st != 0 || b == 0 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    if sf_pv_sck(i) && rg_spn[s] != 0 {
        tvs_span(i, 0, 0);
        if tvs_st != 0 {
            return 0;
        }
    }
    tvs_pre(TVS_DEP, i);
    if tvs_st != 0 {
        return 0;
    }
    tvs_tp = b;
    tvs_block(TVS_DEP);
    if tvs_st != 0 {
        return 0;
    }
    if tvs_rflag != 0 {
        tvc_out(TVC_SRC, TVO_RET, tvs_rv);
    } else {
        tvc_out(TVC_SRC, TVO_RET, tvt_k(0));
    }
    return 0;
}

// Print skip reason r.
fn tvs_rname(r: u64) -> u64 {
    let k = 0;
    let i = 0;
    while i < 256 fuel 256 {
        let c = tvs_msgs[i];
        if c == 0 {
            return 0;
        }
        if c == '|' {
            k = wadd(k, 1);
            if k > r {
                return 0;
            }
        } else if k == r {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}
