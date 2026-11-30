// tl0c size taint (docs/HILLCLIMB.md, "Implemented: size taint"): a length,
// count or depth read from outside the program reaches a size only after a
// guard bounds it.
//
//     @untrusted fn rd_u64(..)    the function's result is read from input
//     @untrusted var rd_len: u64; every read of the global (or an element)
//
// Taint is inferred from these few sources: through lets and assignments
// (each local joined over its assignments, to a fixed point), arithmetic,
// calls (a function's result mask: tainted, and which parameters flow to
// it, over the call graph to a fixed point), scalar globals (a global
// assigned a tainted value, "g = e;", is tainted everywhere) and returns.
// Not followed, so a reader of such data is marked instead: a load (the
// readers that load input are the ones marked), a table element or memory
// a tainted value is stored into, and a global a callee stores one of its
// parameters into (followed, these spread the taint of a length already
// bounded by bytes in memory into the decoders' scratch globals: on the
// node 8 sinks, all false).
//
// The sinks, on the safety walk (safety.tl sf_call and sf_while), where the
// interval prover has already turned every dominating guard into a range:
// the size of arena_alloc, arena_reserve, mmap and an mmap syscall6, the
// length of write, a loop's trip count (the smaller of its fuel and its
// proven iteration bound), and an argument for a callee's sink parameter
// (a parameter that reaches a sink in the callee whose bound there is not
// proven). A tainted value, or arithmetic over one (a product included),
// whose proven upper bound at the sink is above TN_CAP is
//
//     210  a size: an allocation, a mapping, a write length, or an argument
//          for a callee's sink parameter
//     211  a loop's trip count
//
// A guard against a constant or a @capacity counter bounds the value
// (if n > MAX { return E; } ... arena_alloc(n * 32)), and so does a callee's
// @pre on the parameter, which every call proves. Table indexes and raw
// memory offsets are not sinks here: in checked code the safety walk
// already proves each in bounds (65), tainted or not.

const TN_T = 9223372036854775808;   // bit 63: tainted
const TN_CAP = 4294967296;          // a sink's value must be proven at most 2^32
const TN_DEPTH = 2 * ASM_MAX_DEPTH; // tn_emask_d/tn_cmask_d nest a level per call

// Pending @untrusted (pass 1), and the marks.
var tn_p: u64;
var tn_fsrc: [u8; SYM_CAP];
@capacity(SYM_CAP, fatal) var tn_nsrc: u64;

// Summaries: a global's taint, and a function's result mask and sink
// parameters.
var tn_gt: [u8; SYM_CAP];
var tn_rp: [u64; SF_FN];
var tn_sk: [u64; SF_FN];
var tn_ready: u64;

// The locals of the function whose masks are in tn_lm (tn_cur: its index
// + 1), as gens.tl's undo list.
var tn_isl: [u8; SYM_CAP];
var tn_lm: [u64; SYM_CAP];
var tn_lst: [u64; GN_LOC];
@capacity(GN_LOC, fatal) var tn_nl: u64;
var tn_cur: u64;

// The end token of each argument on the walk's stack (safety.tl sf_call).
var tn_ae: [u64; SF_ARGS];

// check0's counts: sinks checked, tainted sinks proven bounded, functions
// with sink parameters, violations.
@capacity(MAX_TOK, fatal) var tn_nsink: u64;
@capacity(MAX_TOK, fatal) var tn_nok: u64;
@capacity(SF_FN, fatal) var tn_nsp: u64;
@capacity(MAX_TOK, fatal) var tn_nbad: u64;
var tn_txt: [u8; 96] = "taint: | sources, | sinks, | tainted proven, | sink-parameter functions, | flagged|";

// ---- the attribute (safety.tl sf_attrs, word 43 untrusted) ----

// It takes no arguments: "@untrusted(" is 60 where the item should start.
fn tn_attr() -> u64 {
    tn_p = 1;
    return 0;
}

// Whether a pending @untrusted with no function attribute may stand
// before the keyword at j (a var).
fn tn_want(j: u64) -> u64 {
    if tn_p == 0 || gn_ppure != 0 || gn_pstage != 0 || gn_pcache != 0 || es_pe != 0 || es_pm != 0 || sf_pc2 != 0 {
        return 0;
    }
    return un_tk(j) == TK_IDENT && un_tv(j) == S_VAR;
}

fn tn_mark(name: u64, isfn: u64) -> u64 {
    if tn_p == 0 {
        return 0;
    }
    tn_p = 0;
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if isfn {
        tn_fsrc[name] = 1;
    } else {
        tn_gt[name] = 1;
    }
    if tn_nsrc >= SYM_CAP - 1 {
        fail_at(1, 0);
    }
    tn_nsrc = tn_nsrc + 1;
    return 0;
}

fn tn_attr_var(name: u64) -> u64 {
    return tn_mark(name, 0);
}

fn tn_attr_fn(name: u64) -> u64 {
    return tn_mark(name, 1);
}

// ---- masks over a function's tokens ----

fn tn_local(n: u64, m: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if tn_isl[n] == 0 {
        if tn_nl >= GN_LOC {
            t0_lim(7);
        }
        tn_lst[tn_nl] = n;
        tn_nl = tn_nl + 1;
        tn_isl[n] = 1;
        tn_lm[n] = 0;
    }
    tn_lm[n] = tn_lm[n] | m;
    return 0;
}

fn tn_locals_clear() -> u64 {
    while tn_nl > 0 fuel GN_LOC {
        tn_nl = tn_nl - 1;
        let n = tn_lst[tn_nl];
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        tn_isl[n] = 0;
        tn_lm[n] = 0;
    }
    tn_cur = 0;
    return 0;
}

// The intrinsics whose result is arithmetic over their arguments.
@total fn tn_arith(s: u64) -> u64 {
    return s == S_WADD || s == S_WSUB || s == S_WMUL || s == S_SAR || s == S_MULHI || s == S_ROTL || s == S_ROTR || s == S_NOT || s == S_BSWAP || s == S_NEG;
}

// The mask of the expression tokens [a, b) in the function whose locals
// are marked: TN_T when it may derive from a source, and the bits of the
// parameters it derives from.
fn tn_emask(a: u64, b: u64) -> u64 {
    return tn_emask_d(TN_DEPTH, a, b);
}

@rec(TN_DEPTH) fn tn_emask_d(dep: u64, a: u64, b: u64) -> u64 {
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
                m = m | tn_cmask_d(dep - 1, s, t + 1, e);
                t = e + 1;
                continue;
            }
            if t == 0 || un_tp(t - 1, P_DOT) == 0 {
                if tn_isl[s] {
                    m = m | tn_lm[s];
                } else if gv_def[s] && tn_gt[s] {
                    m = m | TN_T;
                }
            }
        }
        t = t + 1;
    }
    return m;
}

// The mask of a call to s whose "(" is at lp and ")" at rp.
@rec(TN_DEPTH) fn tn_cmask_d(dep: u64, s: u64, lp: u64, rp: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if lp >= MAX_TOK {
        fail_at(1, 0);
    }
    let user = sf_user(s);
    let r = 0;
    if user {
        r = tn_rp[sf_fn_of(s)];
    } else if tn_arith(s) == 0 {
        return 0;
    }
    let m = r & TN_T;
    let j = lp + 1;
    let k = 0;
    while j < rp && k < 4096 fuel 4096 {
        let e = gn_arg_end(j, rp);
        if e >= MAX_TOK {
            fail_at(1, 0);
        }
        if user == 0 || (r & gn_pbit(k)) != 0 {
            m = m | tn_emask_d(dep - 1, j, e);
        }
        j = e + 1;
        k = k + 1;
    }
    return m;
}

// Function i's parameters (bit k) and lets as the locals, their masks
// joined over every assignment to a fixed point.
fn tn_fn_begin(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    tn_locals_clear();
    let np = gn_params(i);
    let k = 0;
    while k < np && k < 256 fuel 256 {
        tn_local(gn_psym[k], gn_pbit(k));
        k = k + 1;
    }
    let bs = sf_bs[i];
    let be = sf_be[i];
    let t = bs;
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && un_tv(t) == S_LET {
            tn_local(un_tv(t + 1), 0);
        }
        t = t + 1;
    }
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
            } else if v < SYM_CAP && gn_assign_eq(t) == t + 1 && tn_isl[v] {
                n = v;
                e0 = t + 2;
            }
            if n < SYM_CAP {
                let m = tn_emask(e0, gn_arg_end(e0, be));
                if (tn_lm[n] | m) != tn_lm[n] {
                    tn_lm[n] = tn_lm[n] | m;
                    ch = 1;
                }
            }
            t = t + 1;
        }
    }
    tn_cur = i + 1;
    return 0;
}

// The walk's function's locals (sf_cur), computed once per function.
fn tn_ensure() -> u64 {
    let c = sf_cur;
    if c >= MAX_FN {
        fail_at(1, 0);
    }
    if tn_cur != c + 1 {
        tn_fn_begin(c);
    }
    return 0;
}

// ---- summaries (before the safety walk) ----

// A global g takes a value of mask m: tainted when m is. Whether g
// became tainted.
fn tn_gstore(g: u64, m: u64) -> u64 {
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    if (m & TN_T) != 0 && tn_gt[g] == 0 {
        tn_gt[g] = 1;
        return 1;
    }
    return 0;
}

// Function i's summary: its result mask and the globals it taints.
// Whether anything changed.
fn tn_summ(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    tn_fn_begin(i);
    let ch = 0;
    let r = 0;
    if tn_fsrc[s] {
        r = TN_T;
    }
    let bs = sf_bs[i];
    let be = sf_be[i];
    let t = bs;
    while t < be fuel MAX_TOK {
        if un_tk(t) == TK_IDENT {
            let c = un_tv(t);
            if c >= SYM_CAP {
                fail_at(1, 0);
            }
            if c == S_RETURN {
                r = r | tn_emask(t + 1, gn_arg_end(t + 1, be));
            } else if tn_isl[c] == 0 && gv_def[c] {
                // "g = e;": a scalar global takes the value's taint
                let eq = gn_assign_eq(t);
                if eq == t + 1 {
                    if tn_gstore(c, tn_emask(eq + 1, gn_arg_end(eq + 1, be))) {
                        ch = 1;
                    }
                }
            }
        }
        t = t + 1;
    }
    if i >= SF_FN {
        fail_at(1, 0);
    }
    if (tn_rp[i] | r) != tn_rp[i] {
        tn_rp[i] = tn_rp[i] | r;
        ch = 1;
    }
    return ch;
}

// From sf_check, before the walks: every function's summary, to a fixed
// point (postorder of the call graph, so most callees come first).
fn tn_prep() -> u64 {
    if tn_nsrc == 0 {
        return 0;
    }
    let ch = 1;
    let round = 0;
    while ch && round < 32 fuel 32 {
        ch = 0;
        round = round + 1;
        let k = 0;
        while k < sf_nord fuel SF_FN {
            if tn_summ(sf_ord[k]) {
                ch = 1;
            }
            k = k + 1;
        }
    }
    tn_locals_clear();
    tn_ready = 1;
    return 0;
}

// ---- sinks (the safety walk's real walks) ----

@total fn tn_live() -> u64 {
    return tn_ready != 0 && sf_quiet == 0 && sf_infer == 0 && sf_kmode == 0;
}

// safety.tl sf_call: argument ix of the walk's stack ends before token e.
@total fn tn_arg_end(ix: u64, e: u64) -> u64 {
    if ix < SF_ARGS {
        tn_ae[ix] = e;
    }
    return 0;
}

// The parameters of function i that are a @span pair's length (not
// @span(return, n)): every call proves the pair's bytes are mapped
// (tl0c/region.tl), so the length is bounded by memory that exists, and a
// copy, hash or walk over them is not one the length alone can grow.
fn tn_spanlens(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let t0 = rg_spn[s];
    if t0 == 0 || t0 >= MAX_TOK {
        return 0;
    }
    let e = sf_match(t0 - 1);
    let np = gn_params(i);
    let m = 0;
    let j = t0;
    let k = 0;
    let ret = 0;
    while j < e && k < 4096 fuel 4096 {
        let a = gn_arg_end(j, e);
        if a >= MAX_TOK {
            fail_at(1, 0);
        }
        if (k & 1) == 0 {
            ret = un_tk(j) == TK_IDENT && un_tv(j) == S_RETURN;
        } else if ret == 0 && a == j + 1 && un_tk(j) == TK_IDENT {
            let v = un_tv(j);
            let q = 0;
            while q < np && q < 256 fuel 256 {
                if gn_psym[q] == v {
                    m = m | gn_pbit(q);
                }
                q = q + 1;
            }
        }
        j = a + 1;
        k = k + 1;
    }
    return m;
}

// A sink of mask m whose proven upper bound is hi, at line: code when it
// is tainted and hi is above TN_CAP; the parameters it names are the
// function's sink parameters then.
fn tn_check(m: u64, hi: u64, code: u64, line: u64) -> u64 {
    if tn_nsink >= MAX_TOK - 1 || tn_nok >= MAX_TOK - 1 || tn_nbad >= MAX_TOK - 1 || tn_nsp >= SF_FN - 1 {
        fail_at(1, 0);
    }
    tn_nsink = tn_nsink + 1;
    if hi <= TN_CAP {
        if (m & TN_T) != 0 {
            tn_nok = tn_nok + 1;
        }
        return 0;
    }
    let c = sf_cur;
    if c >= SF_FN {
        fail_at(1, 0);
    }
    let pm = m & GN_PMASK & not(tn_spanlens(c));
    if pm != 0 {
        if tn_sk[c] == 0 {
            tn_nsp = tn_nsp + 1;
        }
        tn_sk[c] = tn_sk[c] | pm;
    }
    if (m & TN_T) != 0 {
        tn_nbad = tn_nbad + 1;
        sf_viol(code, line);
    }
    return 0;
}

// Argument ix of the walk's stack as a size sink.
fn tn_arg(ix: u64, line: u64) -> u64 {
    if ix >= SF_ARGS {
        fail_at(1, 0);
    }
    let a = rg_at[ix];
    let e = tn_ae[ix];
    if a >= e || e >= MAX_TOK {
        return 0;
    }
    return tn_check(tn_emask(a, e), sf_ash[ix], 210, line);
}

// safety.tl sf_call, after the arguments of a call to n (na of them, on
// the stack from base): the sizes it takes.
fn tn_call(n: u64, base: u64, na: u64, line: u64) -> u64 {
    if tn_live() == 0 {
        return 0;
    }
    if base >= SF_ARGS || na >= SF_ARGS || base + na > SF_ARGS {
        fail_at(1, 0);
    }
    if sf_user(n) {
        let sk = tn_sk[sf_fn_of(n)];
        if sk == 0 {
            return 0;
        }
        tn_ensure();
        let k = 0;
        while k < na fuel SF_ARGS {
            if (sk & gn_pbit(k)) != 0 {
                tn_arg(base + k, line);
            }
            k = k + 1;
        }
        return 0;
    }
    let k = SF_ARGS;
    if (n == S_ARENA || n == S_ARENA_RESERVE || n == S_MMAP) && na >= 1 {
        k = 0;
    } else if n == S_WRITE && na == 4 {
        k = 3;
    } else if n == S_SYSCALL6 && na == 7 && sf_asl[base] == 9 && sf_ash[base] == 9 {
        // syscall6(9, addr, len, ..): mmap
        k = 2;
    }
    if k < na {
        tn_ensure();
        tn_arg(base + k, line);
    }
    return 0;
}

// The mask of the loop's trip count, condition [cs, ce) and body from bs:
// what sets the count of each counted conjunct (sf_iters' shapes: T in
// x < T or x <= T with x a local the body only steps up, x itself in T < x
// or T <= x with x stepped down), since another conjunct of a top-level &&
// can only end the loop sooner; the whole condition when it has none. A
// wait on a ring counted by its own step is then counted by that step,
// whatever its other conjuncts read.
fn tn_trip(cs: u64, ce: u64, bs: u64) -> u64 {
    if bs >= MAX_TOK || ce >= MAX_TOK {
        fail_at(1, 0);
    }
    let be = sf_match(bs);
    let m = 0;
    let any = 0;
    let d = 0;
    let a = cs;
    let t = cs;
    while t <= ce fuel MAX_TOK {
        if t < ce && (sf_isp(t, P_LP) || sf_isp(t, P_LS)) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if t < ce && (sf_isp(t, P_RP) || sf_isp(t, P_RS)) {
            if d > 0 {
                d = d - 1;
            }
        } else if t == ce || (d == 0 && sf_isp(t, P_ANDAND)) {
            if t >= a && t - a == 3 && un_tk(a + 1) == TK_P {
                let op = un_tv(a + 1);
                let xt = a;
                let tt = a + 2;
                if op == P_GT || op == P_GE {
                    xt = a + 2;
                    tt = a;
                    op = sf_flip(op);
                }
                if op == P_LT || op == P_LE {
                    if un_tk(xt) == TK_IDENT && sf_loc[sf_ts(xt)] != 0 && sf_inc_ok(un_tv(xt), bs, be, 0) != 0 {
                        m = m | tn_emask(tt, tt + 1);
                        any = 1;
                    } else if un_tk(tt) == TK_IDENT && sf_loc[sf_ts(tt)] != 0 && sf_inc_ok(un_tv(tt), bs, be, 1) != 0 {
                        // stepped down from its value on entry, which
                        // sets the count (T only ends it sooner)
                        m = m | tn_emask(tt, tt + 1);
                        any = 1;
                    }
                }
            }
            a = t + 1;
        }
        t = t + 1;
    }
    if any {
        return m;
    }
    return tn_emask(cs, ce);
}

// safety.tl sf_while: the loop whose condition is [cs, ce) and whose body
// starts at bs runs at most n times (its fuel, or the proven iteration
// bound when smaller).
fn tn_loop(cs: u64, ce: u64, bs: u64, n: u64, line: u64) -> u64 {
    if tn_live() == 0 {
        return 0;
    }
    tn_ensure();
    return tn_check(tn_trip(cs, ce, bs), n, 211, line);
}

// ---- tlc check0 ----

fn tn_say(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 96 fuel 96 {
        if tn_txt[i] == '|' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 96 && tn_txt[i] != '|' && tn_txt[i] != 0 fuel 96 {
        put(tn_txt[i]);
        i = i + 1;
    }
    return 0;
}

fn tn_report() -> u64 {
    if tn_nsrc == 0 {
        return 0;
    }
    tn_say(0);
    put_num(tn_nsrc);
    tn_say(1);
    put_num(tn_nsink);
    tn_say(2);
    put_num(tn_nok);
    tn_say(3);
    put_num(tn_nsp);
    tn_say(4);
    put_num(tn_nbad);
    tn_say(5);
    put(10);
    return 0;
}

// ---- revocable authorizations (212, 213) ----
//
//     gen Kc ends by kc_revoke;          revocation ends a key's generation
//     unit KcAuth = kc_verify until Kc;  an authorization only kc_verify
//                                        makes (115 elsewhere), valid
//                                        until Kc's ender may run
//
// units.tl reads the item; the unit is then sealed by its maker (as "unit
// NAME = f;") and a value of the generation (as "unit NAME@G;"), so
// gens.tl's checks apply with their own numbers: a local or parameter of it
// read after a call that may reach the ender (call-graph reachability, a
// loop whose body may reach it making it stale at entry) without a new
// value since is 212 (gens' 154), and one stored into a global, an
// element or memory that is not a @cache of the generation (which the
// ender empties) is 213 (gens' 155): it would outlive the key.

var tn_ku: [u8; SYM_CAP];

// units.tl: unit symbol n is "= f until G".
fn tn_until_gen(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    tn_ku[n] = 1;
    return 0;
}

// gens.tl's error for unit u (a symbol + 1): auth for an authorization,
// else plain.
@total fn tn_auth_code(u: u64, plain: u64, auth: u64) -> u64 {
    if u == 0 || u > SYM_CAP {
        return plain;
    }
    if tn_ku[u - 1] != 0 {
        return auth;
    }
    return plain;
}
