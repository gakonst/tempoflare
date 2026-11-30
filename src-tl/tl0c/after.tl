// tl0c path properties (docs/PROPERTIES.md, "Path properties over the call
// graph"): a function that may run only after another has run says so, and
// every call to it is checked on every path of its caller.
//
//     @after(A)       before fn B: every call to B comes after a call to A
//                     on every path from the start of the calling function
//                     (132 at the call's line otherwise), or the caller is
//                     @after(A) itself (A ran before it was entered: the
//                     obligation passes up). A function that calls A on
//                     every path that returns counts as a call to A (a
//                     wrapper such as np_sload counts as ev_use).
//
// "On every path" is over the structured body: statements run in order; an
// if's branches join (A on both, or a branch that never falls through); a
// while body may run zero times (only its condition's first evaluation
// counts after the loop); a call inside a condition or statement counts for
// what follows it, but not after a && or || in it (that part may not run).
// A call's arguments run before the call (B(A()) is fine). The check is over
// direct calls, like @effect: call2 through a function pointer is a raw site.
// An A that is not a function is 134 at B. tlc check0 reports the
// obligations and call sites checked.
//
// Bug class it stops: a step that needs another first, run before it (a
// slot's cold check before the static warm charge: from T4 the reference
// charges the static part first).

const AF_T = 32;        // distinct A functions in a program
const AF_D = 256;       // nested blocks in one function

var af_req: [u64; SYM_CAP];     // @after(A): A's symbol + 1 per function
var af_line: [u64; SYM_CAP];    // the attribute's line
var af_mc: [u64; SYM_CAP];      // bit k: calls af_tg[k] on every path
var af_pp: u64;                 // pending, while pass 1 reads it
var af_ppl: u64;
var af_tg: [u64; AF_T];         // the distinct A symbols
@range(AF_T) var af_ntg: u64;
var af_nreq: u64;               // functions with @after
var af_nsite: u64;              // call sites checked

// The walk's state: the flag (A has run), dead (no path reaches here),
// whether every exit so far had the flag, and the open blocks: kind (1 then,
// 2 else, 3 while body, 4 plain), the flag and dead at the if or while,
// and for an else the then branch's result. An else with imp 1 is an
// "else if": it ends when the inner if chain ends.
var af_f: u64;
var af_dead: u64;
var af_exit: u64;
var af_k: [u64; AF_D];
var af_pre: [u64; AF_D];
var af_pd: [u64; AF_D];
var af_acc: [u64; AF_D];
var af_accd: [u64; AF_D];
var af_imp: [u64; AF_D];
@range(AF_D) var af_n: u64;
// Calls to an @after function whose arguments are still being scanned:
// checked at their closing parenthesis.
var af_pc: [u64; 32];
var af_pl: [u64; 32];
@range(32) var af_np: u64;

// sf_attrs read @after; tp is at its "(".
@total fn af_attr() -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT {
        t0_fail(60);
    }
    let v = tok_val[t];
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    af_pp = v + 1;
    af_ppl = tok_line[t];
    tp = t + 1;
    want_p(P_RP);
    return 0;
}

// decl_fn: function name's @after.
@total fn af_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    af_req[name] = af_pp;
    af_line[name] = af_ppl;
    if af_pp != 0 {
        let n = af_nreq;
        if n >= T0_U64_MAX {
            fail_at(1, 0);
        }
        af_nreq = n + 1;
        let a = af_pp - 1;
        let k = 0;
        let found = 0;
        while k < af_ntg fuel AF_T {
            if af_tg[k] == a {
                found = 1;
            }
            k = k + 1;
        }
        if !found {
            let m = af_ntg;
            if m >= AF_T {
                t0_fail(60);
            }
            af_tg[m] = a;
            af_ntg = m + 1;
        }
    }
    af_pp = 0;
    af_ppl = 0;
    return 0;
}

// 1 if a call to symbol s is a call to target k (A itself, or a function
// that calls it on every path).
@total fn af_is_a(s: u64, k: u64) -> u64 {
    if s >= SYM_CAP || k >= AF_T {
        fail_at(1, 0);
    }
    if s == af_tg[k] {
        return 1;
    }
    return (af_mc[s] >> k) & 1;
}

// A call to an @after(target k) function at token t: fine now if the flag
// is set, else checked at its closing parenthesis (its arguments may call A).
@total fn af_call_b(t: u64, chk: u64) -> u64 {
    if t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    if !chk {
        return 0;
    }
    let ns = af_nsite;
    if ns >= T0_U64_MAX {
        fail_at(1, 0);
    }
    af_nsite = ns + 1;
    if af_f || af_dead {
        return 0;
    }
    let n = af_np;
    if n >= 32 {
        t0_fail(60);
    }
    af_pc[n] = sf_match(t + 1);
    af_pl[n] = tok_line[t];
    af_np = n + 1;
    return 0;
}

// Pending calls whose closing parenthesis is token t: 132 unless their
// arguments called A.
@total fn af_close(t: u64) -> u64 {
    let it = 0;
    while it < 32 fuel 32 {
        let m = af_np;
        if m == 0 || m > 32 {
            return 0;
        }
        let n = m - 1;
        if af_pc[n] != t {
            return 0;
        }
        if !af_f && !af_dead {
            sf_viol(132, af_pl[n]);
        }
        af_np = n;
        it = it + 1;
    }
    return 0;
}

// The calls in tokens s .. e (a statement or condition) for target k, in
// order: a call to A sets the flag unless a && or || came before it.
@total fn af_scan(s: u64, e: u64, k: u64, chk: u64) -> u64 {
    if k >= AF_T {
        fail_at(1, 0);
    }
    let a0 = af_tg[k];
    if a0 >= SYM_CAP {
        fail_at(1, 0);
    }
    let a = a0 + 1;
    let sc = 0;
    let t = s;
    while t < e && t < t0_n_tok && t < MAX_TOK - 1 fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
            let c = tok_val[t];
            if c >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_user(c) {
                if af_req[c] == a {
                    af_call_b(t, chk);
                }
                if af_is_a(c, k) && !sc {
                    af_f = 1;
                }
            }
        } else if sf_isp(t, P_ANDAND) || sf_isp(t, P_OROR) {
            sc = 1;
        } else if sf_isp(t, P_RP) {
            af_close(t);
        }
        t = t + 1;
    }
    return 0;
}

@total fn af_push(kind: u64) -> u64 {
    let n = af_n;
    if n >= AF_D {
        t0_fail(60);
    }
    af_k[n] = kind;
    af_pre[n] = af_f;
    af_pd[n] = af_dead;
    af_acc[n] = 0;
    af_accd[n] = 0;
    af_imp[n] = 0;
    af_n = n + 1;
    return 0;
}

// An else (kind 2) ends with the else branch's flag and dead (af_f,
// af_dead): the if chain's result joins it with the then branch's.
@total fn af_join() -> u64 {
    if af_n == 0 {
        fail_at(1, 0);
    }
    let n = af_n - 1;
    let td = af_accd[n];
    let tf = af_acc[n];
    let ed = af_dead;
    let ef = af_f;
    af_dead = td && ed;
    if td {
        af_f = ef;
    } else if ed {
        af_f = tf;
    } else {
        af_f = tf && ef;
    }
    if af_dead {
        af_f = 1;
    }
    af_n = n;
    return 0;
}

// An if chain ended (af_f, af_dead are its result): every "else if" it was
// the else branch of ends too.
@total fn af_cascade() -> u64 {
    let it = 0;
    while it < AF_D fuel AF_D {
        let m = af_n;
        if m == 0 || m > AF_D {
            return 0;
        }
        let n = m - 1;
        if af_k[n] != 2 || af_imp[n] == 0 {
            return 0;
        }
        af_join();
        it = it + 1;
    }
    return 0;
}

// Token t is the "}" of the innermost block; returns the next token to read.
@total fn af_end(t: u64) -> u64 {
    if af_n == 0 || t >= MAX_TOK - 2 {
        fail_at(1, 0);
    }
    let n = af_n - 1;
    let kind = af_k[n];
    let nx = t + 1;
    if kind == 1 {
        // a then branch: an else follows, or the chain ends
        if sf_iskw(nx, S_ELSE) {
            af_acc[n] = af_f;
            af_accd[n] = af_dead;
            af_k[n] = 2;
            af_f = af_pre[n];
            af_dead = af_pd[n];
            if sf_iskw(nx + 1, S_IF) {
                af_imp[n] = 1;
                return nx + 1;
            }
            if !sf_isp(nx + 1, P_LB) {
                t0_fail(60);
            }
            return nx + 2;
        }
        // no else: the path that skipped the branch has the flag at the if
        if !af_dead {
            af_f = af_pre[n] && af_f;
        } else {
            af_f = af_pre[n];
        }
        af_dead = af_pd[n];
        af_n = n;
        af_cascade();
        return nx;
    }
    if kind == 2 {
        af_join();
        af_cascade();
        return nx;
    }
    if kind == 3 {
        af_f = af_pre[n];
        af_dead = af_pd[n];
    }
    af_n = n;
    return nx;
}

// Walk function i's body for target k. chk 1 reports calls to @after(k)
// functions that A may not have run before (132); returns 1 when every path
// that returns has called A.
@total fn af_walk(i: u64, k: u64, chk: u64) -> u64 {
    if i >= SF_FN || k >= AF_T {
        fail_at(1, 0);
    }
    let me = fl_sym[i];
    if me >= SYM_CAP {
        fail_at(1, 0);
    }
    let b = sf_bs[i];
    let e = sf_be[i];
    af_f = 0;
    let rq = af_req[me];
    if chk && rq != 0 && rq - 1 == af_tg[k] {
        af_f = 1;
    }
    af_dead = 0;
    af_exit = 1;
    af_n = 0;
    af_np = 0;
    if b >= e || e >= MAX_TOK {
        return 0;
    }
    let t = b + 1;
    let it = 0;
    while t < e && it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        if sf_isp(t, P_RB) {
            t = af_end(t);
        } else if sf_iskw(t, S_IF) || sf_iskw(t, S_WHILE) {
            let lb = sf_find_p(t, P_LB);
            if lb >= e {
                t0_fail(60);
            }
            af_scan(t + 1, lb, k, chk);
            if sf_iskw(t, S_IF) {
                af_push(1);
            } else {
                af_push(3);
            }
            t = lb + 1;
        } else if sf_isp(t, P_LB) {
            af_push(4);
            t = t + 1;
        } else if sf_isp(t, P_SEMI) {
            t = t + 1;
        } else {
            t = af_stmt(t, e, k, chk);
        }
    }
    if !af_dead && !af_f {
        af_exit = 0;
    }
    return af_exit;
}

// A statement at token s, to its ";" outside parentheses and brackets (or
// e): its calls, then a return, break or continue ends the path. Returns the
// token after it.
@total fn af_stmt(s: u64, e: u64, k: u64, chk: u64) -> u64 {
    let t = s;
    let d = 0;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if d == 0 && sf_isp(t, P_SEMI) {
            break;
        }
        if sf_isp(t, P_LP) || sf_isp(t, P_LS) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(t, P_RP) || sf_isp(t, P_RS) {
            if d != 0 {
                d = d - 1;
            }
        }
        t = t + 1;
    }
    af_scan(s, t, k, chk);
    if sf_iskw(s, S_RETURN) {
        if !af_dead && !af_f {
            af_exit = 0;
        }
        af_dead = 1;
    } else if sf_iskw(s, S_BREAK) || sf_iskw(s, S_CONTINUE) {
        af_dead = 1;
    }
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return t + 1;
}

// After sf_graph: which functions call each A on every path (to a fixed
// point), then every call to an @after(A) function, else 132.
@total fn af_check() -> u64 {
    if af_nreq == 0 {
        return 0;
    }
    let k = 0;
    while k < af_ntg fuel AF_T {
        let a = af_tg[k];
        if a >= SYM_CAP {
            fail_at(1, 0);
        }
        if !sf_user(a) {
            af_bad(a);
        } else {
            af_fix(k, a);
            let i = 0;
            while i < n_fl fuel SF_FN {
                af_walk(i, k, 1);
                i = i + 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// The functions that call target k (symbol a) on every path that returns,
// to a fixed point: a wrapper of a wrapper counts.
@total fn af_fix(k: u64, a: u64) -> u64 {
    if k >= AF_T {
        fail_at(1, 0);
    }
    let pass = 0;
    let more = 1;
    while more && pass < 64 fuel 64 {
        more = 0;
        let i = 0;
        while i < n_fl fuel SF_FN {
            let me = fl_sym[i];
            if me >= SYM_CAP {
                fail_at(1, 0);
            }
            if ((af_mc[me] >> k) & 1) == 0 && me != a {
                if af_walk(i, k, 0) {
                    af_mc[me] = af_mc[me] | (1 << k);
                    more = 1;
                }
            }
            i = i + 1;
        }
        pass = pass + 1;
    }
    return 0;
}

// @after(a) names no function: 134 at each attribute that does.
@total fn af_bad(a: u64) -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        let me = fl_sym[i];
        if me >= SYM_CAP {
            fail_at(1, 0);
        }
        if af_req[me] == a + 1 {
            sf_viol(134, af_line[me]);
        }
        i = i + 1;
    }
    return 0;
}

var af_txt: [u8; 24] = "after reqs \0 sites \0";

@total fn af_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 24 fuel 24 {
        if af_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 24 && af_txt[i] != 0 fuel 24 {
        put(af_txt[i]);
        i = i + 1;
    }
    return 0;
}

// tlc check0's line for programs that use @after.
@total fn af_report() -> u64 {
    if af_nreq == 0 {
        return 0;
    }
    af_putw(0);
    put_num(af_nreq);
    af_putw(1);
    put_num(af_nsite);
    put('\n');
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
