// tl0c/cost.tl: static instruction budgets (docs/ARCHITECTURE.md, "Static
// instruction budgets"):
//
//     @insns(N)            the function's code, callees included, runs at
//                          most N x86-64 instructions on its longest path
//                          that returns (a path into a call of a function
//                          that never returns counts nothing) (136 when the bound is above N; 137 when it
//                          has none: a loop with only its fuel, recursion
//                          without a proven @rec depth or a call through a
//                          pointer on the way)
//     @cost(N, "reason")   a call to this function counts N instructions,
//                          taken on trust like @trusted (its body is not
//                          walked for its callers' bounds); the scorecard
//                          counts them (cost_assumed, a ratchet)
//     @insns(C + K * p)    either, linear in parameters p (a loop bounded
//     @cost(C + K * p, ..) by p counts its body times its trips; a call
//                          substitutes its arguments, an inlined
//                          body's parameter its call's: ic_lin_*,
//                          ic_arg_res); a
//     C + K * p / D        coefficient may be a fraction (a loop whose
//                          counter steps by D counts its body B times
//                          (p + r) / D: B * p / D and ceil(B r / D), ic_q*;
//                          a call at numbers counts its whole trips,
//                          B floor((h + r) / D): ic_ss*)
//     @event("reason")     a cold path: its calls count 0 and its body is
//                          not walked for its callers' bounds
//     @jit(N, "reason")    each call through a pointer (call2) in this
//     @jit(C + K * p, ..)  function's code runs at most N (or the linear
//                          form, its arguments substituted as a call's)
//                          instructions of generated code: not taken on
//                          trust, the program decodes each page it
//                          generates with the same decoder at setup and
//                          halts when a page's longest path is over the
//                          consts its callers' forms are written in
//                          (crypto/jit_bound.tl); check0 counts them
//                          (jit_verified), not as cost_assumed
//
// The bound follows the code gen.tl emitted. gen records events as it
// compiles each function's second pass (ic_ev: an if's arms, a loop's
// body, a call of a function), each at its code position; the code between
// two events is straight-line, and x86dec.tl's xd_dec (the decoder the
// programs' JIT checks share) decodes it into instructions and their classes
// (tl0c/target_zen4.tl). gen's peepholes that drop code they just emitted
// move the events past the new end back with it (t0_rewind, ic_rewind), and
// ic_align checks a function's events against its code before its bound
// (error 138 when one is off an instruction boundary). A function's bound is
// then:
// straight-line code its instruction count; an if the larger of its arms
// that fall through (an arm that ends in return, break or continue goes
// where it jumps: gen records an event after each such jmp, and ic_xput
// keeps those paths apart until the function's epilogue, the inlined body's
// end or the loop they leave; a path that reaches a call of a function that
// never returns ends there and counts nothing, ic_halt: the bound is the
// longest path that returns); a loop its body times its trip bound, or
// that less one trip and then the one that leaves (safety.tl's proven iteration bound
// of the loop's condition, sf_iters; a loop with only its fuel has none: a
// fuel is a safety stop, not a cost); a call the callee's bound (its
// @cost if it has one); a call cycle whose members carry a proven @rec depth
// B (1 + K + ... + K^N) (ic_rec_*). Inlined calls are in the caller's code, with their
// loops and ifs, so they count as compiled. A cycle estimate goes beside it:
// each instruction's issue cost on the machine (tz_cost; a VEX form the wide
// memory forms emit, tz_f_cost: ic_icost), @cost callees at TZ_CPI_CC a
// cycle each.
//
// tlc check0 prints one line per @insns function,
//     insns <fn> line L ins N budget B cycles C top <a> N, <b> N, <c> N
// (ins inf and "unbounded <why>" when there is no bound), and a summary
// "insns budgets N over M unbounded K cost_assumed A" in a program with
// @insns or @cost; build0 prints the line of a failing budget to stderr
// after its error. tlc build0 insns prints every function's bound.

const IC_CAP = 4194304;          // events in a program
const IC_D = 4096;               // nested ifs and loops in one function's code
const IC_DFS = 8519680;          // the bound walk's steps (events + 2 x functions)
const IC_TOP = 64;               // contributors kept for a report
const IC_IF = 1;                 // an if's condition is compiled; its first arm starts
const IC_ARM = 2;                // the next arm starts
const IC_FI = 3;                 // the if ends
const IC_LOOP = 4;               // a loop's body starts (runs trip times)
const IC_LOOPC = 5;              // a ct_ loop's condition starts (runs trip + 1 times)
const IC_POOL = 6;               // the loop ends
const IC_CALL = 7;               // a call of function symbol arg
const IC_INL = 8;                // an inlined body of function symbol arg starts
const IC_LNI = 9;                // it ends
const IC_RET = 10;               // a return's jmp to the function's (or the
                                 // inlined body's) end was just emitted
const IC_BRK = 11;               // a break's jmp past its loop
const IC_CONT = 12;              // a continue's jmp to its loop's head
const IC_HEAD = 13;              // a loop's head: its condition starts
const IC_EPI = 14;               // the function's end: its epilogue starts
const IC_SC = 15;                // an && or ||'s short circuit lands here (a
                                 // jump target ctx86 names; no cost of its own)
const IC_WCALL2 = 1;             // why unbounded: a call through a pointer in fn
const IC_WLOOP = 2;              // a loop (token) with only its fuel
const IC_WREC = 3;               // recursion through fn
const IC_WFULL = 4;              // the event table is full
const IC_WNONE = 5;              // a callee with no compiled code
const IC_WBIG = 6;               // a bound past 2^62 (trip bounds multiplied) in fn

var ic_ek: [u8; IC_CAP];
var ic_ep: [u64; IC_CAP];        // code position (asm_len)
var ic_ea: [u64; IC_CAP];        // the loop's condition token, or the callee symbol
var ic_n: u64;
var ic_full: u64;
var ic_f0: [u64; MAX_FN];        // per function: its first event + 1 (0: no code recorded)
var ic_f1: [u64; MAX_FN];        // its events' end
var ic_fp0: [u64; MAX_FN];       // its code [fp0, fp1)
var ic_fp1: [u64; MAX_FN];
// Per loop (its condition's first token): the most iterations a real walk
// of safety.tl proved, + 1 (0: never walked), IC_UNB when one walk proved none.
var ic_trip: [u64; MAX_TOK];
const IC_UNB = 4611686018427387904;
const IC_UNB1 = 4611686018427387903;
const IC_D1 = 4095;
const IC_D2 = 4094;
// Per function symbol: @insns N + 1, @cost N + 1 and its reason's token.
var ic_bud: [u64; SYM_CAP];
var ic_cst: [u64; SYM_CAP];
var ic_ins_p: u64;               // pending while sf_attrs reads them
var ic_cst_p: u64;
var ic_nbud: u64;
var ic_ncst: u64;
// ---- linear bounds (ic_lin_*: sizes, docs/ARCHITECTURE.md "Static
// instruction budgets") ----
// A bound linear in the function's u64 parameters: C + K_0 * p_0 + ...,
// each coefficient per parameter position (the first IC_NP). @insns and
// @cost take one (stated: a pool entry); a loop whose trip bound is a
// parameter (sf_iters: x < p, x stepping up, p never assigned) adds its
// body times p; a call substitutes its arguments (a caller's parameter
// stays symbolic, else the argument's proven upper bound).
const IC_NP = 8;                 // parameter positions a linear form names
const IC_LPN = 4096;             // stated linear forms in a program
const IC_WARG = 7;               // why unbounded: an argument (size) with no bound
// The attribute word of @event (safety.tl sf_words, after gens.tl's
// pure_in, stage and cache and ensures.tl's ensures and modifies).
const IC_WORD_EVENT = 29;
var ic_et: [u64; IC_CAP];        // a call's or inlined body's first argument token
// Per argument (its first token): the largest upper bound a real walk
// proved + 1 (0: never walked, IC_UNB: one walk proved none).
var ic_ahi: [u64; MAX_TOK];
// Per loop (its condition's first token): the parameter position + 1 that
// bounds its trips symbolically (255: one walk proved none), and its step
// K >= 1 and rest r beside it: trips <= (p + r) / K (x < p stepping by K:
// ceil(p / K) <= (p + K - 1) / K, r = K - 1; x <= p: floor(p / K) + 1,
// r = K; ic_ltk 0: never noted).
var ic_ltp: [u8; MAX_TOK];
var ic_ltk: [u64; MAX_TOK];
var ic_ltr: [u64; MAX_TOK];
var ic_itp: u64;                 // sf_iters' symbolic bound: position + 1
var ic_itk: u64;                 // its step K
var ic_itr: u64;                 // its rest r
// The bound of a conjunct only the later rules give (a down-counter that
// also has a numeric bound, a start a decrement elsewhere keeps at most a
// size: ic_lin_dn, ic_lin_def): it counts only when no conjunct the
// earlier rules read gives one (ic_lin_fbuse), so their bounds stay as
// they were. ic_lfb: the conjunct being noted is one; ic_ldd: ic_lin_def
// read past a decrement. Per function index and parameter position below
// IC_NP: the size's upper bound on entry to its real walk (callers' and
// @pre's), ic_lin_entry.
var ic_peh: [u64; 524288];
var ic_lfb: u64;
var ic_ldd: u64;
var ic_fbp: u64;
var ic_fbk: u64;
var ic_fbr: u64;
// For @insns only: an iteration bound sf_iters proves from a condition
// shape it does not use itself (ic_cj5), so nothing else the checker or
// the code generator decides changes; SF_NONE: none.
var ic_itn: u64;
// Stated forms: coefficients per entry; per function symbol the entry + 1
// of its @insns and of its @cost (their constants in ic_bud / ic_cst).
var ic_lpk: [u64; 32768];
var ic_lpd: [u64; 32768];        // their denominators (ic_q*: 0 reads as 1)
var ic_lpn: u64;
var ic_budl: [u64; SYM_CAP];
var ic_cstl: [u64; SYM_CAP];
var ic_ins_lp: u64;
var ic_cst_lp: u64;
var ic_lin_lp: u64;              // the entry + 1 ic_lin_parse filled
// @event("reason"): per function symbol; pending; functions marked.
var ic_evf: [u8; SYM_CAP];
var ic_ev_p: u64;
var ic_nev: u64;

// ---- coefficients: fractions n / d ----
// A linear form's coefficient is a fraction, numerator n over denominator d
// (0 reads as 1), and the cycles' numerator (hundredths) shares its d: a
// loop stepping by K over size p counts body / K per unit of p. A form is a
// real bound, C + n_0 * p_0 / d_0 + ...: an instance at sizes' bounds
// rounds each term up (ic_qup, so it stays at or above the real sum), and
// a stated form holds when each coefficient of the bound is at most its own,
// compared exactly (ic_qle). Two coefficients of one size add or take the
// larger over their least common denominator; past IC_DMAX each rounds up
// to a whole number (only ever upward). A numerator past 2^62 (SF_INF) is
// no bound: nothing divides it down.
const IC_DMAX = 1048576;
var ic_qn: u64;
var ic_qc: u64;
var ic_qd: u64;

@total fn ic_dn(d: u64) -> u64 {
    if d == 0 {
        return 1;
    }
    return d;
}

// gcd(a, b); 1 if Euclid's 128 steps (93 suffice below 2^64) did not end.
@total fn ic_gcd(a: u64, b: u64) -> u64 {
    let x = a;
    let y = b;
    let i = 0;
    while i < 128 && y != 0 fuel 128 {
        let t = x % y;
        x = y;
        y = t;
        i = i + 1;
    }
    if y != 0 || x == 0 {
        return 1;
    }
    return x;
}

// ceil(n / d), SF_INF for no bound.
@total fn ic_cdiv(n: u64, d: u64) -> u64 {
    let e = ic_dn(d);
    if n >= SF_INF {
        return SF_INF;
    }
    let q = n / e;
    if n % e != 0 {
        q = q + 1;
    }
    return q;
}

// Coefficient n / d at a size of at most h, rounded up: ceil(n * h / d).
@total fn ic_qup(n: u64, d: u64, h: u64) -> u64 {
    let e = ic_dn(d);
    if n == 0 || h == 0 {
        return 0;
    }
    if n >= SF_INF || h >= SF_INF {
        return SF_INF;
    }
    let w = sf_smul(n, h / e);
    let f = sf_smul(n, h % e);
    if w >= SF_INF || f >= SF_INF {
        return SF_INF;
    }
    return sf_sadd(w, ic_cdiv(f, e));
}

// The common denominator of d1 and d2 (their least common multiple), or 0
// past IC_DMAX: round up to whole numbers.
@total fn ic_qlcm(d1: u64, d2: u64) -> u64 {
    let a = ic_dn(d1);
    let b = ic_dn(d2);
    if a == b {
        return a;
    }
    let l = sf_smul(a / ic_gcd(a, b), b);
    if l > IC_DMAX {
        return 0;
    }
    return l;
}

// n / d over the common denominator l (a multiple of d; 0: a whole number,
// rounded up).
@total fn ic_qat(n: u64, d: u64, l: u64) -> u64 {
    if l == 0 {
        return ic_cdiv(n, d);
    }
    return sf_smul(n, l / ic_dn(d));
}

// ic_qn, ic_qc over ic_qd divided by their common factor.
@total fn ic_qred() -> u64 {
    let d = ic_dn(ic_qd);
    ic_qd = d;
    if d == 1 || ic_qn >= SF_INF || ic_qc >= SF_INF {
        return 0;
    }
    let g = ic_gcd(ic_gcd(d, ic_qn), ic_qc);
    if g > 1 {
        ic_qn = ic_qn / g;
        ic_qc = ic_qc / g;
        ic_qd = d / g;
    }
    return 0;
}

// (n1, c1) / d1 + (n2, c2) / d2 (mx 0), or the larger of each (mx 1),
// into ic_qn, ic_qc over ic_qd.
@total fn ic_qadd(n1: u64, c1: u64, d1: u64, n2: u64, c2: u64, d2: u64, mx: u64) -> u64 {
    if n2 == 0 && c2 == 0 {
        ic_qn = n1;
        ic_qc = c1;
        ic_qd = d1;
        return ic_qred();
    }
    if n1 == 0 && c1 == 0 {
        ic_qn = n2;
        ic_qc = c2;
        ic_qd = d2;
        return ic_qred();
    }
    let l = ic_qlcm(d1, d2);
    let a = ic_qat(n1, d1, l);
    let b = ic_qat(n2, d2, l);
    let ac = ic_qat(c1, d1, l);
    let bc = ic_qat(c2, d2, l);
    if mx {
        ic_qn = sf_max(a, b);
        ic_qc = sf_max(ac, bc);
    } else {
        ic_qn = sf_sadd(a, b);
        ic_qc = sf_sadd(ac, bc);
    }
    ic_qd = l;
    return ic_qred();
}

// Whether n1 / d1 <= n2 / d2, exactly (n1 past 2^62: no).
@total fn ic_qle(n1: u64, d1: u64, n2: u64, d2: u64) -> u64 {
    if n1 == 0 {
        return 1;
    }
    let a = sf_smul(n1, ic_dn(d2));
    if n1 >= SF_INF || a >= SF_INF {
        return 0;
    }
    // b past 2^62 is above a
    let b = sf_smul(n2, ic_dn(d1));
    return a <= b;
}

// The trips of a loop with symbolic bound (p + r) / k at p <= h: at most
// floor((h + r) / k).
@total fn ic_qtrip(h: u64, r: u64, k: u64) -> u64 {
    let s = sf_sadd(h, r);
    if s >= SF_INF {
        return SF_INF;
    }
    return s / ic_dn(k);
}

// ---- recording (gen.tl) ----

// An event at the current code position, in a function's second pass only
// (the first pass's code is rewound).
@total fn ic_ev(k: u64, a: u64) -> u64 {
    if rc_mode != 0 {
        return 0;
    }
    let n = ic_n;
    if n >= IC_CAP {
        ic_full = 1;
        return 0;
    }
    ic_ek[n] = k & 255;
    ic_ep[n] = asm_len;
    ic_ea[n] = a;
    ic_n = n + 1;
    return 0;
}

// gen.tl's t0_rewind dropped the code past l: the events recorded past it
// (with no code after them that remains) move back to l. Events are in code
// order (each rewind keeps them so), so only the last ones can be past l.
@total fn ic_rewind(l: u64) -> u64 {
    let e = ic_n;
    if e > IC_CAP {
        e = IC_CAP;
    }
    while e > 0 && ic_ep[e - 1] > l fuel IC_CAP {
        ic_ep[e - 1] = l;
        e = e - 1;
    }
    return 0;
}

// Function i's second pass starts (beg 1, at its label) or ends (beg 0).
@total fn ic_fn(i: u64, beg: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let n = ic_n;
    if n >= IC_CAP {
        ic_full = 1;
        return 0;
    }
    if beg {
        ic_f0[i] = n + 1;
        ic_fp0[i] = asm_len;
    } else {
        ic_f1[i] = n;
        ic_fp1[i] = asm_len;
    }
    return 0;
}

// safety.tl's real walk of the loop whose condition starts at token cs:
// it proved n iterations (pr 1) or none (pr 0).
@total fn ic_trip_note(cs: u64, n: u64, pr: u64) -> u64 {
    if cs >= MAX_TOK {
        fail_at(1, 0);
    }
    let v = IC_UNB;
    if pr && n < IC_UNB1 {
        v = n + 1;
    }
    if ic_trip[cs] < v {
        ic_trip[cs] = v;
    }
    return 0;
}

// A call or inlined body (k) of function symbol a whose first argument is
// token t.
@total fn ic_evt(k: u64, a: u64, t: u64) -> u64 {
    let n = ic_n;
    ic_ev(k, a);
    if ic_n == n + 1 {
        if n >= IC_CAP {
            fail_at(1, 0);
        }
        ic_et[n] = t;
    }
    return 0;
}

// safety.tl's real walk of a call: the argument starting at token t is at
// most hi.
@total fn ic_arg_note(t: u64, hi: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let v = IC_UNB;
    if hi < IC_UNB1 {
        v = hi + 1;
    }
    if ic_ahi[t] < v {
        ic_ahi[t] = v;
    }
    return 0;
}

// Function index f's name token (fl_tok holds its "(").
@total fn ic_lin_ft(f: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    let t = fl_tok[f];
    if t == 0 {
        return SF_NONE;
    }
    return t - 1;
}

// The position of parameter s in the parameter list after name token ft
// (a fn's name), or SF_NONE.
@total fn ic_lin_pidx(ft: u64, s: u64) -> u64 {
    if ft >= MAX_TOK - 1 {
        return SF_NONE;
    }
    let t = ft + 1;
    if !sf_isp(t, P_LP) {
        return SF_NONE;
    }
    t = t + 1;
    let k = 0;
    let d = 0;
    while t < MAX_TOK fuel MAX_TOK {
        if t >= MAX_TOK - 1 {
            return SF_NONE;
        }
        if d == 0 && sf_isp(t, P_RP) {
            return SF_NONE;
        }
        if d == 0 && sf_tk(t) == TK_IDENT && sf_tv(t) == s && sf_isp(t + 1, P_COLON) {
            return k;
        }
        if d == 0 && sf_isp(t, P_COMMA) {
            if k >= MAX_TOK {
                return SF_NONE;
            }
            k = k + 1;
        } else if sf_isp(t, P_LS) || sf_isp(t, P_LP) {
            if d >= MAX_TOK {
                return SF_NONE;
            }
            d = d + 1;
        } else if sf_isp(t, P_RS) || sf_isp(t, P_RP) {
            if d == 0 {
                return SF_NONE;
            }
            d = d - 1;
        }
        t = t + 1;
    }
    return SF_NONE;
}

// The name symbol of parameter position j after name token ft, or SF_NONE.
@total fn ic_lin_pname(ft: u64, j: u64) -> u64 {
    if ft >= MAX_TOK - 2 {
        return SF_NONE;
    }
    let t = ft + 2;
    let k = 0;
    let d = 0;
    let first = 1;
    while t < MAX_TOK fuel MAX_TOK {
        if t >= MAX_TOK - 1 {
            return SF_NONE;
        }
        if d == 0 && sf_isp(t, P_RP) {
            return SF_NONE;
        }
        if d == 0 && first && k == j && sf_tk(t) == TK_IDENT {
            return sf_tv(t);
        }
        first = 0;
        if d == 0 && sf_isp(t, P_COMMA) {
            if k >= MAX_TOK {
                return SF_NONE;
            }
            k = k + 1;
            first = 1;
        } else if sf_isp(t, P_LS) || sf_isp(t, P_LP) {
            if d >= MAX_TOK {
                return SF_NONE;
            }
            d = d + 1;
        } else if sf_isp(t, P_RS) || sf_isp(t, P_RP) {
            if d == 0 {
                return SF_NONE;
            }
            d = d - 1;
        }
        t = t + 1;
    }
    return SF_NONE;
}

// The position (below IC_NP) of function index f's parameter s when f's
// body never assigns it nor declares a local of its name, else SF_NONE: a
// size that keeps its value on entry.
@total fn ic_lin_fixed(f: u64, s: u64) -> u64 {
    if f >= MAX_FN || f >= SF_FN {
        fail_at(1, 0);
    }
    let j = ic_lin_pidx(ic_lin_ft(f), s);
    if j >= IC_NP {
        return SF_NONE;
    }
    let t = sf_bs[f];
    let e = sf_be[f];
    if t == 0 || e >= MAX_TOK - 1 {
        return SF_NONE;
    }
    while t < e fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_tv(t) == s {
            if sf_isp(t + 1, P_EQ) || sf_iskw(t - 1, S_LET) {
                return SF_NONE;
            }
        }
        t = t + 1;
    }
    return j;
}

// sf_iters' symbolic bound: position j, trips at most (p + r) / k. Every
// conjunct bounds the trips, so a later one of the same size replaces the
// first when it is as tight at every size (a step as large, a rest per step
// as small); one of another size never does.
@total fn ic_lin_set(j: u64, k: u64, r: u64) -> u64 {
    let s = ic_dn(k);
    if ic_lfb != 0 || ic_ldd != 0 {
        if ic_fbp != 0 {
            if ic_fbp != j + 1 || s < ic_fbk || sf_smul(r, ic_fbk) > sf_smul(ic_fbr, s) {
                return 0;
            }
        }
        ic_fbp = j + 1;
        ic_fbk = s;
        ic_fbr = r;
        return 0;
    }
    if ic_itp != 0 {
        if ic_itp != j + 1 || s < ic_itk || sf_smul(r, ic_itk) > sf_smul(ic_itr, s) {
            return 0;
        }
    }
    ic_itp = j + 1;
    ic_itk = s;
    ic_itr = r;
    return 0;
}

// safety.tl's walk of function index f, its parameters bound on entry:
// each size's upper bound there (ic_peh).
@total fn ic_lin_entry(f: u64) -> u64 {
    if f >= MAX_FN || f >= SF_FN {
        fail_at(1, 0);
    }
    let ft = ic_lin_ft(f);
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = f * IC_NP + j;
        if x >= 524288 {
            fail_at(1, 0);
        }
        ic_peh[x] = T0_U64_MAX;
        let s = ic_lin_pname(ft, j);
        if s < SYM_CAP && sf_loc[s] != 0 {
            ic_peh[x] = sf_vhi[s];
        }
        j = j + 1;
    }
    return 0;
}

// The loop at cs, after sf_iters, its numeric trips nt (fuel and every
// conjunct's): the later rules' bound (p + r) / k counts when no earlier
// rule gave one and, at the size's bound on entry, it is within nt + nt /
// 64, so at every call (an argument is at most that) it counts the trips
// the bound counted before it or at most 1/64 more (a size's tail loop at
// 7 trips stays at 7; j <= n against j <= 2^33 - 8 from an earlier loop's
// exit counts n).
@total fn ic_lin_fbuse(cs: u64, nt: u64) -> u64 {
    let p = ic_fbp;
    ic_fbp = 0;
    ic_lfb = 0;
    ic_ldd = 0;
    if ic_itp != 0 || p == 0 || p > IC_NP {
        return 0;
    }
    let f = sf_cur;
    if f >= MAX_FN || f >= SF_FN {
        fail_at(1, 0);
    }
    let x = f * IC_NP + p - 1;
    if x >= 524288 {
        fail_at(1, 0);
    }
    if ic_qtrip(ic_peh[x], ic_fbr, ic_fbk) > sf_sadd(nt, nt / 64) {
        return 0;
    }
    ic_itp = p;
    ic_itk = ic_fbk;
    ic_itr = ic_fbr;
    return 0;
}

// sf_iters: a conjunct x < T (x <= T) with x stepping up by k, x >= 0 on
// entry: when T is a parameter of the function being walked (sf_cur) that
// keeps its value, the loop runs at most ceil(T / k) <= (T + k - 1) / k
// (floor(T / k) + 1 <= (T + k) / k) times, the rest r beside T its caller's
// (k - 1, k; less what x starts at or the conjunct adds to it). The
// tightest such conjunct counts (ic_lin_set).
@total fn ic_lin_iter(tt: u64, k: u64, r: u64) -> u64 {
    if sf_tk(tt) != TK_IDENT {
        return 0;
    }
    let j = ic_lin_fixed(sf_cur, sf_tv(tt));
    if j < IC_NP {
        ic_lin_set(j, k, r);
    }
    return 0;
}

// Local s of function index f, read in a loop condition at token u: the
// root operand token X of its one declaration "let s = X;" or
// "let s = X op y;" (op one of - / %, y one name or number), so s <= X
// (a "-" traps on underflow, "/" and "%" on zero). That declaration comes
// before u in a block that is still open at u, s is no parameter of f,
// and nothing assigns s but tokens lo..hi (lo > hi: nothing) and
// decrements "s = s - y;" (y one name or number), which keep s <= X
// (those set ic_ldd: the later rules, ic_lin_set). Else SF_NONE.
@total fn ic_lin_def(f: u64, s: u64, u: u64, lo: u64, hi: u64) -> u64 {
    if f >= MAX_FN || f >= SF_FN {
        fail_at(1, 0);
    }
    if ic_lin_pidx(ic_lin_ft(f), s) < IC_NP {
        return SF_NONE;
    }
    let t = sf_bs[f];
    let e = sf_be[f];
    if t == 0 || e >= MAX_TOK - 6 || u >= MAX_TOK {
        return SF_NONE;
    }
    let at = 0;
    while t < e fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_tv(t) == s && !sf_isp(t - 1, P_DOT) {
            if sf_iskw(t - 1, S_LET) {
                if at != 0 {
                    return SF_NONE;
                }
                at = t;
            } else if sf_isp(t + 1, P_EQ) && (t < lo || t > hi) {
                if !(sf_tk(t + 2) == TK_IDENT && sf_tv(t + 2) == s && sf_isp(t + 3, P_MINUS) && ic_opnd(t + 4) && sf_isp(t + 5, P_SEMI)) {
                    return SF_NONE;
                }
                ic_ldd = 1;
            }
        }
        t = t + 1;
    }
    if at == 0 || at >= u || !sf_isp(at + 1, P_EQ) || sf_tk(at + 2) != TK_IDENT {
        return SF_NONE;
    }
    let x = at + 2;
    if !sf_isp(x + 1, P_SEMI) {
        if !(sf_isp(x + 1, P_MINUS) || sf_isp(x + 1, P_SLASH) || sf_isp(x + 1, P_PCT)) || !ic_opnd(x + 2) || !sf_isp(x + 3, P_SEMI) {
            return SF_NONE;
        }
    }
    // the declaration's block is still open at u
    let d = 0;
    t = at;
    while t < u fuel MAX_TOK {
        if sf_isp(t, P_LB) {
            d = sf_add64(d, 1);
        } else if sf_isp(t, P_RB) {
            if d == 0 {
                return SF_NONE;
            }
            d = d - 1;
        }
        t = t + 1;
    }
    return x;
}

// The size (a parameter of function index f that keeps its value, ic_lin_fixed)
// that name s, read at token u, is at most: s itself, or a local whose
// declaration chain (ic_lin_def, at most 4 deep) ends at one. Its
// position below IC_NP, else SF_NONE.
@total fn ic_lin_loc(f: u64, s: u64, u: u64) -> u64 {
    let d = 0;
    while d < 4 fuel 4 {
        let j = ic_lin_fixed(f, s);
        if j < IC_NP {
            return j;
        }
        let x = ic_lin_def(f, s, u, 1, 0);
        if x >= MAX_TOK {
            return SF_NONE;
        }
        s = sf_tv(x);
        u = x;
        d = d + 1;
    }
    return SF_NONE;
}

// sf_iters: a conjunct bounding x, stepping up by k, by T (x < T, x <= T
// or weaker: at most (T + r) / k iterations) with numeric bound b
// (SF_NONE also when T has no bound but its type's): a parameter T counts
// itself (ic_lin_iter), a local T at most a size counts as that size
// (ic_lin_loc; with a numeric bound too, a later rule: ic_lin_set).
@total fn ic_lin_up(tt: u64, k: u64, r: u64, b: u64) -> u64 {
    ic_ldd = 0;
    ic_lfb = 0;
    if sf_tk(tt) != TK_IDENT {
        return 0;
    }
    if b != SF_NONE {
        if ic_lin_fixed(sf_cur, sf_tv(tt)) < IC_NP {
            return ic_lin_iter(tt, k, r);
        }
        // a local with a numeric bound too: the later rule
        ic_lfb = 1;
    }
    let j = ic_lin_loc(sf_cur, sf_tv(tt), tt);
    if j < IC_NP {
        ic_lin_set(j, k, r);
    }
    ic_ldd = 0;
    ic_lfb = 0;
    return 0;
}

// sf_iters: local x (token xt) steps down by k once per iteration of the
// loop whose condition starts at token a and body is bs..be (nb: it has a
// numeric bound too, a later rule): when x's one declaration "let x = V;"
// comes before the loop and only the body assigns x (or decrements it
// elsewhere, ic_lin_def), x starts at most V, so while x > E
// (E >= e >= 0) it runs at most ceil((V - e) / k) <= (V + k - 1 - e) / k
// times (r = k - 1 - e), while x >= E at most floor((V - e) / k) + 1 (r =
// k - e; the caller's r, at least 0), and V is at most a size (ic_lin_def,
// ic_lin_loc).
@total fn ic_lin_dn(xt: u64, k: u64, r: u64, a: u64, bs: u64, be: u64, nb: u64) -> u64 {
    ic_ldd = 0;
    ic_lfb = 0;
    if sf_tk(xt) != TK_IDENT {
        return 0;
    }
    let f = sf_cur;
    let v = ic_lin_def(f, sf_tv(xt), a, bs, be);
    if v >= MAX_TOK {
        ic_ldd = 0;
        return 0;
    }
    let j = ic_lin_loc(f, sf_tv(v), v);
    if j < IC_NP {
        ic_lfb = nb;
        ic_lin_set(j, k, r);
    }
    ic_ldd = 0;
    ic_lfb = 0;
    return 0;
}

// A one-token term's upper bound for ic_cj5, read without starting to
// track anything (sf_term may track a global): a number, a local's
// interval, else T0_U64_MAX.
@total fn ic_thi(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        return tok_val[t];
    }
    if tok_kind[t] != TK_IDENT {
        return T0_U64_MAX;
    }
    let s = sf_ts(t);
    if sf_loc[s] != 0 {
        return sf_vhi[s];
    }
    return T0_U64_MAX;
}

// Whether token t is one operand: a name or a number.
@total fn ic_opnd(t: u64) -> u64 {
    let k = sf_tk(t);
    return k == TK_IDENT || k == TK_NUM;
}

// Whether token t is + - * / or %: a three-token term a op b, which binds
// tighter than a comparison.
@total fn ic_arith(t: u64) -> u64 {
    return sf_isp(t, P_PLUS) || sf_isp(t, P_MINUS) || sf_isp(t, P_STAR) || sf_isp(t, P_SLASH) || sf_isp(t, P_PCT);
}

// The step of local x (token xt) in the body bs..be: K >= 1 when it steps
// up (dn 0) or down (dn 1) by K once per iteration ahead of any continue
// (cpos), else 0 (sf_inc_ok; sf_inc_at kept for sf_iters).
fn ic_step(xt: u64, bs: u64, be: u64, cpos: u64, dn: u64) -> u64 {
    if sf_tk(xt) != TK_IDENT || sf_loc[sf_ts(xt)] == 0 {
        return 0;
    }
    let at = sf_inc_at;
    let k = sf_inc_ok(sf_tv(xt), bs, be, dn);
    if cpos < be && sf_inc_at >= cpos {
        k = 0;
    }
    sf_inc_at = at;
    return k;
}

// sf_iters' conjunct of five tokens from a (the condition's first token
// cs), for @insns only: x + c < T or x + c <= T (T > x + c, T >= x + c)
// and P - x >= C or P - x > C (C <= P - x, C < P - x) with local x
// stepping up by K: x <= T (x <= P: a "-" traps on underflow), so at most
// hi(T) / K + 1 iterations; x > E or x >= E (E < x, E <= x) with E a
// three-token term and local x stepping down by K: at most hi(x) / K + 1.
// None when that is SF_NONE (a size: ic_lin_up, ic_lin_dn). Sets ic_itn.
fn ic_cj5(a: u64, cs: u64, bs: u64, be: u64, cpos: u64) -> u64 {
    if a >= MAX_TOK - 6 {
        fail_at(1, 0);
    }
    let xt = SF_NONE;
    let tt = SF_NONE;
    // the operand beside x (c of x + c, C of P - x) and whether the
    // comparison is strict
    let ct = a;
    let st = 0;
    if sf_isp(a + 1, P_PLUS) && (sf_isp(a + 3, P_LT) || sf_isp(a + 3, P_LE)) && ic_opnd(a + 2) && ic_opnd(a + 4) {
        xt = a;
        tt = a + 4;
        ct = a + 2;
        st = sf_isp(a + 3, P_LT);
    } else if (sf_isp(a + 1, P_GT) || sf_isp(a + 1, P_GE)) && sf_isp(a + 3, P_PLUS) && ic_opnd(a) && ic_opnd(a + 4) {
        xt = a + 2;
        tt = a;
        ct = a + 4;
        st = sf_isp(a + 1, P_GT);
    } else if sf_isp(a + 1, P_MINUS) && (sf_isp(a + 3, P_GE) || sf_isp(a + 3, P_GT)) && ic_opnd(a) && ic_opnd(a + 4) {
        xt = a + 2;
        tt = a;
        ct = a + 4;
        st = sf_isp(a + 3, P_GT);
    } else if (sf_isp(a + 1, P_LE) || sf_isp(a + 1, P_LT)) && sf_isp(a + 3, P_MINUS) && ic_opnd(a) && ic_opnd(a + 2) {
        xt = a + 4;
        tt = a + 2;
        ct = a;
        st = sf_isp(a + 1, P_LT);
    }
    if xt != SF_NONE {
        let k = ic_step(xt, bs, be, cpos, 0);
        if k != 0 {
            let b = sf_add64(ic_thi(tt) / k, 1);
            ic_itn = sf_min(ic_itn, b);
            // x <= T - c (x < T - c) from x >= 0: at most (T + r) / k
            // iterations, r = k - c (k - 1 - c), at least 0
            let r = k;
            if st {
                r = k - 1;
            }
            let c = ic_cval(ct);
            if c >= r {
                r = 0;
            } else {
                r = r - c;
            }
            // no bound on T but its type's: a local at most a size counts
            let bl = b;
            if ic_thi(tt) >= T0_U64_MAX {
                bl = SF_NONE;
            }
            ic_lin_up(tt, k, r, bl);
            return 0;
        }
    }
    xt = SF_NONE;
    st = 0;
    if (sf_isp(a + 1, P_GT) || sf_isp(a + 1, P_GE)) && ic_arith(a + 3) && ic_opnd(a + 2) && ic_opnd(a + 4) {
        xt = a;
        st = sf_isp(a + 1, P_GT);
    } else if (sf_isp(a + 3, P_LT) || sf_isp(a + 3, P_LE)) && ic_arith(a + 1) && ic_opnd(a) && ic_opnd(a + 2) {
        xt = a + 4;
        st = sf_isp(a + 3, P_LT);
    }
    if xt != SF_NONE {
        let k = ic_step(xt, bs, be, cpos, 1);
        if k != 0 {
            let b = sf_add64(ic_thi(xt) / k, 1);
            ic_itn = sf_min(ic_itn, b);
            // a numeric bound too: the later rule (ic_lin_set)
            let r = k;
            if st {
                r = k - 1;
            }
            ic_lin_dn(xt, k, r, cs, bs, be, !(b == SF_NONE || ic_thi(xt) >= T0_U64_MAX));
        }
    }
    return 0;
}

// A number or const operand's value (token t), else 0 (a u64's least).
@total fn ic_cval(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        return tok_val[t];
    }
    if tok_kind[t] == TK_IDENT && cn_def[sf_ts(t)] {
        return cn_val[sf_ts(t)];
    }
    return 0;
}

// safety.tl's real walk of the loop at cs: sf_iters' symbolic bound (or
// none). Every walk must prove the same parameter; their bounds (p + r_w)
// / k_w combine at the least step k with the rest r = max ceil(r_w k / k_w)
// (each walk's bound at most (p + r) / k).
@total fn ic_lin_trip(cs: u64) -> u64 {
    if cs >= MAX_TOK {
        fail_at(1, 0);
    }
    let p = ic_itp;
    let o = ic_ltp[cs];
    if p == 0 || p > IC_NP || (o != 0 && o != p) {
        ic_ltp[cs] = 255;
        return 0;
    }
    ic_ltp[cs] = p & 255;
    let k = ic_dn(ic_itk);
    let r = ic_itr;
    let k0 = ic_ltk[cs];
    if k0 != 0 {
        let m = sf_min(k0, k);
        r = sf_max(ic_cdiv(sf_smul(ic_ltr[cs], m), k0), ic_cdiv(sf_smul(r, m), k));
        k = m;
    }
    ic_ltk[cs] = k;
    ic_ltr[cs] = r;
    return 0;
}

// ---- the attributes (safety.tl sf_attrs, word 22 insns and 23 cost) ----

// Whether the budget expression from token t to its "," or ")" names
// something other than a const (a parameter: a linear form).
@total fn ic_lin_names(t: u64) -> u64 {
    let d = 0;
    let i = t;
    while i < MAX_TOK fuel MAX_TOK {
        let k = sf_tk(i);
        if k == TK_EOF {
            return 0;
        }
        if d == 0 && (sf_isp(i, P_COMMA) || sf_isp(i, P_RP)) {
            return 0;
        }
        if sf_isp(i, P_LP) {
            if d >= MAX_TOK {
                return 0;
            }
            d = d + 1;
        } else if sf_isp(i, P_RP) {
            if d == 0 {
                return 0;
            }
            d = d - 1;
        } else if k == TK_IDENT {
            let n = tok_val[i];
            if n >= SYM_CAP {
                fail_at(1, 0);
            }
            if !(pc_def[n] && pc_tok[n] <= i) {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// The name token of the fn the attributes from t go before, or SF_NONE.
@total fn ic_lin_fntok(t: u64) -> u64 {
    let i = t;
    while i < MAX_TOK fuel MAX_TOK {
        if i >= MAX_TOK - 1 {
            return SF_NONE;
        }
        let k = sf_tk(i);
        if k == TK_EOF {
            return SF_NONE;
        }
        if k == TK_IDENT && sf_tv(i) == S_FN {
            return i + 1;
        }
        if sf_isp(i, P_SEMI) || sf_isp(i, P_LB) {
            return SF_NONE;
        }
        i = i + 1;
    }
    return SF_NONE;
}

// A budget after its "(": a constant expression (its value), or a linear
// form in the fn's parameters, terms in any order joined by "+", each a
// product of numbers and consts with at most one parameter (C + K * p,
// K * p + C, p * K, p): its constant, with its coefficients in a new pool
// entry (ic_lin_lp its index + 1, else 0).
fn ic_lin_parse() -> u64 {
    ic_lin_lp = 0;
    if ic_lin_names(tp) == 0 {
        return ce_value(ce_expr(1));
    }
    let ft = ic_lin_fntok(tp);
    if ft == SF_NONE {
        t0_fail(60);
    }
    let ix = ic_lpn;
    if ix >= IC_LPN {
        t0_fail(60);
    }
    let b = ix * IC_NP;
    let j = 0;
    while j < IC_NP fuel IC_NP {
        if b + j >= 32768 {
            fail_at(1, 0);
        }
        ic_lpk[b + j] = 0;
        ic_lpd[b + j] = 0;
        j = j + 1;
    }
    let c = 0;
    let terms = 0;
    while terms < 64 fuel 64 {
        terms = terms + 1;
        let m = 1;
        let name = SF_NONE;
        let fs = 0;
        while fs < 64 fuel 64 {
            fs = fs + 1;
            let k = ce_unary(T0_DEPTH256);
            if k == CE_NAME {
                if name != SF_NONE {
                    t0_fail(60);
                }
                name = ce_sym;
            } else {
                m = ce_fold(P_STAR, m, ce_v);
            }
            if eat_p(P_STAR) == 0 {
                break;
            }
        }
        // K * p / D: a fraction of a size (ic_q*)
        let dv = 1;
        if eat_p(P_SLASH) != 0 {
            let k = ce_unary(T0_DEPTH256);
            if k == CE_NAME || name == SF_NONE || ce_v == 0 || ce_v > IC_DMAX {
                t0_fail(60);
            }
            dv = ce_v;
        }
        if name == SF_NONE {
            c = ce_fold(P_PLUS, c, m);
        } else {
            let q = ic_lin_pidx(ft, name);
            if q >= IC_NP {
                t0_fail(60);
            }
            let x = b + q;
            if x >= 32768 {
                fail_at(1, 0);
            }
            // a stated form never rounds: no common denominator, no form
            if ic_lpk[x] != 0 && ic_qlcm(ic_lpd[x], dv) == 0 {
                t0_fail(60);
            }
            ic_qadd(ic_lpk[x], 0, ic_lpd[x], m, 0, dv, 0);
            if ic_qn >= IC_UNB {
                t0_fail(60);
            }
            ic_lpk[x] = ic_qn;
            ic_lpd[x] = ic_qd;
        }
        if eat_p(P_PLUS) == 0 {
            break;
        }
    }
    ic_lpn = ix + 1;
    ic_lin_lp = ix + 1;
    return c;
}

// @insns(N) or @insns(C + K * p): after "insns".
fn ic_attr_insns() -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    let v = ic_lin_parse();
    want_p(P_RP);
    if v >= IC_UNB {
        t0_fail(60);
    }
    ic_ins_p = v + 1;
    ic_ins_lp = ic_lin_lp;
    return 0;
}

// @cost(N, "reason") or @cost(C + K * p, "reason"): after "cost"; the
// reason is required.
fn ic_attr_cost() -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    let v = ic_lin_parse();
    if v >= IC_UNB {
        t0_fail(60);
    }
    if eat_p(P_COMMA) == 0 {
        t0_fail(60);
    }
    if sf_tk(tp) != TK_STR {
        t0_fail(60);
    }
    let tq = tp;
    if tq >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = tq + 1;
    want_p(P_RP);
    ic_cst_p = v + 1;
    ic_cst_lp = ic_lin_lp;
    return 0;
}

// @event("reason"): after "event"; a cold path: its calls cost 0 in their
// callers' bounds and its body is not walked for them.
fn ic_attr_event() -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    if sf_tk(tp) != TK_STR {
        t0_fail(60);
    }
    let tq = tp;
    if tq >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = tq + 1;
    want_p(P_RP);
    ic_ev_p = 1;
    return 0;
}

// Whether any is pending (they go before a fn only).
@total fn ic_pending() -> u64 {
    return ic_ins_p != 0 || ic_cst_p != 0 || ic_ev_p != 0 || ic_jit_p != 0;
}

@total fn ic_attr_reset() -> u64 {
    ic_ins_p = 0;
    ic_cst_p = 0;
    ic_ins_lp = 0;
    ic_cst_lp = 0;
    ic_ev_p = 0;
    ic_jit_p = 0;
    ic_jit_lp = 0;
    return 0;
}

// decl_fn: function name's @insns, @cost and @event (not both of the
// last two).
@total fn ic_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if ic_ev_p != 0 && ic_cst_p != 0 {
        t0_fail(60);
    }
    if ic_ins_p != 0 && ic_bud[name] == 0 {
        ic_nbud = sf_sadd(ic_nbud, 1);
    }
    if ic_cst_p != 0 && ic_cst[name] == 0 {
        ic_ncst = sf_sadd(ic_ncst, 1);
    }
    if ic_ev_p != 0 && ic_evf[name] == 0 {
        ic_nev = sf_sadd(ic_nev, 1);
    }
    ic_bud[name] = ic_ins_p;
    ic_cst[name] = ic_cst_p;
    ic_budl[name] = ic_ins_lp;
    ic_cstl[name] = ic_cst_lp;
    ic_evf[name] = ic_ev_p & 1;
    ic_jit_fn(name);
    ic_attr_reset();
    return 0;
}

// ---- @jit(N, "reason"): calls into generated code ----
//
// A call through a pointer (call2, decoded as call r/m) leaves a function
// without a bound unless the function whose code it is in (the function,
// or the innermost inlined body around it) has @jit: then each such call
// counts its form, N or C + K * p (a parameter p of that function: f's own
// stays symbolic; an inlined body's takes its call's argument as a call
// does, ic_lin_site), cycles TZ_CPI_CC each as @cost. The form is what one
// call into the generated page runs on its longest path; the program checks
// it at setup: crypto/jit_bound.tl decodes each page with x86dec.tl (the
// decoder ic_seg uses) and halts unless the page's bound is within the
// consts the forms that call it are written in.

const IC_WORD_JIT = 30;          // safety.tl sf_words: jit (after event 29)
var ic_jit: [u64; SYM_CAP];      // per function symbol: @jit N + 1
var ic_jitl: [u64; SYM_CAP];     // and its linear form's pool entry + 1
var ic_jit_p: u64;
var ic_jit_lp: u64;
var ic_njit: u64;

// @jit(N, "reason") or @jit(C + K * p, "reason"): after "jit"; the reason
// is required.
fn ic_attr_jit() -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    let v = ic_lin_parse();
    if v >= IC_UNB {
        t0_fail(60);
    }
    if eat_p(P_COMMA) == 0 {
        t0_fail(60);
    }
    if sf_tk(tp) != TK_STR {
        t0_fail(60);
    }
    let tq = tp;
    if tq >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = tq + 1;
    want_p(P_RP);
    ic_jit_p = v + 1;
    ic_jit_lp = ic_lin_lp;
    return 0;
}

// decl_fn: function name's @jit. Not with @cost or @event (their bodies,
// calls among them, are never walked).
@total fn ic_jit_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if ic_jit_p != 0 && (ic_cst_p != 0 || ic_ev_p != 0) {
        t0_fail(60);
    }
    if ic_jit_p != 0 && ic_jit[name] == 0 {
        ic_njit = sf_sadd(ic_njit, 1);
    }
    ic_jit[name] = ic_jit_p;
    ic_jitl[name] = ic_jit_lp;
    return 0;
}

// The calls through a pointer in the code ic_seg just decoded (ic_sxn of
// them) in function index f's walk, construct d, inl inlined bodies open:
// each adds the @jit form of the function whose code it is in, into the
// numeric and the linear sums. Sets ic_cok (and ic_cwhy, ic_cwa, ic_cwb,
// ic_cwt) as a call does: IC_WCALL2 naming that function when it has no
// @jit, IC_WARG when a size in its form has no proven bound. Returns the
// instructions added (0 when none or no bound).
fn ic_jit_add(f: u64, d: u64, s: u64, inl: u64) -> u64 {
    ic_cok = 1;
    if ic_sxn == 0 {
        return 0;
    }
    if d >= IC_D || f >= MAX_FN {
        fail_at(1, 0);
    }
    let o = s;
    let at = SF_NONE;
    if inl > 0 && inl <= IC_D {
        o = ic_isym[inl - 1];
        at = ic_iat[inl - 1];
    }
    if o >= SYM_CAP {
        fail_at(1, 0);
    }
    let j = ic_jit[o];
    if j == 0 {
        ic_cok = 0;
        ic_cwhy = IC_WCALL2;
        ic_cwa = o;
        ic_cwb = SF_NONE;
        ic_cwt = SF_NONE;
        return 0;
    }
    let n = ic_sxn;
    let v = j - 1;               // numeric: the form at its sizes' bounds
    let l0 = j - 1;              // linear: its constant and substituted sizes
    let known = 1;
    let lok = 1;
    let wj = 0;
    let lp = ic_jitl[o];
    if lp != 0 && lp <= IC_LPN {
        let b = (lp - 1) * IC_NP;
        let q = 0;
        while q < IC_NP fuel IC_NP {
            let x = b + q;
            if x >= 32768 {
                fail_at(1, 0);
            }
            let k = ic_lpk[x];
            let kd = ic_lpd[x];
            if k != 0 {
                if inl == 0 {
                    // f's own parameter: symbolic
                    ic_lin_coq(d, q, sf_smul(n, k), sf_smul(sf_smul(n, k), TZ_CPI_CC), kd);
                    if known {
                        wj = q;
                    }
                    known = 0;
                } else {
                    let t = ic_lin_arg(at, q);
                    ic_rh = SF_INF;
                    ic_rq = SF_NONE;
                    if t < MAX_TOK {
                        ic_arg_res(f, t, inl - 1);
                    }
                    let h = ic_rh;
                    let qf = ic_rq;
                    let qm = ic_rm;
                    let qa = ic_ra;
                    if h < SF_INF {
                        v = sf_sadd(v, ic_qup(k, kd, h));
                    } else {
                        if known {
                            wj = q;
                        }
                        known = 0;
                    }
                    if qf < IC_NP {
                        let nk = sf_smul(sf_smul(n, k), qm);
                        ic_lin_coq(d, qf, nk, sf_smul(nk, TZ_CPI_CC), kd);
                        l0 = sf_sadd(l0, ic_qup(k, kd, qa));
                    } else if h < SF_INF {
                        l0 = sf_sadd(l0, ic_qup(k, kd, h));
                    } else {
                        lok = 0;
                    }
                }
            }
            q = q + 1;
        }
    }
    if lok {
        ic_lin_add(d, sf_smul(n, l0), sf_smul(sf_smul(n, l0), TZ_CPI_CC));
    } else {
        ic_lbad = 1;
    }
    if known {
        let w = sf_smul(n, v);
        ic_note(o * 2, sf_smul(w, ic_sprod[d]));
        ic_add(d, w, sf_smul(w, TZ_CPI_CC));
        return w;
    }
    ic_add(d, SF_INF, SF_INF);
    ic_cok = 0;
    ic_cwhy = IC_WARG;
    ic_cwa = o;
    ic_cwt = at;
    ic_cwb = SF_NONE;
    let h1 = ic_fi[o];
    if h1 != 0 && h1 <= MAX_FN {
        ic_cwb = ic_lin_pname(ic_lin_ft(h1 - 1), wj);
    }
    return 0;
}

// ---- decoding the emitted code ----

// The shared decoder's block (x86dec.tl) and its bytes: the code gen.tl
// emitted.
var ic_xd: [u8; XD_SZ];
@total @span(s, XD_SZ) fn xd_byte(s: u64, q: u64) -> u64 {
    if q >= ASM_CAP {
        return 0;
    }
    return asm_code[q];
}

// ---- the wide memory forms' own prices ----
// VEX.L of the VEX instruction in the decoder's block (xd_dec decoded it
// last): 1 for 256 bits (ymm), 0 for 128 (xmm). Legacy prefixes before
// the VEX prefix are skipped as xd_dec skips them.
@total fn ic_vl() -> u64 {
    let xs = bufaddr(ic_xd);
    let i = 0;
    while i < 14 && xd_prefix(xd_at(xs, i)) fuel 14 {
        i = i + 1;
    }
    let b = xd_at(xs, i);
    if b == 0xc5 {
        return (xd_at(xs, i + 1) >> 2) & 1;
    }
    if b == 0xc4 {
        return (xd_at(xs, i + 2) >> 2) & 1;
    }
    return 0;
}

// The form (TZ_F_*, tl0c/target_zen4.tl) of the VEX instruction in the
// decoder's block, one of those gen.tl's wide memory forms emit (t0_vop,
// t0_vtest): vmovdqu loads (f3 0f 6f) and stores (f3 0f 7f), vpxor (66 0f
// ef), vpor (66 0f eb), vpcmpeqb (66 0f 74), vpmovmskb (66 0f d7) and
// vptest (66 0f38 17), ymm or xmm by VEX.L; TZ_NF for any other.
@total fn ic_vform() -> u64 {
    let xs = bufaddr(ic_xd);
    if xd_get(xs, XD_W_K) != TZ_K_VEC || xd_get(xs, XD_W_VEX) != 1 {
        return TZ_NF;
    }
    let map = xd_get(xs, XD_W_MAP);
    let op = xd_get(xs, XD_W_OP);
    let pp = xd_get(xs, XD_W_PP);
    let mem = xd_get(xs, XD_W_MEM);
    // the xmm form of each is its ymm form's id + x
    let x = 0;
    if ic_vl() == 0 {
        x = TZ_F_XLOAD - TZ_F_VLOAD;
    }
    if map == 1 && pp == 2 && mem {
        if op == 0x6f {
            return TZ_F_VLOAD + x;
        }
        if op == 0x7f {
            return TZ_F_VSTORE + x;
        }
        return TZ_NF;
    }
    if map == 1 && pp == 1 {
        if op == 0xef {
            return TZ_F_VPXOR + x;
        }
        if op == 0xeb {
            return TZ_F_VPOR + x;
        }
        if op == 0x74 {
            return TZ_F_VPCMPEQB + x;
        }
        if op == 0xd7 && mem == 0 {
            return TZ_F_VPMOVMSKB + x;
        }
        return TZ_NF;
    }
    if map == 2 && pp == 1 && op == 0x17 {
        return TZ_F_VPTEST + x;
    }
    return TZ_NF;
}

// The issue cost (hundredths of a cycle) of the instruction in the
// decoder's block, of class k: a wide form's own (tz_f_cost; one that
// reads a memory source, as vpxor v0, v0, [b], adds its load's, as
// TZ_C_LDOP is a load's and an ALU op's), a serializing form's, pause's or
// movnti's (tz_kcost), else its class's (tz_cost).
@total fn ic_icost(k: u64) -> u64 {
    if tz_kform(bufaddr(ic_xd), k) != k {
        return tz_kcost(bufaddr(ic_xd), k);
    }
    if k != TZ_K_VEC {
        return tz_cost(k);
    }
    let f = ic_vform();
    if f >= TZ_NF {
        return tz_cost(k);
    }
    let c = tz_f_cost(f);
    let xs = bufaddr(ic_xd);
    if xd_get(xs, XD_W_MEM) && f != TZ_F_VLOAD && f != TZ_F_XLOAD && f != TZ_F_VSTORE && f != TZ_F_XSTORE {
        if f >= TZ_F_XLOAD {
            c = c + tz_f_cost(TZ_F_XLOAD);
        } else {
            c = c + tz_f_cost(TZ_F_VLOAD);
        }
    }
    return c;
}

// 1 when the l-byte instruction at code position p is a NOP gen.tl's
// t0_pad emits for code layout (90, or 0f 1f /0, after up to three 66
// prefixes): layout, not work, so it counts nothing, and a function's bound
// is the same under every layout (TL_ALIGN_FN, TL_ALIGN_LOOP, TL_TEXT_PAD)
// as under the default, which pads nothing. gen emits these bytes for
// nothing else.
@total fn ic_padnop(p: u64, l: u64) -> u64 {
    if l == 0 || l > TZ_NOP_MAX || p > ASM_CAP - 16 {
        return 0;
    }
    let i = 0;
    while i < 3 && i + 1 < l fuel 3 {
        if asm_code[p + i] != 0x66 {
            break;
        }
        i = i + 1;
    }
    if i >= l {
        return 0;
    }
    if l - i == 1 {
        return asm_code[p + i] == 0x90;
    }
    if l - i < 3 {
        return 0;
    }
    return asm_code[p + i] == 0x0f && asm_code[p + i + 1] == 0x1f;
}

// Instructions in code [a, b): their count in ic_sn, their issue cost in
// ic_sc (hundredths of a cycle); ic_sx when one calls through a pointer.
var ic_sn: u64;
var ic_sc: u64;
var ic_sx: u64;
var ic_sxn: u64;                 // the calls through a pointer among them
@total fn ic_seg(a: u64, b: u64) -> u64 {
    ic_sn = 0;
    ic_sc = 0;
    ic_sxn = 0;
    if b > ASM_CAP || a >= b {
        return 0;
    }
    let xs = bufaddr(ic_xd);
    xd_set(xs, XD_W_LIM, b);
    let p = a;
    let n = 0;
    let c = 0;
    let it = 0;
    while it < ASM_CAP && p < b fuel ASM_CAP {
        it = it + 1;
        let l = xd_dec(xs, p);
        if l == 0 || l > 64 {
            l = 1;
        }
        let k = xd_get(xs, XD_W_K);
        if ic_padnop(p, l) == 0 {
            n = sf_sadd(n, 1);
            c = sf_sadd(c, ic_icost(k));
        }
        if k == TZ_K_ICALL {
            ic_sx = 1;
            ic_sxn = sf_sadd(ic_sxn, 1);
        }
        p = p + l;
    }
    if ic_rmode == 2 {
        // a cycle's fan-out walk counts calls around it only
        n = 0;
        c = 0;
    }
    ic_sn = n;
    ic_sc = c;
    return 0;
}

// The events of function f against its code: each at or after the one
// before it, inside the function's code [fp0, fp1], and at an instruction
// boundary of that code decoded from fp0 (xd_dec), as is fp1. gen.tl keeps
// them so (t0_rewind moves an event its peephole drops code under back to
// where the code now ends); were one off, the bound would decode bytes out
// of step with the instructions that run, so it is internal error 138 at
// the function's line, never a bound. 1 when one is off, else 0.
@total fn ic_align(f: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    let e0 = ic_f0[f];
    let e1 = ic_f1[f];
    if ic_full || e0 == 0 || e1 > IC_CAP {
        return 0;
    }
    let p0 = ic_fp0[f];
    let p1 = ic_fp1[f];
    if p1 > ASM_CAP || p0 > p1 {
        return 1;
    }
    let xs = bufaddr(ic_xd);
    xd_set(xs, XD_W_LIM, p1);
    let q = p0;
    let lp = p0;
    let e = e0 - 1;
    let it = 0;
    while e <= e1 && it < IC_CAP fuel IC_CAP {
        it = it + 1;
        let p = p1;
        if e < e1 {
            p = ic_ep[e];
        }
        if p < lp || p > p1 {
            return 1;
        }
        let j = 0;
        while q < p && j < ASM_CAP fuel ASM_CAP {
            j = j + 1;
            let l = xd_dec(xs, q);
            if l == 0 || l > 64 {
                l = 1;
            }
            q = q + l;
        }
        if q != p {
            return 1;
        }
        lp = p;
        e = e + 1;
    }
    return 0;
}

// ---- bounds ----

var ic_fi: [u64; SYM_CAP];       // function symbol -> its index + 1
var ic_nrv: [u8; MAX_FN];        // the function never returns (ic_nr_fix)
// The walk's self-check (tlc build0 insnsck): the largest cost a reached
// call added (ic_cmx, its callee symbol + 1 in ic_cms) and whether a call
// that never returns cut a path (ic_chalt); per function, a callee whose
// cost is above the function's own bound (ic_mono: symbol + 1, its cost in
// ic_monov) and whether a path was cut (ic_mhalt).
var ic_cmx: u64;
var ic_cms: u64;
var ic_chalt: u64;
var ic_mono: [u64; MAX_FN];
var ic_monov: [u64; MAX_FN];
var ic_mhalt: [u8; MAX_FN];
var ic_st: [u8; MAX_FN];         // 0 not reached, 1 open, 2 bound known
var ic_ins: [u64; MAX_FN];       // bound (SF_INF: none)
var ic_cyc: [u64; MAX_FN];       // cycle estimate, hundredths
var ic_why: [u8; MAX_FN];        // IC_W*: why there is none
var ic_wa: [u64; MAX_FN];        // the function (symbol) or loop token the why names
var ic_cur: [u64; MAX_FN];       // next event the walk scans
var ic_stk: [u64; MAX_FN];
var ic_prepd: u64;
// One function's walk: per open if/loop its kind, sums, max of finished
// arms, multiplier and the product of the multipliers around it.
var ic_sk: [u8; IC_D];
var ic_sv: [u64; IC_D];
var ic_sc2: [u64; IC_D];
var ic_sm: [u64; IC_D];
var ic_smc: [u64; IC_D];
var ic_smul: [u64; IC_D];
var ic_sprod: [u64; IC_D];
var ic_stok: [u64; IC_D];
// Paths that leave a construct before its end (ic_xput): bits 1 a return,
// 2 a break, 4 a continue (ic_sfl), each kind's longest such path from
// the construct's start (ic_srx / ic_sbx / ic_scx, cycles beside); ic_sdead:
// its current point is past an exit (nothing falls through to it); ic_slive:
// an if has an arm that falls through; ic_stc: a loop's condition at its
// head (a continue runs it); ic_shd: the sum at a loop head just seen.
var ic_sdead: [u8; IC_D];
var ic_sfl: [u8; IC_D];
var ic_slive: [u8; IC_D];
var ic_srx: [u64; IC_D];
var ic_srxc: [u64; IC_D];
var ic_sbx: [u64; IC_D];
var ic_sbxc: [u64; IC_D];
var ic_scx: [u64; IC_D];
var ic_scxc: [u64; IC_D];
var ic_stc: [u64; IC_D];
var ic_stcc: [u64; IC_D];
var ic_shf: [u8; IC_D];
var ic_shd: [u64; IC_D];
var ic_shdc: [u64; IC_D];
// A report's contributors: key (callee symbol x 2, or loop token x 2 + 1)
// and instructions.
var ic_tk: [u64; IC_TOP];
var ic_tv: [u64; IC_TOP];
var ic_tn: u64;
var ic_track: u64;
// Linear forms (ic_lin_*). Per function index: whether its bound is a
// linear form with a size in it, its constant and coefficients
// (instructions, and cycles in hundredths), the size (callee parameter)
// and call token an IC_WARG names.
var ic_lok: [u8; MAX_FN];
var ic_l0: [u64; MAX_FN];
var ic_lc0: [u64; MAX_FN];
var ic_lk: [u64; 524288];        // MAX_FN * IC_NP
var ic_lck: [u64; 524288];
var ic_ld: [u64; 524288];        // their denominators (ic_q*)
var ic_wb: [u64; MAX_FN];
var ic_wt: [u64; MAX_FN];
// One function's walk: per open construct the linear sums (constant and
// IC_NP coefficients), the max of finished arms, and a loop's symbolic
// trip bound (position + 1, constant).
var ic_sl0: [u64; IC_D];
var ic_slc0: [u64; IC_D];
var ic_slm0: [u64; IC_D];
var ic_slmc0: [u64; IC_D];
var ic_slk: [u64; 32768];        // IC_D * IC_NP
var ic_slck: [u64; 32768];
var ic_slmk: [u64; 32768];
var ic_slmck: [u64; 32768];
var ic_sld: [u64; 32768];        // the denominators of ic_slk / ic_slck
var ic_slmd: [u64; 32768];       // and of ic_slmk / ic_slmck
var ic_slp: [u64; IC_D];
var ic_slpc: [u64; IC_D];        // the bound (p + r) / K: r
var ic_slpk: [u64; IC_D];        // and K
var ic_lbad: u64;                // the walk's linear form has none
// A callee's form (ic_lin_form): constant and coefficients.
var ic_tf0: [u64; 2];
var ic_tfk: [u64; 16];           // IC_NP instructions, then IC_NP cycles
var ic_tfd: [u64; 8];            // IC_NP denominators
var ic_ta: [u64; 16];
var ic_tad: [u64; 8];
// per callee position (ic_lin_site): the caller's size its argument is at
// most M p + A of (SF_NONE: none), M, A, and its bound (SF_INF: none)
var ic_txq: [u64; 8];
var ic_txm: [u64; 8];
var ic_txa: [u64; 8];
var ic_txh: [u64; 8];
var ic_cwb: u64;
var ic_cwt: u64;
// The open inlined bodies of one walk: each one's callee and first
// argument token.
var ic_isym: [u64; IC_D];
var ic_iat: [u64; IC_D];
// Whole trips (ic_ss*): beside each rounded linear form, an exact one
//     X + R_0 * p_0 + ... + sum of B * floor((p_j + r) / K)
// with whole coefficients R and up to IC_NT loops' terms: a loop of body B
// (cycles Bc) whose trips are (p_j + r) / K with K > 1 (K = 1 is B p_j +
// B r: whole). An instance at p_j <= h counts B floor((h + r) / K), the
// loop's whole trips, where the rounded form counts ceil(B h / K) +
// ceil(B r / K) (135 / 136 of a block's body at 135 bytes). Sums add
// (terms of one position and step add their bodies at the larger rest),
// an if's arms take each part's larger, a loop of numeric bound m
// multiplies, and a call substitutes its arguments (a term on the
// caller's p + A has rest r + A). What does not fit (a fraction, a term
// past IC_NT, a term on M p + A with M > 1) is rounded up to whole
// coefficients: B floor((p + r) / K) <= ceil(B / K) p + ceil(B r / K).
// Both forms bound the code: an instance takes the smaller. Per construct,
// per the max of an if's finished arms (ic_sm*) and per function index
// (ic_l*).
const IC_NT = 4;
var ic_stn: [u8; IC_D];
var ic_stt: [u64; 81920];        // IC_D * IC_NT * 5: j, B, Bc, K, r
var ic_sx0: [u64; IC_D];
var ic_sxc0: [u64; IC_D];
var ic_sxk: [u64; 32768];        // IC_D * IC_NP: R, and its cycles
var ic_sxck: [u64; 32768];
var ic_smtn: [u8; IC_D];
var ic_smt: [u64; 81920];
var ic_smx0: [u64; IC_D];
var ic_smxc0: [u64; IC_D];
var ic_smxk: [u64; 32768];
var ic_smxck: [u64; 32768];
var ic_ltn: [u8; MAX_FN];
var ic_ltt: [u64; 1310720];      // MAX_FN * IC_NT * 5
var ic_lx0: [u64; MAX_FN];
var ic_lxc0: [u64; MAX_FN];
var ic_lxk: [u64; 524288];       // MAX_FN * IC_NP
var ic_lxck: [u64; 524288];
// A callee's exact form (ic_lin_form): X (and cycles), R (IC_NP, then
// IC_NP cycles), its terms.
var ic_tfx: [u64; 2];
var ic_tfr: [u64; 16];
var ic_tfn: u64;
var ic_tft: [u64; 20];
// 1 while a caller of ic_lin_add / ic_lin_coq keeps the exact form itself.
var ic_ssoff: u64;

// Adds whole (n, c) to construct d's coefficient R of position q.
@total fn ic_ss_r(d: u64, q: u64, n: u64, c: u64) -> u64 {
    if d >= IC_D || q >= IC_NP {
        fail_at(1, 0);
    }
    let x = d * IC_NP + q;
    if x >= 32768 {
        fail_at(1, 0);
    }
    ic_sxk[x] = sf_sadd(ic_sxk[x], n);
    ic_sxck[x] = sf_sadd(ic_sxck[x], c);
    return 0;
}

// Adds (n, c) to construct d's constant X.
@total fn ic_ss_x(d: u64, n: u64, c: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    ic_sx0[d] = sf_sadd(ic_sx0[d], n);
    ic_sxc0[d] = sf_sadd(ic_sxc0[d], c);
    return 0;
}

// Adds (n, c) / e on position q to construct d's exact form, rounded up to
// a whole coefficient.
@total fn ic_ss_co(d: u64, q: u64, n: u64, c: u64, e: u64) -> u64 {
    if n == 0 && c == 0 {
        return 0;
    }
    return ic_ss_r(d, q, ic_cdiv(n, e), ic_cdiv(c, e));
}

// A term B floor((p_j + r) / k) into construct d's whole part (rounded up:
// ceil(B / k) p_j + ceil(B r / k)).
@total fn ic_ss_fold(d: u64, j: u64, b: u64, bc: u64, k: u64, r: u64) -> u64 {
    ic_ss_r(d, j, ic_cdiv(b, k), ic_cdiv(bc, k));
    return ic_ss_x(d, ic_qup(b, k, r), ic_qup(bc, k, r));
}

// Term i of construct d (in ic_stt) at field f (0 j, 1 B, 2 Bc, 3 K, 4 r).
@total fn ic_ss_ti(d: u64, i: u64, f: u64) -> u64 {
    if d >= IC_D || i >= IC_NT || f >= 5 {
        fail_at(1, 0);
    }
    let x = (d * IC_NT + i) * 5 + f;
    if x >= 81920 {
        fail_at(1, 0);
    }
    return x;
}

// Adds the term B floor((p_j + r) / k) to construct d's exact form (am 0),
// or takes the larger of it and d's (am 1: an if's arms, ic_sm*).
@total fn ic_ss_put(d: u64, j: u64, b: u64, bc: u64, k: u64, r: u64, am: u64) -> u64 {
    if d >= IC_D || j >= IC_NP {
        fail_at(1, 0);
    }
    if b == 0 && bc == 0 {
        return 0;
    }
    let kk = ic_dn(k);
    if kk == 1 || b >= SF_INF || bc >= SF_INF || r >= SF_INF {
        // whole (or past 2^62: saturates there)
        if am {
            ic_smx0[d] = sf_sadd(ic_smx0[d], sf_smul(b, r));
            ic_smxc0[d] = sf_sadd(ic_smxc0[d], sf_smul(bc, r));
            let y = d * IC_NP + j;
            if y >= 32768 {
                fail_at(1, 0);
            }
            ic_smxk[y] = sf_sadd(ic_smxk[y], b);
            ic_smxck[y] = sf_sadd(ic_smxck[y], bc);
            return 0;
        }
        ic_ss_r(d, j, b, bc);
        return ic_ss_x(d, sf_smul(b, r), sf_smul(bc, r));
    }
    let n = ic_stn[d];
    if am {
        n = ic_smtn[d];
    }
    let i = 0;
    while i < n && i < IC_NT fuel IC_NT {
        let x = ic_ss_ti(d, i, 0);
        if x >= 81915 {
            fail_at(1, 0);
        }
        if am {
            if ic_smt[x] == j && ic_smt[x + 3] == kk {
                // one position and step: the larger body and rest
                ic_smt[x + 1] = sf_max(ic_smt[x + 1], b);
                ic_smt[x + 2] = sf_max(ic_smt[x + 2], bc);
                ic_smt[x + 4] = sf_max(ic_smt[x + 4], r);
                return 0;
            }
        } else if ic_stt[x] == j && ic_stt[x + 3] == kk {
            // B1 f(r1) + B2 f(r2) <= (B1 + B2) f(max r)
            ic_stt[x + 1] = sf_sadd(ic_stt[x + 1], b);
            ic_stt[x + 2] = sf_sadd(ic_stt[x + 2], bc);
            ic_stt[x + 4] = sf_max(ic_stt[x + 4], r);
            return 0;
        }
        i = i + 1;
    }
    if n >= IC_NT {
        if am {
            let y = d * IC_NP + j;
            if y >= 32768 {
                fail_at(1, 0);
            }
            ic_smxk[y] = sf_sadd(ic_smxk[y], ic_cdiv(b, kk));
            ic_smxck[y] = sf_sadd(ic_smxck[y], ic_cdiv(bc, kk));
            ic_smx0[d] = sf_sadd(ic_smx0[d], ic_qup(b, kk, r));
            ic_smxc0[d] = sf_sadd(ic_smxc0[d], ic_qup(bc, kk, r));
            return 0;
        }
        return ic_ss_fold(d, j, b, bc, kk, r);
    }
    let x = ic_ss_ti(d, n, 0);
    if x >= 81915 {
        fail_at(1, 0);
    }
    if am {
        ic_smt[x] = j;
        ic_smt[x + 1] = b;
        ic_smt[x + 2] = bc;
        ic_smt[x + 3] = kk;
        ic_smt[x + 4] = r;
        ic_smtn[d] = (n + 1) & 255;
    } else {
        ic_stt[x] = j;
        ic_stt[x + 1] = b;
        ic_stt[x + 2] = bc;
        ic_stt[x + 3] = kk;
        ic_stt[x + 4] = r;
        ic_stn[d] = (n + 1) & 255;
    }
    return 0;
}

// Construct d's exact form (am 0; am 1: the max of an if's arms) added to
// construct o's, times m.
@total fn ic_ss_addto(o: u64, d: u64, am: u64, m: u64) -> u64 {
    if o >= IC_D || d >= IC_D {
        fail_at(1, 0);
    }
    let x0 = ic_sx0[d];
    let xc0 = ic_sxc0[d];
    let n = ic_stn[d];
    if am {
        x0 = ic_smx0[d];
        xc0 = ic_smxc0[d];
        n = ic_smtn[d];
    }
    ic_ss_x(o, sf_smul(x0, m), sf_smul(xc0, m));
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = d * IC_NP + j;
        if x >= 32768 {
            fail_at(1, 0);
        }
        if am {
            ic_ss_r(o, j, sf_smul(ic_smxk[x], m), sf_smul(ic_smxck[x], m));
        } else {
            ic_ss_r(o, j, sf_smul(ic_sxk[x], m), sf_smul(ic_sxck[x], m));
        }
        j = j + 1;
    }
    let i = 0;
    while i < n && i < IC_NT fuel IC_NT {
        let x = ic_ss_ti(d, i, 0);
        if x >= 81915 {
            fail_at(1, 0);
        }
        if am {
            ic_ss_put(o, ic_smt[x], sf_smul(ic_smt[x + 1], m), sf_smul(ic_smt[x + 2], m), ic_smt[x + 3], ic_smt[x + 4], 0);
        } else {
            ic_ss_put(o, ic_stt[x], sf_smul(ic_stt[x + 1], m), sf_smul(ic_stt[x + 2], m), ic_stt[x + 3], ic_stt[x + 4], 0);
        }
        i = i + 1;
    }
    return 0;
}

// B floor((h + r) / k): a term's whole trips at p <= h.
@total fn ic_ss_at(b: u64, h: u64, r: u64, k: u64) -> u64 {
    if b == 0 {
        return 0;
    }
    return sf_smul(b, ic_qtrip(h, r, k));
}

// Clears construct d's linear sums and arms.
@total fn ic_lin_clr(d: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    ic_sl0[d] = 0;
    ic_slc0[d] = 0;
    ic_slm0[d] = 0;
    ic_slmc0[d] = 0;
    ic_slp[d] = 0;
    ic_slpc[d] = 0;
    ic_slpk[d] = 0;
    ic_stn[d] = 0;
    ic_sx0[d] = 0;
    ic_sxc0[d] = 0;
    ic_smtn[d] = 0;
    ic_smx0[d] = 0;
    ic_smxc0[d] = 0;
    let b = d * IC_NP;
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = b + j;
        if x >= 32768 {
            fail_at(1, 0);
        }
        ic_sxk[x] = 0;
        ic_sxck[x] = 0;
        ic_smxk[x] = 0;
        ic_smxck[x] = 0;
        ic_slk[x] = 0;
        ic_slck[x] = 0;
        ic_slmk[x] = 0;
        ic_slmck[x] = 0;
        ic_sld[x] = 0;
        ic_slmd[x] = 0;
        j = j + 1;
    }
    return 0;
}

// Adds a constant (n instructions, c cycles) to construct d's linear sums.
@total fn ic_lin_add(d: u64, n: u64, c: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    ic_sl0[d] = sf_sadd(ic_sl0[d], n);
    ic_slc0[d] = sf_sadd(ic_slc0[d], c);
    if ic_ssoff == 0 {
        ic_ss_x(d, n, c);
    }
    return 0;
}

// Adds n and c to construct d's coefficient of position q.
@total fn ic_lin_co(d: u64, q: u64, n: u64, c: u64) -> u64 {
    return ic_lin_coq(d, q, n, c, 1);
}

// Adds (n, c) / e to construct d's coefficient of position q.
@total fn ic_lin_coq(d: u64, q: u64, n: u64, c: u64, e: u64) -> u64 {
    if d >= IC_D || q >= IC_NP {
        fail_at(1, 0);
    }
    let x = d * IC_NP + q;
    if x >= 32768 {
        fail_at(1, 0);
    }
    if ic_ssoff == 0 {
        ic_ss_co(d, q, n, c, e);
    }
    ic_qadd(ic_slk[x], ic_slck[x], ic_sld[x], n, c, e, 0);
    ic_slk[x] = ic_qn;
    ic_slck[x] = ic_qc;
    ic_sld[x] = ic_qd;
    return 0;
}

// Whether construct d's sums name a size.
@total fn ic_lin_any(d: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    let b = d * IC_NP;
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = b + j;
        if x >= 32768 {
            fail_at(1, 0);
        }
        if ic_slk[x] != 0 || ic_slck[x] != 0 {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// Arm d into its if q = d - 1: the coefficient-wise larger (sizes are >= 0,
// so it bounds both arms).
@total fn ic_lin_arm(d: u64) -> u64 {
    if d >= IC_D || d == 0 {
        fail_at(1, 0);
    }
    let q = d - 1;
    ic_slm0[q] = sf_max(ic_slm0[q], ic_sl0[d]);
    ic_slmc0[q] = sf_max(ic_slmc0[q], ic_slc0[d]);
    // the exact form: each part's larger (a term only one arm has is the
    // larger of it and nothing)
    ic_smx0[q] = sf_max(ic_smx0[q], ic_sx0[d]);
    ic_smxc0[q] = sf_max(ic_smxc0[q], ic_sxc0[d]);
    let i = 0;
    let n = ic_stn[d];
    while i < n && i < IC_NT fuel IC_NT {
        let x = ic_ss_ti(d, i, 0);
        if x >= 81915 {
            fail_at(1, 0);
        }
        ic_ss_put(q, ic_stt[x], ic_stt[x + 1], ic_stt[x + 2], ic_stt[x + 3], ic_stt[x + 4], 1);
        i = i + 1;
    }
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = d * IC_NP + j;
        let y = q * IC_NP + j;
        if x >= 32768 || y >= 32768 {
            fail_at(1, 0);
        }
        ic_smxk[y] = sf_max(ic_smxk[y], ic_sxk[x]);
        ic_smxck[y] = sf_max(ic_smxck[y], ic_sxck[x]);
        ic_qadd(ic_slmk[y], ic_slmck[y], ic_slmd[y], ic_slk[x], ic_slck[x], ic_sld[x], 1);
        ic_slmk[y] = ic_qn;
        ic_slmck[y] = ic_qc;
        ic_slmd[y] = ic_qd;
        j = j + 1;
    }
    return 0;
}

// If q's arms' max into q - 1.
@total fn ic_lin_fi(q: u64) -> u64 {
    if q >= IC_D || q == 0 {
        fail_at(1, 0);
    }
    let o = q - 1;
    ic_ssoff = 1;
    ic_lin_add(o, ic_slm0[q], ic_slmc0[q]);
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let y = q * IC_NP + j;
        if y >= 32768 {
            fail_at(1, 0);
        }
        ic_lin_coq(o, j, ic_slmk[y], ic_slmck[y], ic_slmd[y]);
        j = j + 1;
    }
    ic_ssoff = 0;
    return ic_ss_addto(o, q, 1, 1);
}

// An inlined body d into d - 1: its sums added (the linear form keeps
// every path, exits included).
@total fn ic_lin_inl(d: u64) -> u64 {
    if d >= IC_D || d == 0 {
        fail_at(1, 0);
    }
    let o = d - 1;
    ic_ssoff = 1;
    ic_lin_add(o, ic_sl0[d], ic_slc0[d]);
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = d * IC_NP + j;
        if x >= 32768 {
            fail_at(1, 0);
        }
        ic_lin_coq(o, j, ic_slk[x], ic_slck[x], ic_sld[x]);
        j = j + 1;
    }
    ic_ssoff = 0;
    return ic_ss_addto(o, d, 0, 1);
}

// Loop d into d - 1: its body times its trip bound. A symbolic bound
// (p + r) / K over a body B without a size adds ceil(B r / K) and B / K to
// p's coefficient (B (p + r) / K); else the numeric bound m multiplies it
// all; else none (ic_lbad).
@total fn ic_lin_pool(d: u64) -> u64 {
    if d >= IC_D || d == 0 {
        fail_at(1, 0);
    }
    let o = d - 1;
    let sp = ic_slp[d];
    let m = ic_smul[d];
    if sp != 0 && sp <= IC_NP && ic_lin_any(d) == 0 {
        let c = ic_slpc[d];
        let k = ic_dn(ic_slpk[d]);
        ic_ssoff = 1;
        ic_lin_add(o, ic_qup(ic_sl0[d], k, c), ic_qup(ic_slc0[d], k, c));
        ic_lin_coq(o, sp - 1, ic_sl0[d], ic_slc0[d], k);
        ic_ssoff = 0;
        // exact: the term B floor((p + r) / K), B the body's exact
        // constant when its exact form has no size (else its rounded one)
        let b = ic_sx0[d];
        let bc = ic_sxc0[d];
        if ic_stn[d] != 0 || ic_ss_any(d) {
            b = ic_sl0[d];
            bc = ic_slc0[d];
        }
        ic_ss_put(o, sp - 1, b, bc, k, c, 0);
        return 0;
    }
    if m >= SF_INF {
        ic_lbad = 1;
        return 0;
    }
    ic_ssoff = 1;
    ic_lin_add(o, sf_smul(ic_sl0[d], m), sf_smul(ic_slc0[d], m));
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = d * IC_NP + j;
        if x >= 32768 {
            fail_at(1, 0);
        }
        ic_lin_coq(o, j, sf_smul(ic_slk[x], m), sf_smul(ic_slck[x], m), ic_sld[x]);
        j = j + 1;
    }
    ic_ssoff = 0;
    return ic_ss_addto(o, d, 0, m);
}

// Whether construct d's exact form has a whole coefficient.
@total fn ic_ss_any(d: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = d * IC_NP + j;
        if x >= 32768 {
            fail_at(1, 0);
        }
        if ic_sxk[x] != 0 || ic_sxck[x] != 0 {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// Function symbol s's linear form into ic_tf0 / ic_tfk (a stated @cost
// form, or a computed bound with a size in it): 1, else 0.
@total fn ic_lin_form(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let lp = ic_cstl[s];
    let cv = ic_cst[s];
    if cv != 0 {
        if lp == 0 || lp > IC_LPN {
            return 0;
        }
        let v = cv - 1;
        ic_tf0[0] = v;
        ic_tf0[1] = sf_smul(v, TZ_CPI_CC);
        // a stated form's exact one: its coefficients rounded up to whole
        ic_tfx[0] = ic_tf0[0];
        ic_tfx[1] = ic_tf0[1];
        ic_tfn = 0;
        let b = (lp - 1) * IC_NP;
        let j = 0;
        while j < IC_NP fuel IC_NP {
            let x = b + j;
            if x >= 32768 {
                fail_at(1, 0);
            }
            if j + IC_NP >= 16 {
                fail_at(1, 0);
            }
            ic_tfk[j] = ic_lpk[x];
            ic_tfk[j + IC_NP] = sf_smul(ic_lpk[x], TZ_CPI_CC);
            ic_tfd[j] = ic_lpd[x];
            ic_tfr[j] = ic_cdiv(ic_tfk[j], ic_tfd[j]);
            ic_tfr[j + IC_NP] = ic_cdiv(ic_tfk[j + IC_NP], ic_tfd[j]);
            j = j + 1;
        }
        return 1;
    }
    let h1 = ic_fi[s];
    if h1 == 0 || h1 > MAX_FN {
        return 0;
    }
    let h = h1 - 1;
    if ic_st[h] != 2 || ic_lok[h] == 0 {
        return 0;
    }
    ic_tf0[0] = ic_l0[h];
    ic_tf0[1] = ic_lc0[h];
    ic_tfx[0] = ic_lx0[h];
    ic_tfx[1] = ic_lxc0[h];
    ic_tfn = ic_ltn[h];
    let i = 0;
    while i < 20 fuel 20 {
        let y = h * 20 + i;
        if y >= 1310720 {
            fail_at(1, 0);
        }
        ic_tft[i] = ic_ltt[y];
        i = i + 1;
    }
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = h * IC_NP + j;
        if x >= 524288 {
            fail_at(1, 0);
        }
        if j + IC_NP >= 16 {
            fail_at(1, 0);
        }
        ic_tfk[j] = ic_lk[x];
        ic_tfk[j + IC_NP] = ic_lck[x];
        ic_tfd[j] = ic_ld[x];
        ic_tfr[j] = ic_lxk[x];
        ic_tfr[j + IC_NP] = ic_lxck[x];
        j = j + 1;
    }
    return 1;
}

// The first token of argument j of the call whose first argument is at t,
// or SF_NONE.
@total fn ic_lin_arg(t: u64, j: u64) -> u64 {
    let i = t;
    let k = 0;
    let d = 0;
    if i >= MAX_TOK || sf_isp(i, P_RP) {
        return SF_NONE;
    }
    while i < MAX_TOK fuel MAX_TOK {
        if i >= MAX_TOK - 1 {
            return SF_NONE;
        }
        if k == j {
            return i;
        }
        if d == 0 && sf_isp(i, P_RP) {
            return SF_NONE;
        }
        if d == 0 && sf_isp(i, P_COMMA) {
            if k >= MAX_TOK {
                return SF_NONE;
            }
            k = k + 1;
            if k == j {
                return i + 1;
            }
        } else if sf_isp(i, P_LP) || sf_isp(i, P_LS) || sf_isp(i, P_LB) {
            if d >= MAX_TOK {
                return SF_NONE;
            }
            d = d + 1;
        } else if sf_isp(i, P_RP) || sf_isp(i, P_RS) || sf_isp(i, P_RB) {
            if d == 0 {
                return SF_NONE;
            }
            d = d - 1;
        }
        i = i + 1;
    }
    return SF_NONE;
}

// Whether the tokens at t are a call g(...) followed by ";" of the exit
// intrinsic or a function known (ic_nrv) never to return.
@total fn ic_nr_call(t: u64) -> u64 {
    if t >= MAX_TOK - 2 {
        return 0;
    }
    if tok_kind[t] != TK_IDENT || tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_LP {
        return 0;
    }
    let m = sf_match(t + 1);
    if m >= MAX_TOK - 1 || tok_kind[m + 1] != TK_P || tok_val[m + 1] != P_SEMI {
        return 0;
    }
    let g = tok_val[t];
    if g == S_EXIT {
        return 1;
    }
    if g >= SYM_CAP {
        return 0;
    }
    let h = ic_fi[g];
    if h == 0 || h > MAX_FN {
        return 0;
    }
    return ic_nrv[h - 1] != 0;
}

// Whether function index i never returns, given ic_nrv for its callees: a
// top-level statement of its body is exit(...);, g(...); or return g(...);
// with g never returning, and every return before that statement, at any
// depth, is return g(...); with g never returning. Every path then reaches
// a call that does not come back (the statements after it are not run). An
// if whose arms all leave is not followed: conservative.
@total fn ic_nr_scan(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let b = t0_find_lb(fl_tok[i]);
    if b >= MAX_TOK - 1 || tok_kind[b] != TK_P || tok_val[b] != P_LB {
        return 0;
    }
    let e = t0_block_end(b);
    if e > MAX_TOK || e < b + 2 {
        return 0;
    }
    let t = b + 1;
    let d = 0;
    let st = 1;
    while t + 1 < e && t < MAX_TOK fuel MAX_TOK {
        let k = tok_kind[t];
        let v = tok_val[t];
        if k == TK_IDENT && v == S_RETURN {
            if ic_nr_call(t + 1) == 0 {
                return 0;
            }
            if d == 0 {
                return 1;
            }
        } else if st != 0 && d == 0 && ic_nr_call(t) != 0 {
            return 1;
        }
        st = 0;
        if k == TK_P {
            if v == P_LB {
                if d >= MAX_TOK {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if v == P_RB {
                if d > 0 {
                    d = d - 1;
                }
                st = d == 0;
            } else if v == P_SEMI {
                st = d == 0;
            }
        }
        t = t + 1;
    }
    return 0;
}

// ic_nrv: the functions that never return, the least fixed point of
// ic_nr_scan from none (a cycle of calls proves nothing).
@total fn ic_nr_fix() -> u64 {
    let n = n_fl;
    if n > MAX_FN {
        fail_at(1, 0);
    }
    let it = 0;
    let ch = 1;
    while ch != 0 && it < 64 fuel 64 {
        it = it + 1;
        ch = 0;
        let i = 0;
        while i < n fuel MAX_FN {
            if ic_nrv[i] == 0 && ic_nr_scan(i) != 0 {
                ic_nrv[i] = 1;
                ch = 1;
            }
            i = i + 1;
        }
    }
    return 0;
}

@total fn ic_prep() -> u64 {
    if ic_prepd {
        return 0;
    }
    ic_prepd = 1;
    let n = n_fl;
    if n > MAX_FN {
        fail_at(1, 0);
    }
    let i = 0;
    while i < n fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        ic_fi[s] = i + 1;
        i = i + 1;
    }
    ic_nr_fix();
    ic_rec_prep();
    return 0;
}

// A contribution to the report being tracked.
@total fn ic_note(key: u64, v: u64) -> u64 {
    if ic_track == 0 {
        return 0;
    }
    let n = ic_tn;
    if n > IC_TOP {
        n = IC_TOP;
    }
    let j = 0;
    while j < n fuel IC_TOP {
        if ic_tk[j] == key {
            ic_tv[j] = sf_sadd(ic_tv[j], v);
            return 0;
        }
        j = j + 1;
    }
    if n < IC_TOP {
        ic_tk[n] = key;
        ic_tv[n] = v;
        ic_tn = n + 1;
    }
    return 0;
}

// Function index f's callee symbol s: its bound, cycles in ic_ccyc; 0 in
// ic_cok when it has none (ic_cwhy, ic_cwa say why).
var ic_ccyc: u64;
var ic_cok: u64;
var ic_cwhy: u64;
var ic_cwa: u64;
@total fn ic_callee(s: u64) -> u64 {
    ic_cok = 1;
    ic_ccyc = 0;
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let cs = ic_cst[s];
    if cs != 0 && ic_cstl[s] != 0 {
        // a linear @cost: only its call sites' arguments bound it
        ic_cok = 0;
        ic_cwhy = IC_WARG;
        ic_cwa = s;
        ic_cwb = SF_NONE;
        ic_cwt = SF_NONE;
        return SF_INF;
    }
    if cs != 0 {
        let v = cs - 1;
        ic_ccyc = sf_smul(v, TZ_CPI_CC);
        return v;
    }
    let h1 = ic_fi[s];
    if h1 == 0 || h1 > MAX_FN {
        ic_cok = 0;
        ic_cwhy = IC_WNONE;
        ic_cwa = s;
        return SF_INF;
    }
    let h = h1 - 1;
    if ic_st[h] != 2 {
        ic_cok = 0;
        ic_cwhy = IC_WREC;
        ic_cwa = s;
        return SF_INF;
    }
    if ic_ins[h] >= SF_INF {
        ic_cok = 0;
        ic_cwhy = ic_why[h];
        ic_cwa = ic_wa[h];
        ic_cwb = ic_wb[h];
        ic_cwt = ic_wt[h];
        return SF_INF;
    }
    ic_ccyc = ic_cyc[h];
    return ic_ins[h];
}

// Whether token t is a number or a const: a constant operand.
@total fn ic_isc(t: u64) -> u64 {
    let k = sf_tk(t);
    if k == TK_NUM {
        return 1;
    }
    return k == TK_IDENT && cn_def[sf_ts(t)] != 0;
}

// Whether token t ends an argument: its "," or ")".
@total fn ic_aend(t: u64) -> u64 {
    return sf_isp(t, P_COMMA) || sf_isp(t, P_RP);
}

// An argument (from token t to its "," or ")") in the code of inlined level
// lv of function index f's walk: 0 f's own body, else the body of the lv-th
// open inlined call (ic_isym, ic_iat). Its upper bound into ic_rh (SF_INF:
// none) and, when it is at most M * p + A for a parameter p of f that keeps
// its value (ic_lin_fixed), p's position in ic_rq (else SF_NONE), M in ic_rm
// and A in ic_ra. A parameter of an inlined function that keeps its value
// is the argument its call passed, read in the level around it, so a
// constant or a proven bound at an outer site reaches the calls and loops
// an inlined body makes with it, level by level: the argument p, p + c,
// c + p, p * c or c * p (c a number or const; + and * trap on overflow), or
// p - x, p / x or p % x (at most p: - traps on underflow, / and % on 0).
var ic_rh: u64;
var ic_rq: u64;
var ic_rm: u64;
var ic_ra: u64;
@total fn ic_arg_res(f: u64, t: u64, lv: u64) -> u64 {
    ic_rh = SF_INF;
    ic_rq = SF_NONE;
    ic_rm = 1;
    ic_ra = 0;
    let m = 1;
    let a = 0;
    let u = t;
    let l = lv;
    let i = 0;
    while i < IC_D fuel IC_D {
        if u >= MAX_TOK - 4 || m >= SF_INF || a >= SF_INF {
            return 0;
        }
        // the whole argument's proven bound at this level
        let x = ic_ahi[u];
        if x != 0 && x < IC_UNB {
            ic_rh = sf_min(ic_rh, sf_sadd(sf_smul(m, x - 1), a));
        }
        let pt = SF_NONE;
        if ic_aend(u + 1) {
            if ic_isc(u) {
                ic_rh = sf_min(ic_rh, sf_sadd(sf_smul(m, ic_cval(u)), a));
                return 0;
            }
            pt = u;
        } else if ic_aend(u + 3) && ic_opnd(u) && ic_opnd(u + 2) {
            let c0 = ic_isc(u);
            let c2 = ic_isc(u + 2);
            if sf_isp(u + 1, P_PLUS) && c0 != c2 {
                if c2 {
                    pt = u;
                    a = sf_sadd(a, sf_smul(m, ic_cval(u + 2)));
                } else {
                    pt = u + 2;
                    a = sf_sadd(a, sf_smul(m, ic_cval(u)));
                }
            } else if sf_isp(u + 1, P_STAR) && c0 != c2 {
                if c2 {
                    pt = u;
                    m = sf_smul(m, ic_cval(u + 2));
                } else {
                    pt = u + 2;
                    m = sf_smul(m, ic_cval(u));
                }
            } else if (sf_isp(u + 1, P_MINUS) || sf_isp(u + 1, P_SLASH) || sf_isp(u + 1, P_PCT)) && c0 == 0 {
                pt = u;
            }
        }
        if pt == SF_NONE || sf_tk(pt) != TK_IDENT || m >= SF_INF || a >= SF_INF {
            return 0;
        }
        let s = sf_tv(pt);
        if l == 0 {
            let q = ic_lin_fixed(f, s);
            if q < IC_NP {
                ic_rq = q;
                ic_rm = m;
                ic_ra = a;
            }
            return 0;
        }
        if l > IC_D {
            return 0;
        }
        let g = ic_isym[l - 1];
        if g >= SYM_CAP {
            return 0;
        }
        let h1 = ic_fi[g];
        if h1 == 0 || h1 > MAX_FN || h1 > SF_FN {
            return 0;
        }
        let j = ic_lin_fixed(h1 - 1, s);
        if j >= IC_NP {
            return 0;
        }
        u = ic_lin_arg(ic_iat[l - 1], j);
        l = l - 1;
        i = i + 1;
    }
    return 0;
}

// A call of function symbol s in function index f's walk (construct d;
// inl: inside an inlined body), its first argument at token at: adds the
// callee's bound to d and notes it, and returns it. A callee with a linear
// form takes its arguments: numerically their proven upper bounds (none
// known: no bound, IC_WARG naming the size), in the linear sums a
// parameter of f that keeps its value as itself, else its upper bound. An
// @event callee counts 0.
fn ic_lin_site(f: u64, s: u64, at: u64, inl: u64, d: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    ic_cok = 1;
    ic_ccyc = 0;
    if ic_evf[s] != 0 {
        return 0;
    }
    if ic_rec_site(s, d) {
        return 0;
    }
    let lin = ic_lin_form(s);
    let v = ic_callee(s);
    let vc = ic_ccyc;
    if lin {
        let sv = ic_tf0[0];
        let sc = ic_tf0[1];
        let known = 1;
        let wj = 0;
        let l0 = ic_tf0[0];
        let lc0 = ic_tf0[1];
        let lok = 1;
        // the exact form (ic_ss*): its instance when every argument has a
        // number (ev), else substituted into the caller's (eok)
        let ex = 1;
        let eok = 1;
        // the caller's coefficients, cleared before any callee position
        // adds to one (arguments may name the caller's sizes in any order)
        let j = 0;
        while j < IC_NP fuel IC_NP {
            if j + IC_NP >= 16 {
                fail_at(1, 0);
            }
            ic_ta[j] = 0;
            ic_ta[j + IC_NP] = 0;
            ic_tad[j] = 0;
            j = j + 1;
        }
        j = 0;
        while j < IC_NP fuel IC_NP {
            if j + IC_NP >= 16 {
                fail_at(1, 0);
            }
            let k = ic_tfk[j];
            let kc = ic_tfk[j + IC_NP];
            let kd = ic_tfd[j];
            ic_txq[j] = SF_NONE;
            ic_txh[j] = SF_INF;
            if k != 0 || kc != 0 {
                let t = ic_lin_arg(at, j);
                ic_rh = SF_INF;
                ic_rq = SF_NONE;
                if t < MAX_TOK {
                    ic_arg_res(f, t, inl);
                }
                let h = ic_rh;
                let q = ic_rq;
                let qm = ic_rm;
                let qa = ic_ra;
                ic_txq[j] = q;
                ic_txm[j] = qm;
                ic_txa[j] = qa;
                ic_txh[j] = h;
                if h >= SF_INF {
                    ex = 0;
                    if q >= IC_NP {
                        eok = 0;
                    }
                }
                if h >= SF_INF {
                    if known {
                        wj = j;
                    }
                    known = 0;
                } else {
                    sv = sf_sadd(sv, ic_qup(k, kd, h));
                    sc = sf_sadd(sc, ic_qup(kc, kd, h));
                }
                if q < IC_NP {
                    if q + IC_NP >= 16 {
                        fail_at(1, 0);
                    }
                    // K (M p + A): K M on p, ceil(K A) on the constant
                    ic_qadd(ic_ta[q], ic_ta[q + IC_NP], ic_tad[q], sf_smul(k, qm), sf_smul(kc, qm), kd, 0);
                    ic_ta[q] = ic_qn;
                    ic_ta[q + IC_NP] = ic_qc;
                    ic_tad[q] = ic_qd;
                    l0 = sf_sadd(l0, ic_qup(k, kd, qa));
                    lc0 = sf_sadd(lc0, ic_qup(kc, kd, qa));
                } else if h < SF_INF {
                    l0 = sf_sadd(l0, ic_qup(k, kd, h));
                    lc0 = sf_sadd(lc0, ic_qup(kc, kd, h));
                } else {
                    lok = 0;
                }
            }
            j = j + 1;
        }
        if ex {
            // every size a number: the exact form's instance
            let ev = ic_tfx[0];
            let evc = ic_tfx[1];
            let jj = 0;
            while jj < IC_NP fuel IC_NP {
                ev = sf_sadd(ev, sf_smul(ic_tfr[jj], ic_txh[jj]));
                evc = sf_sadd(evc, sf_smul(ic_tfr[jj + IC_NP], ic_txh[jj]));
                jj = jj + 1;
            }
            let i = 0;
            while i < ic_tfn && i < IC_NT fuel IC_NT {
                if i >= 4 {
                    fail_at(1, 0);
                }
                let tj = ic_tft[i * 5];
                if tj >= IC_NP {
                    fail_at(1, 0);
                }
                let th = ic_txh[tj];
                ev = sf_sadd(ev, ic_ss_at(ic_tft[i * 5 + 1], th, ic_tft[i * 5 + 4], ic_tft[i * 5 + 3]));
                evc = sf_sadd(evc, ic_ss_at(ic_tft[i * 5 + 2], th, ic_tft[i * 5 + 4], ic_tft[i * 5 + 3]));
                i = i + 1;
            }
            sv = sf_min(sv, ev);
            sc = sf_min(sc, evc);
            l0 = sf_min(l0, ev);
            lc0 = sf_min(lc0, evc);
        }
        if known && sv < SF_INF && sv < v {
            v = sv;
            vc = sc;
            ic_cok = 1;
        }
        if known == 0 && v >= SF_INF {
            ic_cok = 0;
            ic_cwhy = IC_WARG;
            ic_cwa = s;
            ic_cwt = at;
            ic_cwb = SF_NONE;
            let h1 = ic_fi[s];
            if h1 != 0 && h1 <= MAX_FN {
                ic_cwb = ic_lin_pname(ic_lin_ft(h1 - 1), wj);
            }
        }
        if lok && l0 < SF_INF {
            if eok {
                ic_ssoff = 1;
            }
            ic_lin_add(d, l0, lc0);
            let q = 0;
            while q < IC_NP fuel IC_NP {
                if q + IC_NP >= 16 {
                    fail_at(1, 0);
                }
                ic_lin_coq(d, q, ic_ta[q], ic_ta[q + IC_NP], ic_tad[q]);
                q = q + 1;
            }
            ic_ssoff = 0;
            if eok {
                ic_ss_site(d);
            }
        } else if v < SF_INF {
            ic_lin_add(d, v, vc);
        } else {
            ic_lbad = 1;
        }
    } else if v < SF_INF {
        ic_lin_add(d, v, vc);
    } else {
        ic_lbad = 1;
    }
    ic_ccyc = vc;
    if d >= IC_D {
        fail_at(1, 0);
    }
    ic_note(s * 2, sf_smul(v, ic_sprod[d]));
    ic_add(d, v, vc);
    return v;
}

// The callee's exact form (ic_tf*) substituted into construct d's at its
// arguments (ic_tx*, every one with a size of the caller or a number): X;
// R on a size M p + A as R M p + R A, on a number h as R h; a term on p +
// A (M = 1) as the caller's term with rest r + A, at a number h as B
// floor((h + r) / K), on M p + A rounded up to whole.
@total fn ic_ss_site(d: u64) -> u64 {
    ic_ss_x(d, ic_tfx[0], ic_tfx[1]);
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let rk = ic_tfr[j];
        let rc = ic_tfr[j + IC_NP];
        let q = ic_txq[j];
        if q < IC_NP {
            ic_ss_r(d, q, sf_smul(rk, ic_txm[j]), sf_smul(rc, ic_txm[j]));
            ic_ss_x(d, sf_smul(rk, ic_txa[j]), sf_smul(rc, ic_txa[j]));
        } else {
            ic_ss_x(d, sf_smul(rk, ic_txh[j]), sf_smul(rc, ic_txh[j]));
        }
        j = j + 1;
    }
    let i = 0;
    while i < ic_tfn && i < IC_NT fuel IC_NT {
        if i >= 4 {
            fail_at(1, 0);
        }
        let tj = ic_tft[i * 5];
        if tj >= IC_NP {
            fail_at(1, 0);
        }
        let b = ic_tft[i * 5 + 1];
        let bc = ic_tft[i * 5 + 2];
        let k = ic_tft[i * 5 + 3];
        let r = ic_tft[i * 5 + 4];
        let q = ic_txq[tj];
        if q < IC_NP && ic_txm[tj] == 1 {
            ic_ss_put(d, q, b, bc, k, sf_sadd(r, ic_txa[tj]), 0);
        } else if q < IC_NP {
            // B floor((M p + A + r) / K) <= ceil(B M / K) p + ceil(B (A + r) / K)
            ic_ss_fold(d, q, sf_smul(b, ic_txm[tj]), sf_smul(bc, ic_txm[tj]), k, 0);
            ic_ss_x(d, ic_qup(b, k, sf_sadd(r, ic_txa[tj])), ic_qup(bc, k, sf_sadd(r, ic_txa[tj])));
        } else {
            ic_ss_x(d, ic_ss_at(b, ic_txh[tj], r, k), ic_ss_at(bc, ic_txh[tj], r, k));
        }
        i = i + 1;
    }
    return 0;
}

// Adds n instructions and c cycles (hundredths) to the innermost open
// construct d.
@total fn ic_add(d: u64, n: u64, c: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    ic_sv[d] = sf_sadd(ic_sv[d], n);
    ic_sc2[d] = sf_sadd(ic_sc2[d], c);
    return 0;
}

// Opens construct d (kind k, multiplier m) inside d - 1.
@total fn ic_open(d: u64, k: u64, m: u64, tok: u64) -> u64 {
    if d >= IC_D || d == 0 {
        fail_at(1, 0);
    }
    ic_sk[d] = k & 255;
    ic_sv[d] = 0;
    ic_sc2[d] = 0;
    ic_sm[d] = 0;
    ic_smc[d] = 0;
    ic_smul[d] = m;
    ic_sprod[d] = sf_smul(ic_sprod[d - 1], m);
    ic_stok[d] = tok;
    ic_xclr(d);
    // opened past an exit: never entered
    ic_sdead[d] = ic_sdead[d - 1];
    ic_lin_clr(d);
    return 0;
}

// Clears construct d's exits.
@total fn ic_xclr(d: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    ic_sdead[d] = 0;
    ic_sfl[d] = 0;
    ic_slive[d] = 0;
    ic_srx[d] = 0;
    ic_srxc[d] = 0;
    ic_sbx[d] = 0;
    ic_sbxc[d] = 0;
    ic_scx[d] = 0;
    ic_scxc[d] = 0;
    ic_stc[d] = 0;
    ic_stcc[d] = 0;
    ic_shf[d] = 0;
    ic_shd[d] = 0;
    ic_shdc[d] = 0;
    return 0;
}

// A path that leaves construct d (b: 1 return, 2 break, 4 continue) after
// n instructions and c cycles from its start.
@total fn ic_xput(d: u64, b: u64, n: u64, c: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    if b == 1 {
        ic_srx[d] = sf_max(ic_srx[d], n);
        ic_srxc[d] = sf_max(ic_srxc[d], c);
    } else if b == 2 {
        ic_sbx[d] = sf_max(ic_sbx[d], n);
        ic_sbxc[d] = sf_max(ic_sbxc[d], c);
    } else {
        ic_scx[d] = sf_max(ic_scx[d], n);
        ic_scxc[d] = sf_max(ic_scxc[d], c);
    }
    ic_sfl[d] = (ic_sfl[d] | b) & 255;
    return 0;
}

// Construct d's exits of the kinds in mask into o, which contains it: each
// starts at o's current point (its sum so far) plus n, c. None when o's
// point is past an exit (d is never entered).
@total fn ic_xup(d: u64, o: u64, mask: u64, n: u64, c: u64) -> u64 {
    if d >= IC_D || o >= IC_D {
        fail_at(1, 0);
    }
    if ic_sdead[o] != 0 {
        return 0;
    }
    let f = ic_sfl[d] & mask;
    let bn = sf_sadd(ic_sv[o], n);
    let bc = sf_sadd(ic_sc2[o], c);
    if (f & 1) != 0 {
        ic_xput(o, 1, sf_sadd(bn, ic_srx[d]), sf_sadd(bc, ic_srxc[d]));
    }
    if (f & 2) != 0 {
        ic_xput(o, 2, sf_sadd(bn, ic_sbx[d]), sf_sadd(bc, ic_sbxc[d]));
    }
    if (f & 4) != 0 {
        ic_xput(o, 4, sf_sadd(bn, ic_scx[d]), sf_sadd(bc, ic_scxc[d]));
    }
    return 0;
}

// Construct d's end, where its exits of the kinds in mask arrive (an
// inlined body's returns, the function's epilogue): the longer of what
// falls through and those exits, into ic_sn / ic_sc.
@total fn ic_xjoin(d: u64, mask: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    let n = 0;
    let c = 0;
    if ic_sdead[d] == 0 {
        n = ic_sv[d];
        c = ic_sc2[d];
    }
    let f = ic_sfl[d] & mask;
    if (f & 1) != 0 {
        n = sf_max(n, ic_srx[d]);
        c = sf_max(c, ic_srxc[d]);
    }
    if (f & 2) != 0 {
        n = sf_max(n, ic_sbx[d]);
        c = sf_max(c, ic_sbxc[d]);
    }
    if (f & 4) != 0 {
        n = sf_max(n, ic_scx[d]);
        c = sf_max(c, ic_scxc[d]);
    }
    ic_sn = n;
    ic_sc = c;
    return 0;
}

// Loop d (its body walked) into d - 1. One trip is the longest path
// around: through the body's end, or a continue and the condition at the
// head. The loop is m trips, or m - 1 and then one that breaks; a return
// in it leaves after m - 1 trips and its own path.
@total fn ic_pool(d: u64) -> u64 {
    if d >= IC_D || d == 0 {
        fail_at(1, 0);
    }
    let m = ic_smul[d];
    let fl = ic_sfl[d];
    let it = 0;
    let itc = 0;
    if ic_sdead[d] == 0 {
        it = ic_sv[d];
        itc = ic_sc2[d];
    }
    if (fl & 4) != 0 {
        it = sf_max(it, sf_sadd(ic_scx[d], ic_stc[d]));
        itc = sf_max(itc, sf_sadd(ic_scxc[d], ic_stcc[d]));
    }
    let m1 = 0;
    if m >= SF_INF {
        m1 = SF_INF;
    } else if m > 0 {
        m1 = m - 1;
    }
    let v = sf_smul(it, m);
    let vc = sf_smul(itc, m);
    if (fl & 2) != 0 && m > 0 {
        v = sf_max(v, sf_sadd(sf_smul(it, m1), ic_sbx[d]));
        vc = sf_max(vc, sf_sadd(sf_smul(itc, m1), ic_sbxc[d]));
    }
    if m > 0 {
        ic_xup(d, d - 1, 1, sf_smul(it, m1), sf_smul(itc, m1));
    }
    let t = ic_stok[d];
    if t < MAX_TOK {
        ic_note(t * 2 + 1, sf_smul(v, ic_sprod[d - 1]));
    }
    ic_add(d - 1, v, vc);
    ic_lin_pool(d);
    return 0;
}

// The condition at the head of the loop that event k opens inside d (a
// continue runs it again), into ic_sn / ic_sc: what d added since its
// head event (else all of d so far); a ct_ loop's is in its body.
@total fn ic_headc(k: u64, d: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    let tc = 0;
    let tcc = 0;
    if k == IC_LOOP {
        tc = ic_sv[d];
        tcc = ic_sc2[d];
        let h = ic_shd[d];
        let hc = ic_shdc[d];
        if ic_shf[d] != 0 && tc < SF_INF && tcc < SF_INF && tc >= h && tcc >= hc {
            tc = tc - h;
            tcc = tcc - hc;
        }
    }
    ic_shf[d] = 0;
    ic_sn = tc;
    ic_sc = tcc;
    return 0;
}

// An exit (k: IC_RET, IC_BRK, IC_CONT, just after its jmp), a loop's head
// (IC_HEAD) or the function's epilogue (IC_EPI) in construct d.
@total fn ic_xev(k: u64, d: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    if k == IC_HEAD {
        ic_shf[d] = 1;
        ic_shd[d] = ic_sv[d];
        ic_shdc[d] = ic_sc2[d];
        return 0;
    }
    if k == IC_EPI {
        // the returns join what falls through; the epilogue follows
        ic_xjoin(d, 7);
        ic_sv[d] = ic_sn;
        ic_sc2[d] = ic_sc;
        ic_sdead[d] = 0;
        ic_sfl[d] = 0;
        return 0;
    }
    if ic_sdead[d] != 0 {
        // past an exit: never reached
        return 0;
    }
    // the code so far, its jmp included, leaves d here
    let b = 1;
    if k == IC_BRK {
        b = 2;
    } else if k == IC_CONT {
        b = 4;
    }
    ic_xput(d, b, ic_sv[d], ic_sc2[d]);
    ic_sdead[d] = 1;
    return 0;
}

// Whether function symbol s never returns (ic_nr_fix). Not safety.tl's
// sf_noret: that one only says the body's last statement leaves, and a
// function with a return inside a loop and a halt at its end has it.
@total fn ic_noret(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let i = ic_fi[s];
    if i == 0 || i > MAX_FN {
        return 0;
    }
    return ic_nrv[i - 1] != 0;
}

// A call (or inlined body) of a function that never returns in construct
// d: the path ends there and counts nothing, the callee's own code
// included (@insns bounds the paths that return; the process is gone).
@total fn ic_halt(d: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    ic_sdead[d] = 1;
    ic_chalt = 1;
    return 0;
}

// A reached call of symbol a in construct d added v (ic_cok: it has one):
// the largest for the self-check. A call inside a loop of no trips adds 0.
@total fn ic_cnote(d: u64, a: u64, v: u64) -> u64 {
    if d >= IC_D {
        fail_at(1, 0);
    }
    if ic_cok != 0 && ic_sprod[d] != 0 && v < SF_INF && v > ic_cmx {
        ic_cmx = v;
        ic_cms = sf_sadd(a, 1);
    }
    return 0;
}

// Function index f's bound from its events, its callees' bounds known (or
// open: recursion). Sets ic_ins, ic_cyc, ic_why and ic_wa.
fn ic_eval(f: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[f];
    let e0 = ic_f0[f];
    let e1 = ic_f1[f];
    ic_ins[f] = SF_INF;
    ic_cyc[f] = SF_INF;
    ic_lok[f] = 0;
    ic_wb[f] = SF_NONE;
    ic_wt[f] = SF_NONE;
    ic_mono[f] = 0;
    ic_monov[f] = 0;
    ic_mhalt[f] = 0;
    ic_cmx = 0;
    ic_cms = 0;
    ic_chalt = 0;
    if ic_full {
        ic_why[f] = IC_WFULL;
        ic_wa[f] = s;
        return 0;
    }
    if e0 == 0 {
        ic_why[f] = IC_WNONE;
        ic_wa[f] = s;
        return 0;
    }
    if e1 > IC_CAP {
        ic_why[f] = IC_WNONE;
        ic_wa[f] = s;
        return 0;
    }
    if ic_align(f) {
        fail_at(138, sf_fn_line(f));
    }
    ic_sk[0] = 0;
    ic_sv[0] = 0;
    ic_sc2[0] = 0;
    ic_smul[0] = 1;
    ic_sprod[0] = 1;
    ic_xclr(0);
    ic_lin_clr(0);
    ic_lbad = 0;
    ic_sx = 0;
    let d = 0;
    let bad = 0;
    let why = 0;
    let wa = 0;
    let wb = SF_NONE;
    let wt = SF_NONE;
    // the first loop with no numeric bound but a size's (why its numeric
    // bound is none when nothing else is)
    let wl = SF_NONE;
    let lp = ic_fp0[f];
    let e = e0 - 1;
    // inside an inlined @cost or @event body: its nesting (its code and
    // events are its @cost, added at its end)
    let skip = 0;
    let ksym = 0;
    let ktok = SF_NONE;
    // inside other inlined bodies: their loops' symbolic bounds and their
    // calls' arguments name the inlined function's parameters, not f's
    let inl = 0;
    while e < e1 && e < IC_CAP fuel IC_CAP {
        if d >= IC_D {
            fail_at(1, 0);
        }
        let p = ic_ep[e];
        let k = ic_ek[e];
        let a = ic_ea[e];
        if skip != 0 {
            lp = p;
            if k == IC_INL {
                skip = sf_sadd(skip, 1);
            } else if k == IC_LNI {
                skip = skip - 1;
                if skip == 0 && ic_sdead[d] != 0 {
                    // past an exit: never reached
                } else if skip == 0 && ic_noret(ksym) {
                    ic_halt(d);
                } else if skip == 0 {
                    let kv = ic_lin_site(f, ksym, ktok, inl, d);
                    ic_cnote(d, ksym, kv);
                    if ic_cok == 0 && why == 0 {
                        why = ic_cwhy;
                        wa = ic_cwa;
                        wb = ic_cwb;
                        wt = ic_cwt;
                    }
                }
            }
        } else if k == IC_INL && a < SYM_CAP && (ic_cst[a] != 0 || ic_evf[a] != 0 || ic_noret(a)) {
            if p > lp {
                ic_seg(lp, p);
                ic_add(d, ic_sn, ic_sc);
                ic_lin_add(d, ic_sn, ic_sc);
                ic_jit_add(f, d, s, inl);
                if ic_cok == 0 && why == 0 {
                    why = ic_cwhy;
                    wa = ic_cwa;
                    wb = ic_cwb;
                    wt = ic_cwt;
                }
            }
            lp = p;
            skip = 1;
            ksym = a;
            ktok = ic_et[e];
        } else {
        if p > lp {
            ic_seg(lp, p);
            ic_add(d, ic_sn, ic_sc);
            ic_lin_add(d, ic_sn, ic_sc);
            ic_jit_add(f, d, s, inl);
            if ic_cok == 0 && why == 0 {
                why = ic_cwhy;
                wa = ic_cwa;
                wb = ic_cwb;
                wt = ic_cwt;
            }
        }
        lp = p;
        if k == IC_IF {
            if d >= IC_D2 {
                bad = 1;
            } else {
                ic_open(d + 1, IC_IF, 1, 0);
                ic_open(d + 2, IC_ARM, 1, 0);
                d = d + 2;
            }
        } else if k == IC_ARM || k == IC_FI {
            if d < 2 {
                bad = 1;
            } else if ic_sk[d] != IC_ARM {
                bad = 1;
            } else {
                // the arm into its if: the larger, when it falls through;
                // its exits leave from the if's start
                let q = d - 1;
                if ic_sdead[d] == 0 {
                    if ic_sv[d] > ic_sm[q] {
                        ic_sm[q] = ic_sv[d];
                    }
                    if ic_sc2[d] > ic_smc[q] {
                        ic_smc[q] = ic_sc2[d];
                    }
                    ic_slive[q] = 1;
                }
                ic_xup(d, q - 1, 7, 0, 0);
                ic_lin_arm(d);
                if k == IC_ARM {
                    ic_open(d, IC_ARM, 1, 0);
                } else {
                    if ic_slive[q] != 0 {
                        ic_add(q - 1, ic_sm[q], ic_smc[q]);
                    } else {
                        // every arm leaves: nothing reaches the code after it
                        ic_sdead[q - 1] = 1;
                    }
                    ic_lin_fi(q);
                    d = q - 1;
                }
            }
        } else if k == IC_LOOP || k == IC_LOOPC {
            let m = SF_INF;
            let sp = 0;
            let spc = 0;
            let spk = 1;
            if a < MAX_TOK {
                let t = ic_trip[a];
                if t != 0 && t < IC_UNB {
                    m = t - 1;
                    if k == IC_LOOPC {
                        m = m + 1;
                    }
                }
                let lt = ic_ltp[a];
                let lk = ic_dn(ic_ltk[a]);
                let c = ic_ltr[a];
                if k == IC_LOOPC {
                    // its condition runs once more: (p + r + K) / K
                    c = sf_sadd(c, lk);
                }
                spk = lk;
                if inl == 0 && lt != 0 && lt <= IC_NP {
                    sp = lt;
                    spc = c;
                } else if inl != 0 && inl <= IC_D && lt != 0 && lt <= IC_NP {
                    // a loop of the innermost inlined body, bounded by its
                    // parameter: that call's argument (f's own parameter
                    // directly inside f, else its proven upper bound)
                    let at = ic_iat[inl - 1];
                    let t = ic_lin_arg(at, lt - 1);
                    if t < MAX_TOK - 1 {
                        // that argument read through the levels around it
                        // (ic_arg_res): at most h, or p + A for f's p
                        ic_arg_res(f, t, inl - 1);
                        if ic_rh < SF_INF {
                            m = sf_min(m, ic_qtrip(ic_rh, c, lk));
                        }
                        if ic_rq < IC_NP && ic_rm == 1 {
                            sp = ic_rq + 1;
                            spc = sf_sadd(c, ic_ra);
                        }
                    }
                    if m >= SF_INF && why == 0 {
                        why = IC_WARG;
                        wa = ic_isym[inl - 1];
                        wb = SF_NONE;
                        wt = at;
                        let h1 = SF_NONE;
                        if wa < SYM_CAP {
                            h1 = ic_fi[wa];
                        }
                        if h1 != 0 && h1 <= MAX_FN {
                            wb = ic_lin_pname(ic_lin_ft(h1 - 1), lt - 1);
                        }
                    }
                }
            }
            if m >= SF_INF && why == 0 {
                if sp != 0 {
                    // bounded by a size: unbounded only if nothing else in
                    // its body says why (a call's size, ...): the end
                    if wl == SF_NONE {
                        wl = a;
                    }
                } else {
                    why = IC_WLOOP;
                    wa = a;
                }
            }
            ic_headc(k, d);
            let tc = ic_sn;
            let tcc = ic_sc;
            if d >= IC_D1 {
                bad = 1;
            } else {
                ic_open(d + 1, k, m, a);
                ic_slp[d + 1] = sp;
                ic_slpc[d + 1] = spc;
                ic_slpk[d + 1] = spk;
                ic_stc[d + 1] = tc;
                ic_stcc[d + 1] = tcc;
                d = d + 1;
            }
        } else if k == IC_POOL {
            if d < 1 {
                bad = 1;
            } else if ic_sk[d] != IC_LOOP && ic_sk[d] != IC_LOOPC {
                bad = 1;
            } else {
                ic_pool(d);
                d = d - 1;
            }
        } else if k == IC_CALL {
            if ic_sdead[d] != 0 {
                // past an exit: never reached
            } else if a < SYM_CAP && ic_noret(a) {
                ic_halt(d);
            } else {
                let cv = ic_lin_site(f, a, ic_et[e], inl, d);
                ic_cnote(d, a, cv);
                if ic_cok == 0 && why == 0 {
                    why = ic_cwhy;
                    wa = ic_cwa;
                    wb = ic_cwb;
                    wt = ic_cwt;
                }
            }
        } else if k == IC_INL {
            if inl < IC_D {
                ic_isym[inl] = a;
                ic_iat[inl] = ic_et[e];
            }
            inl = sf_sadd(inl, 1);
            // its returns end at its end
            if d >= IC_D1 {
                bad = 1;
            } else {
                ic_open(d + 1, IC_INL, 1, 0);
                d = d + 1;
            }
        } else if k == IC_LNI {
            if inl > 0 {
                inl = inl - 1;
            }
            if d < 1 {
                bad = 1;
            } else if ic_sk[d] != IC_INL {
                bad = 1;
            } else {
                ic_xjoin(d, 7);
                ic_add(d - 1, ic_sn, ic_sc);
                ic_lin_inl(d);
                d = d - 1;
            }
        } else if k == IC_RET || k == IC_BRK || k == IC_CONT || k == IC_HEAD || k == IC_EPI {
            ic_xev(k, d);
        }
        }
        e = e + 1;
    }
    let p1 = ic_fp1[f];
    let ln = 0;
    let lc = 0;
    if p1 > lp {
        ic_seg(lp, p1);
        ln = ic_sn;
        lc = ic_sc;
        ic_add(d, ic_sn, ic_sc);
        ic_lin_add(d, ic_sn, ic_sc);
        let jw = ic_jit_add(f, d, s, inl);
        ln = sf_sadd(ln, jw);
        lc = sf_sadd(lc, sf_smul(jw, TZ_CPI_CC));
        if ic_cok == 0 && why == 0 {
            why = ic_cwhy;
            wa = ic_cwa;
            wb = ic_cwb;
            wt = ic_cwt;
        }
    }
    if d == 0 && ic_sfl[0] != 0 {
        // exits with no epilogue event after them: each with the code
        // after the last event
        ic_srx[0] = sf_sadd(ic_srx[0], ln);
        ic_srxc[0] = sf_sadd(ic_srxc[0], lc);
        ic_sbx[0] = sf_sadd(ic_sbx[0], ln);
        ic_sbxc[0] = sf_sadd(ic_sbxc[0], lc);
        ic_scx[0] = sf_sadd(ic_scx[0], ln);
        ic_scxc[0] = sf_sadd(ic_scxc[0], lc);
        ic_sdead[0] = 0;
        ic_xjoin(0, 7);
        ic_sv[0] = ic_sn;
        ic_sc2[0] = ic_sc;
    }
    if bad || d != 0 || skip != 0 {
        why = IC_WNONE;
        wa = s;
    }
    if why == 0 && ic_sv[0] >= SF_INF && wl != SF_NONE {
        why = IC_WLOOP;
        wa = wl;
    }
    if why == 0 && ic_sv[0] >= SF_INF {
        why = IC_WBIG;
        wa = s;
    }
    // the linear form: none past a call through a pointer, recursion, a
    // missing callee or a malformed walk (numeric whys a size cannot fix)
    let lok = ic_lbad == 0 && why != IC_WCALL2 && why != IC_WREC && why != IC_WNONE && why != IC_WFULL && ic_sl0[0] < SF_INF && ic_slc0[0] < SF_INF;
    let lany = 0;
    if lok {
        let j = 0;
        while j < IC_NP fuel IC_NP {
            let x = f * IC_NP + j;
            if x >= 524288 || j >= 32768 {
                fail_at(1, 0);
            }
            let kv = ic_slk[j];
            let kc = ic_slck[j];
            if kv >= SF_INF || kc >= SF_INF {
                lok = 0;
            }
            if kv != 0 || kc != 0 {
                lany = 1;
            }
            ic_lk[x] = kv;
            ic_lck[x] = kc;
            ic_ld[x] = ic_dn(ic_sld[j]);
            j = j + 1;
        }
    }
    if lok {
        ic_l0[f] = ic_sl0[0];
        ic_lc0[f] = ic_slc0[0];
        // the exact form beside it (a cycle's walks keep the cycle's own:
        // ic_rec_solve)
        if ic_rmode == 0 {
            ic_ss_keep(f);
        }
        if lany {
            ic_lok[f] = 1;
        } else if why != 0 {
            // a linear walk with no size left is a constant bound
            why = 0;
            ic_sv[0] = ic_sl0[0];
            ic_sc2[0] = ic_slc0[0];
        }
    }
    if why != 0 {
        ic_why[f] = why & 255;
        ic_wa[f] = wa;
        ic_wb[f] = wb;
        ic_wt[f] = wt;
        return 0;
    }
    ic_why[f] = 0;
    ic_ins[f] = ic_sv[0];
    ic_cyc[f] = ic_sc2[0];
    // the bound covers every call it reached (a path cut by a call that
    // never returns may leave one out: ic_mhalt)
    ic_mhalt[f] = ic_chalt & 1;
    if ic_sv[0] < ic_cmx {
        ic_mono[f] = ic_cms;
        ic_monov[f] = ic_cmx;
    }
    return 0;
}

// Function index f's exact form (ic_ss*) from its walk's construct 0.
@total fn ic_ss_keep(f: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    ic_lx0[f] = ic_sx0[0];
    ic_lxc0[f] = ic_sxc0[0];
    ic_ltn[f] = ic_stn[0];
    let i = 0;
    while i < 20 fuel 20 {
        let y = f * 20 + i;
        if y >= 1310720 {
            fail_at(1, 0);
        }
        ic_ltt[y] = ic_stt[i];
        i = i + 1;
    }
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = f * IC_NP + j;
        if x >= 524288 || j >= 32768 {
            fail_at(1, 0);
        }
        ic_lxk[x] = ic_sxk[j];
        ic_lxck[x] = ic_sxck[j];
        j = j + 1;
    }
    return 0;
}

// ---- bounded recursion (ic_rec_*) ----
// A call cycle whose depth safety.tl proved (sf_rec_scc: every member
// @rec(N_m), its first parameter dropping by one at every call around the
// cycle, 69, and entering at most N_m, 68; sf_recok) is bounded as one
// node: every member's callees outside the cycle first, then each member
// walked twice, for its own instructions B_m (calls around the cycle count
// 0: ic_rmode 1) and for its fan-out K_m (the most calls around the cycle
// on a path that returns, everything else counting 0: ic_rmode 2). A
// member's activation at depth d runs at most B = max B_m of its own and
// at most K = max K_m calls around the cycle, each at depth d - 1 or less
// (`dep - 1` traps at 0), so with N = max N_m every member is bounded by
// B (1 + K + ... + K^N): (N + 1) B for K = 1, with the linear form B + B *
// dep in the depth parameter for its callers' arguments (ic_lin_site),
// and B for K = 0. A member's own unbounded loop or callee leaves the
// cycle with its reason; a total past 2^62 is IC_WFAN. A cycle without a
// proven depth, or with a @cost or @event member, stays IC_WREC.
const IC_WFAN = 8;               // why unbounded: a cycle's B (1 + K + .. + K^N) past 2^62
var ic_rmode: u64;               // 0, or a cycle's walk: 1 own instructions, 2 fan-out
var ic_rscc: u64;                // the cycle (sf_scc) being walked
var ic_rdone: [u8; MAX_FN];      // a member bounded by its cycle
var ic_rok: [u8; SF_FN];         // per cycle (sf_scc - 1): bounded as one node
var ic_rm0: [u64; SF_FN];        // its members in ic_rml from here
var ic_rmn: [u64; SF_FN];        // how many
var ic_rml: [u64; SF_FN];
var ic_rpos: [u64; SF_FN];       // the member ic_need scans next
var ic_rsk: [u64; IC_NP];        // ic_rec_top's saved form
var ic_rsck: [u64; IC_NP];
var ic_rsd: [u64; IC_NP];

// Lists each call cycle's members and marks the ones bounded as one node
// (ic_prep): a proven depth on every member, none with @cost or @event.
@total fn ic_rec_prep() -> u64 {
    let n = n_fl;
    if n > MAX_FN || n > SF_FN {
        fail_at(1, 0);
    }
    let i = 0;
    while i < n fuel SF_FN {
        if sf_cyc[i] != 0 {
            let id = sf_scc[i];
            if id == 0 || id > SF_FN {
                fail_at(1, 0);
            }
            let c = ic_rmn[id - 1];
            if c >= SF_FN {
                fail_at(1, 0);
            }
            ic_rmn[id - 1] = c + 1;
        }
        i = i + 1;
    }
    let acc = 0;
    let id = 0;
    while id < SF_FN fuel SF_FN {
        let c = ic_rmn[id];
        if c > SF_FN || acc > SF_FN - c {
            fail_at(1, 0);
        }
        ic_rm0[id] = acc;
        acc = acc + c;
        ic_rmn[id] = 0;
        ic_rok[id] = 1;
        id = id + 1;
    }
    i = 0;
    while i < n fuel SF_FN {
        if sf_cyc[i] != 0 {
            let id = sf_scc[i];
            if id == 0 || id > SF_FN {
                fail_at(1, 0);
            }
            let c = ic_rmn[id - 1];
            let x = ic_rm0[id - 1];
            if c >= SF_FN || x >= SF_FN {
                fail_at(1, 0);
            }
            let y = x + c;
            if y >= SF_FN {
                fail_at(1, 0);
            }
            ic_rml[y] = i;
            ic_rmn[id - 1] = c + 1;
            let s = fl_sym[i];
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_recok[i] == 0 || ic_cst[s] != 0 || ic_evf[s] != 0 {
                ic_rok[id - 1] = 0;
            }
        }
        i = i + 1;
    }
    return 0;
}

// Function index g's cycle (its sf_scc) when it is bounded as one node,
// else 0.
@total fn ic_rec_id(g: u64) -> u64 {
    if g >= MAX_FN || g >= SF_FN {
        fail_at(1, 0);
    }
    if sf_cyc[g] == 0 || sf_recok[g] == 0 {
        return 0;
    }
    let id = sf_scc[g];
    if id == 0 || id > SF_FN {
        return 0;
    }
    if ic_rok[id - 1] == 0 {
        return 0;
    }
    return id;
}

// Member j of cycle id.
@total fn ic_rec_mem(id: u64, j: u64) -> u64 {
    if id == 0 || id > SF_FN {
        fail_at(1, 0);
    }
    let x = ic_rm0[id - 1];
    if x >= SF_FN || j >= SF_FN {
        fail_at(1, 0);
    }
    let y = x + j;
    if y >= SF_FN {
        fail_at(1, 0);
    }
    let m = ic_rml[y];
    if m >= MAX_FN {
        fail_at(1, 0);
    }
    return m;
}

// Whether a call of function symbol s goes around the cycle being walked.
@total fn ic_rin(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let h1 = ic_fi[s];
    if h1 == 0 || h1 > MAX_FN || h1 > SF_FN {
        return 0;
    }
    let h = h1 - 1;
    return ic_rscc != 0 && sf_cyc[h] != 0 && sf_scc[h] == ic_rscc;
}

// ic_lin_site in a cycle's walk: a call of function symbol s in construct
// d. A call around the cycle counts 0 (1 in the fan-out walk, where every
// other call counts 0). 1 when it was counted here.
@total fn ic_rec_site(s: u64, d: u64) -> u64 {
    if ic_rmode == 0 {
        return 0;
    }
    let inside = ic_rin(s);
    if ic_rmode == 1 {
        return inside;
    }
    if inside {
        ic_add(d, 1, 1);
        ic_lin_add(d, 1, 1);
    }
    return 1;
}

// B (1 + K + ... + K^n), saturating at SF_INF.
@total fn ic_rec_geo(b: u64, k: u64, n: u64) -> u64 {
    if k >= SF_INF {
        return SF_INF;
    }
    if k == 0 || b == 0 {
        return b;
    }
    if k == 1 {
        return sf_smul(b, sf_sadd(n, 1));
    }
    // K >= 2: the terms at least double, so 64 of them saturate
    let tot = 0;
    let term = b;
    let d = 0;
    while d < 64 fuel 64 {
        if d > n || tot >= SF_INF {
            break;
        }
        tot = sf_sadd(tot, term);
        term = sf_smul(term, k);
        d = d + 1;
    }
    if d <= n && tot < SF_INF {
        return SF_INF;
    }
    return tot;
}

// Function index g ready for ic_scan: open, its events from the first.
@total fn ic_open_fn(g: u64) -> u64 {
    if g >= MAX_FN {
        fail_at(1, 0);
    }
    ic_st[g] = 1;
    let e0 = ic_f0[g];
    if e0 == 0 {
        ic_cur[g] = ic_f1[g];
    } else {
        ic_cur[g] = e0 - 1;
    }
    return 0;
}

// The next callee of function index g whose bound is still unknown (a
// function index), or MAX_FN; g's scan resumes after it.
@total fn ic_scan(g: u64) -> u64 {
    if g >= MAX_FN {
        fail_at(1, 0);
    }
    let e = ic_cur[g];
    let e1 = ic_f1[g];
    let push = MAX_FN;
    let j = 0;
    while j < IC_CAP && e < e1 && e < IC_CAP && push == MAX_FN fuel IC_CAP {
        j = j + 1;
        if ic_ek[e] == IC_CALL {
            let cs = ic_ea[e];
            if cs < SYM_CAP && ic_cst[cs] == 0 && ic_evf[cs] == 0 {
                let h1 = ic_fi[cs];
                if h1 != 0 && h1 <= MAX_FN {
                    if ic_st[h1 - 1] == 0 {
                        push = h1 - 1;
                    }
                }
            }
        }
        e = e + 1;
    }
    ic_cur[g] = e;
    return push;
}

// Cycle id as one node: every member open, the first scanned first.
@total fn ic_rec_open(id: u64) -> u64 {
    if id == 0 || id > SF_FN {
        fail_at(1, 0);
    }
    let c = ic_rmn[id - 1];
    let j = 0;
    while j < c fuel SF_FN {
        ic_open_fn(ic_rec_mem(id, j));
        j = j + 1;
    }
    ic_rpos[id - 1] = 0;
    return 0;
}

// The next callee outside cycle id whose bound is still unknown (the
// members are open, so ic_scan passes them), or MAX_FN.
@total fn ic_rec_scan(id: u64) -> u64 {
    if id == 0 || id > SF_FN {
        fail_at(1, 0);
    }
    let c = ic_rmn[id - 1];
    let it = 0;
    while ic_rpos[id - 1] < c && it < SF_FN fuel SF_FN {
        it = it + 1;
        let p = ic_scan(ic_rec_mem(id, ic_rpos[id - 1]));
        if p < MAX_FN {
            return p;
        }
        let q = ic_rpos[id - 1];
        if q >= SF_FN {
            fail_at(1, 0);
        }
        ic_rpos[id - 1] = q + 1;
    }
    return MAX_FN;
}

// Cycle id's bound, its callees outside it known: every member's own
// instructions B and fan-out K (two walks each), then B (1 + K + .. + K^N)
// for all of them.
fn ic_rec_solve(id: u64) -> u64 {
    if id == 0 || id > SF_FN {
        fail_at(1, 0);
    }
    let c = ic_rmn[id - 1];
    let b = 0;
    let bc = 0;
    let k = 0;
    let n = 0;
    let why = 0;
    let wa = 0;
    let wb = SF_NONE;
    let wt = SF_NONE;
    let j = 0;
    while j < c fuel SF_FN {
        let m = ic_rec_mem(id, j);
        let s = fl_sym[m];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        n = sf_max(n, sf_rbnd[s]);
        ic_rscc = id;
        ic_rmode = 1;
        ic_eval(m);
        if ic_ins[m] >= SF_INF {
            if why == 0 {
                why = ic_why[m];
                wa = ic_wa[m];
                wb = ic_wb[m];
                wt = ic_wt[m];
            }
        } else {
            b = sf_max(b, ic_ins[m]);
            bc = sf_max(bc, ic_cyc[m]);
        }
        // the self-check's notes (ic_mono, ic_mhalt) are the own walk's:
        // its callees' costs are at most B, so at most the bound
        let mo = ic_mono[m];
        let mv = ic_monov[m];
        let mh = ic_mhalt[m];
        ic_rmode = 2;
        ic_eval(m);
        k = sf_max(k, ic_ins[m]);
        ic_mono[m] = mo;
        ic_monov[m] = mv;
        ic_mhalt[m] = mh;
        ic_rmode = 0;
        ic_rscc = 0;
        j = j + 1;
    }
    let tot = ic_rec_geo(b, k, n);
    let totc = ic_rec_geo(bc, k, n);
    j = 0;
    while j < c fuel SF_FN {
        let m = ic_rec_mem(id, j);
        ic_st[m] = 2;
        ic_rdone[m] = 1;
        ic_lok[m] = 0;
        ic_ins[m] = SF_INF;
        ic_cyc[m] = SF_INF;
        ic_wb[m] = SF_NONE;
        ic_wt[m] = SF_NONE;
        if why != 0 {
            ic_why[m] = why & 255;
            ic_wa[m] = wa;
            ic_wb[m] = wb;
            ic_wt[m] = wt;
        } else if tot >= SF_INF {
            ic_why[m] = IC_WFAN;
            ic_wa[m] = fl_sym[ic_rec_mem(id, 0)];
            ic_wb[m] = k;
            ic_wt[m] = n;
        } else {
            ic_why[m] = 0;
            ic_ins[m] = tot;
            ic_cyc[m] = totc;
            if k == 1 {
                // (d + 1) B at depth d: linear in the depth parameter
                ic_lok[m] = 1;
                ic_l0[m] = b;
                ic_lc0[m] = bc;
                ic_lx0[m] = b;
                ic_lxc0[m] = bc;
                ic_ltn[m] = 0;
                let q = 0;
                while q < IC_NP fuel IC_NP {
                    let x = m * IC_NP + q;
                    if x >= 524288 {
                        fail_at(1, 0);
                    }
                    ic_lk[x] = 0;
                    ic_lck[x] = 0;
                    ic_ld[x] = 1;
                    ic_lxk[x] = 0;
                    ic_lxck[x] = 0;
                    if q == 0 {
                        ic_lk[x] = b;
                        ic_lck[x] = bc;
                        ic_lxk[x] = b;
                        ic_lxck[x] = bc;
                    }
                    q = q + 1;
                }
            }
        }
        j = j + 1;
    }
    return 0;
}

// ic_top's walk of function index f: a member bounded by its cycle is
// walked for its own instructions (calls around the cycle count 0), and
// keeps its bound.
fn ic_rec_top(f: u64) -> u64 {
    if f >= MAX_FN || f >= SF_FN {
        fail_at(1, 0);
    }
    if ic_rdone[f] == 0 {
        return ic_eval(f);
    }
    let v = ic_ins[f];
    let vc = ic_cyc[f];
    let w = ic_why[f];
    let wa = ic_wa[f];
    let wb = ic_wb[f];
    let wt = ic_wt[f];
    let lok = ic_lok[f];
    let l0 = ic_l0[f];
    let lc0 = ic_lc0[f];
    let q = 0;
    while q < IC_NP fuel IC_NP {
        let x = f * IC_NP + q;
        if x >= 524288 {
            fail_at(1, 0);
        }
        ic_rsk[q] = ic_lk[x];
        ic_rsck[q] = ic_lck[x];
        ic_rsd[q] = ic_ld[x];
        q = q + 1;
    }
    ic_rscc = sf_scc[f];
    ic_rmode = 1;
    ic_eval(f);
    ic_rmode = 0;
    ic_rscc = 0;
    ic_ins[f] = v;
    ic_cyc[f] = vc;
    ic_why[f] = w;
    ic_wa[f] = wa;
    ic_wb[f] = wb;
    ic_wt[f] = wt;
    ic_lok[f] = lok;
    ic_l0[f] = l0;
    ic_lc0[f] = lc0;
    q = 0;
    while q < IC_NP fuel IC_NP {
        let x = f * IC_NP + q;
        if x >= 524288 {
            fail_at(1, 0);
        }
        ic_lk[x] = ic_rsk[q];
        ic_lck[x] = ic_rsck[q];
        ic_ld[x] = ic_rsd[q];
        q = q + 1;
    }
    return 0;
}

// The bounds of function index f0 and everything it calls, callees first
// (an explicit stack: a call back into an open function is recursion; a
// cycle with a proven depth is one node, ic_rec_*).
fn ic_need(f0: u64) -> u64 {
    if f0 >= MAX_FN {
        fail_at(1, 0);
    }
    if ic_st[f0] == 2 {
        return 0;
    }
    ic_stk[0] = f0;
    let sp = 1;
    let it = 0;
    while it < IC_DFS && sp > 0 && sp <= MAX_FN fuel IC_DFS {
        it = it + 1;
        let g = ic_stk[sp - 1];
        if g >= MAX_FN {
            fail_at(1, 0);
        }
        let r = ic_rec_id(g);
        if ic_st[g] == 0 {
            if r != 0 {
                ic_rec_open(r);
            } else {
                ic_open_fn(g);
            }
        }
        let push = MAX_FN;
        if r != 0 {
            push = ic_rec_scan(r);
        } else {
            push = ic_scan(g);
        }
        if push < MAX_FN && sp < MAX_FN {
            ic_stk[sp] = push;
            sp = sp + 1;
        } else {
            if r != 0 {
                ic_rec_solve(r);
            } else {
                ic_eval(g);
            }
            ic_st[g] = 2;
            sp = sp - 1;
        }
    }
    return 0;
}

// ---- checks and reports ----

var ic_txt: [u8; 384] = "insns \0 line \0 ins \0 budget \0 cycles \0 top \0, \0inf\0 unbounded \0call2 in \0loop line \0recursion through \0events table full\0no code: \0insns budgets \0 over \0 unbounded \0 cost_assumed \0 cyc \0fn \0past 2^62 in \0size \0 of \0 events \0 + \0 * \0 fan-out \0 over depth \0 jit_verified \0 / \0";
var ic_nover: u64;
var ic_nunb: u64;

@total fn ic_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 384 fuel 384 {
        if ic_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 384 && ic_txt[i] != 0 fuel 384 {
        put(ic_txt[i]);
        i = i + 1;
    }
    return 0;
}

// Cycles from hundredths, rounded up.
@total fn ic_cycles(c: u64) -> u64 {
    if c >= SF_INF {
        return c;
    }
    return (c + 99) / 100;
}

@total fn ic_put_inf(v: u64) -> u64 {
    if v >= SF_INF {
        ic_putw(7);
    } else {
        put_num(v);
    }
    return 0;
}

// " + K * p" for coefficient k / d of the parameter at position j after
// name token ft (nothing for 0), " + K * p / D" for a fraction in lowest
// terms (the form @insns and @cost take).
fn ic_put_term(k: u64, d: u64, ft: u64, j: u64) -> u64 {
    if k == 0 {
        return 0;
    }
    let e = ic_dn(d);
    let g = 1;
    if k < SF_INF {
        g = ic_gcd(k, e);
    }
    ic_putw(24);
    put_num(k / g);
    ic_putw(25);
    let n = ic_lin_pname(ft, j);
    if n == SF_NONE {
        put('?');
    } else {
        sf_put_name(n);
    }
    if e / g > 1 {
        ic_putw(29);
        put_num(e / g);
    }
    return 0;
}

// Function index f's linear bound, "C + K * p ..." (cyc: its cycles).
fn ic_put_lf(f: u64, cyc: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    let ft = ic_lin_ft(f);
    if cyc {
        put_num(ic_cycles(ic_lc0[f]));
    } else {
        put_num(ic_l0[f]);
    }
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = f * IC_NP + j;
        if x >= 524288 {
            fail_at(1, 0);
        }
        if cyc {
            ic_put_term(ic_cycles(ic_lck[x]), ic_ld[x], ft, j);
        } else {
            ic_put_term(ic_lk[x], ic_ld[x], ft, j);
        }
        j = j + 1;
    }
    return 0;
}

// A stated form: constant c, pool entry lp - 1, fn name token ft.
fn ic_put_sf(c: u64, lp: u64, ft: u64) -> u64 {
    put_num(c);
    if lp == 0 || lp > IC_LPN {
        return 0;
    }
    let b = (lp - 1) * IC_NP;
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = b + j;
        if x >= 32768 {
            fail_at(1, 0);
        }
        ic_put_term(ic_lpk[x], ic_lpd[x], ft, j);
        j = j + 1;
    }
    return 0;
}

// Whether function index f's linear bound is within the stated form c,
// entry lp - 1, coefficient by coefficient (exact over sizes >= 0, each
// fraction compared exactly: ic_qle).
@total fn ic_lin_le(f: u64, c: u64, lp: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    if ic_lok[f] == 0 || lp == 0 || lp > IC_LPN || ic_l0[f] > c {
        return 0;
    }
    let b = (lp - 1) * IC_NP;
    let j = 0;
    while j < IC_NP fuel IC_NP {
        let x = f * IC_NP + j;
        let y = b + j;
        if x >= 524288 || y >= 32768 {
            fail_at(1, 0);
        }
        if ic_qle(ic_lk[x], ic_ld[x], ic_lpk[y], ic_lpd[y]) == 0 {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// Why function index f has no bound.
fn ic_put_why(f: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    let w = ic_why[f];
    let a = ic_wa[f];
    ic_putw(8);
    if w == IC_WCALL2 {
        ic_putw(9);
        sf_put_name(a);
    } else if w == IC_WLOOP {
        ic_putw(10);
        if a < MAX_TOK {
            put_num(tok_line[a]);
        }
    } else if w == IC_WREC {
        ic_putw(11);
        sf_put_name(a);
    } else if w == IC_WFAN {
        // B (1 + K + .. + K^N) past 2^62: fan-out K, depth N
        ic_putw(11);
        sf_put_name(a);
        ic_putw(26);
        put_num(ic_wb[f]);
        ic_putw(27);
        put_num(ic_wt[f]);
    } else if w == IC_WFULL {
        ic_putw(12);
    } else if w == IC_WBIG {
        ic_putw(20);
        sf_put_name(a);
    } else if w == IC_WARG {
        // a call's argument (the callee's size) with no proven bound
        ic_putw(21);
        let b = ic_wb[f];
        if b != SF_NONE {
            sf_put_name(b);
        }
        ic_putw(22);
        sf_put_name(a);
        let t = ic_wt[f];
        if t < MAX_TOK {
            ic_putw(1);
            put_num(tok_line[t]);
        }
    } else {
        ic_putw(13);
        sf_put_name(a);
    }
    return 0;
}

// Function index f's report line for its @insns budget (a linear bound or
// budget prints as C + K * p).
fn ic_line(f: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[f];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let b1 = ic_bud[s];
    if b1 == 0 {
        return 0;
    }
    let b = b1 - 1;
    let lp = ic_budl[s];
    let v = ic_ins[f];
    let lin = ic_lok[f] != 0 && (v >= SF_INF || lp != 0);
    ic_putw(0);
    sf_put_name(s);
    ic_putw(1);
    put_num(sf_fn_line(f));
    ic_putw(2);
    if lin {
        ic_put_lf(f, 0);
    } else {
        ic_put_inf(v);
    }
    ic_putw(3);
    if lp != 0 {
        ic_put_sf(b, lp, ic_lin_ft(f));
    } else {
        put_num(b);
    }
    if v >= SF_INF && !(lin && lp != 0) {
        ic_put_why(f);
        put('\n');
        return 0;
    }
    ic_putw(4);
    if lin {
        ic_put_lf(f, 1);
    } else {
        put_num(ic_cycles(ic_cyc[f]));
    }
    if v < SF_INF {
        ic_top(f);
    }
    put('\n');
    return 0;
}

// Function index f's three largest contributors (callees and loops, each
// times the trip bounds around it): " top <a> N, <b> N, <c> N".
fn ic_top(f: u64) -> u64 {
    if f >= MAX_FN {
        fail_at(1, 0);
    }
    ic_track = 1;
    ic_tn = 0;
    ic_rec_top(f);
    ic_track = 0;
    let n = ic_tn;
    if n > IC_TOP {
        n = IC_TOP;
    }
    let r = 0;
    while r < 3 fuel 3 {
        let best = IC_TOP;
        let bv = 0;
        let j = 0;
        while j < n fuel IC_TOP {
            if ic_tv[j] > bv {
                bv = ic_tv[j];
                best = j;
            }
            j = j + 1;
        }
        if best < IC_TOP {
            // a part is at most the whole (a call in an arm that leaves a
            // loop is noted at the loop's trips)
            if bv > ic_ins[f] {
                bv = ic_ins[f];
            }
            if r == 0 {
                ic_putw(5);
            } else {
                ic_putw(6);
            }
            let key = ic_tk[best];
            if (key & 1) == 1 {
                ic_putw(10);
                let t = key >> 1;
                if t < MAX_TOK {
                    put_num(tok_line[t]);
                }
            } else {
                sf_put_name(key >> 1);
            }
            put(' ');
            put_num(bv);
            ic_tv[best] = 0;
        }
        r = r + 1;
    }
    return 0;
}

// build0's rejection of a budget: "tl0c: error <code> line <line>" as
// fail_at writes it (fuzz_mut and the tests read a rejection's first line),
// then the function's insns line, out[k0, k1); exits 1.
fn ic_fail(code: u64, line: u64, k0: u64, k1: u64) -> ! {
    let i = 0;
    while i < 12 fuel 12 {
        err_put(err_head[i]);
        i = i + 1;
    }
    err_num(code);
    i = 0;
    while i < 6 fuel 6 {
        err_put(err_line[i]);
        i = i + 1;
    }
    err_num(line);
    err_put('\n');
    err_flush();
    if k1 > k0 && k1 <= OUT_CAP {
        write(2, out, k0, k1 - k0);
    }
    rt_fatal(1);
    return 0;
}

// After gen_program and sf_check: every @insns function's bound against its
// budget: 136 over it, 137 without one. A linear budget holds when the
// bound's form is within it coefficient by coefficient, or the constant
// bound is within its constant. In build0 (sf_rep 0) the error goes to
// stderr first, as every rejection's, then the failing function's line.
fn ic_check() -> u64 {
    if ic_nbud == 0 {
        return 0;
    }
    ic_prep();
    let n = n_fl;
    if n > MAX_FN {
        fail_at(1, 0);
    }
    let i = 0;
    while i < n fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let b1 = ic_bud[s];
        if b1 != 0 {
            ic_need(i);
            let b = b1 - 1;
            let lp = ic_budl[s];
            let v = ic_ins[i];
            let holds = v < SF_INF && v <= b;
            let unb = v >= SF_INF;
            if lp != 0 {
                if ic_lin_le(i, b, lp) {
                    holds = 1;
                }
                if ic_lok[i] != 0 {
                    unb = 0;
                }
            }
            if holds == 0 {
                let code = 136;
                if unb {
                    code = 137;
                    ic_nunb = sf_sadd(ic_nunb, 1);
                } else {
                    ic_nover = sf_sadd(ic_nover, 1);
                }
                if sf_rep == 0 && sf_quiet == 0 && sf_infer == 0 {
                    let k0 = n_out;
                    ic_line(i);
                    ic_fail(code, sf_fn_line(i), k0, n_out);
                }
                sf_viol(code, sf_fn_line(i));
            }
        }
        i = i + 1;
    }
    return 0;
}

// The call sites of @event functions (inlined ones too) in the code.
@total fn ic_nevents() -> u64 {
    let n = ic_n;
    if n > IC_CAP {
        n = IC_CAP;
    }
    let c = 0;
    let e = 0;
    while e < n fuel IC_CAP {
        let k = ic_ek[e];
        let a = ic_ea[e];
        if (k == IC_CALL || k == IC_INL) && a < SYM_CAP && ic_evf[a] != 0 {
            c = sf_sadd(c, 1);
        }
        e = e + 1;
    }
    return c;
}

// tlc check0's insns lines and summary (after ic_check); " events N" (the
// @event call sites) in a program with @event.
fn ic_report() -> u64 {
    if ic_nbud == 0 && ic_ncst == 0 && ic_nev == 0 && ic_njit == 0 {
        return 0;
    }
    let n = n_fl;
    if n > MAX_FN {
        fail_at(1, 0);
    }
    let i = 0;
    while i < n fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if ic_bud[s] != 0 {
            ic_line(i);
        }
        i = i + 1;
    }
    ic_putw(14);
    put_num(ic_nbud);
    ic_putw(15);
    put_num(ic_nover);
    ic_putw(16);
    put_num(ic_nunb);
    ic_putw(17);
    put_num(ic_ncst);
    if ic_njit != 0 {
        ic_putw(28);
        put_num(ic_njit);
    }
    if ic_nev != 0 {
        ic_putw(23);
        put_num(ic_nevents());
    }
    put('\n');
    flush();
    return 0;
}

// tlc build0 insns: the build's checks and code, then every function's
// bound, "fn <name> line L ins N cyc C top <a> N, <b> N, <c> N" (a linear
// bound with no constant one: "ins C + K * p cyc C' + K' * p"; ins inf and
// why when none).
var ic_mtxt: [u8; 96] = "mono \0 callee \0insnsck checked \0 violations \0 with_halt \0";
@total fn ic_putm(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 96 fuel 96 {
        if ic_mtxt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 96 && ic_mtxt[i] != 0 fuel 96 {
        put(ic_mtxt[i]);
        i = i + 1;
    }
    return 0;
}

// tlc build0 insnsck: the walk's self-check over every function. A bounded
// function's bound is at least each cost a reached call added to it, except
// where the call is on a path a call that never returns cuts (counted under
// with_halt: tests/insns_mono lists the expected ones, and a function wrongly
// taken as never returning shows up as a new one). One line per function
// whose bound is below a reached call's cost,
//     mono <fn> line L ins N callee <g> ins M
// then "insnsck checked C violations V with_halt H"; exit 1 when V > 0.
fn tl0c_insnsck() -> u64 {
    read_all();
    asm_reset();
    lx_init();
    t0_lex();
    t0_enum();
    t0_scope();
    decls();
    en_post();
    sf_check();
    sf_pv_final();
    gen_program();
    ic_prep();
    let n = n_fl;
    if n > MAX_FN {
        fail_at(1, 0);
    }
    let i = 0;
    let nc = 0;
    let nv = 0;
    let ns = 0;
    while i < n fuel MAX_FN {
        ic_need(i);
        if ic_ins[i] < SF_INF {
            nc = sf_sadd(nc, 1);
            if ic_mhalt[i] != 0 {
                ns = sf_sadd(ns, 1);
            }
            let g = ic_mono[i];
            if g != 0 && g <= SYM_CAP {
                nv = sf_sadd(nv, 1);
                ic_putm(0);
                sf_put_name(fl_sym[i]);
                ic_putw(1);
                put_num(sf_fn_line(i));
                ic_putw(2);
                put_num(ic_ins[i]);
                ic_putm(1);
                sf_put_name(g - 1);
                ic_putw(2);
                put_num(ic_monov[i]);
                put('\n');
            }
        }
        i = i + 1;
    }
    ic_putm(2);
    put_num(nc);
    ic_putm(3);
    put_num(nv);
    ic_putm(4);
    put_num(ns);
    put('\n');
    flush();
    return nv != 0;
}

fn tl0c_insns() -> u64 {
    read_all();
    asm_reset();
    lx_init();
    t0_lex();
    t0_enum();
    t0_scope();
    decls();
    en_post();
    sf_check();
    sf_pv_final();
    gen_program();
    ic_prep();
    let n = n_fl;
    if n > MAX_FN {
        fail_at(1, 0);
    }
    let i = 0;
    while i < n fuel MAX_FN {
        ic_need(i);
        let s = fl_sym[i];
        ic_putw(19);
        sf_put_name(s);
        ic_putw(1);
        put_num(sf_fn_line(i));
        ic_putw(2);
        if ic_ins[i] < SF_INF {
            put_num(ic_ins[i]);
            ic_putw(18);
            put_num(ic_cycles(ic_cyc[i]));
            ic_top(i);
        } else if ic_lok[i] != 0 {
            ic_put_lf(i, 0);
            ic_putw(18);
            ic_put_lf(i, 1);
        } else {
            ic_putw(7);
            ic_put_why(i);
        }
        put('\n');
        i = i + 1;
    }
    flush();
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
