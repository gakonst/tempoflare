// tl0c capacity checks (docs/ARCHITECTURE.md, "tl0 safety: past bug
// classes as compile errors"): a fixed-capacity buffer's fill counter
// carries its bound and its overflow policy in its declaration,
//
//     @capacity(N, full) var tc_n: u64;     // N a literal or const
//
// and safety.tl's interval prover tracks the counter like a local in every
// function (in [0, N] on entry and after every call, which may change it),
// so the room check an insert needs is the one the code already writes:
//
//     if tc_n == TC_CAP { return CAP_FULL; }   // or if tc_n < TC_CAP { .. }
//     tc_n = tc_n + 1;
//
//     73  a store to a @capacity counter not proven to keep it at most N (an
//         insert without a room check, or one the check does not cover)
//     74  an increment in a function that does not carry out the declared
//         policy for a full buffer: full, the function is @must (its caller
//         has to handle the full result, error 64 otherwise); fatal, the
//         function calls exit or a function that never returns (one that
//         exits, or traps by dividing by 0: a deliberate halt, counted in
//         the report);
//         drop needs nothing (the insert is shed on purpose); evict, a
//         ring: the function also evicts (stores x = x - ..., dropping
//         the oldest record), so 73 proves the slot it writes is dead
//         rather than a live record it would overwrite
//     76  a global u64 that a function increments by a literal and compares
//         with a const: a fill counter without @capacity, so every fixed
//         capacity in a program is declared, not only the annotated ones
//
// tlc check0 prints "capacity vars V inserts I fatal F" after its summary
// when the program declares a @capacity counter.

const CY_MAX = 1024;
var cy_n: [u64; SYM_CAP];
var cy_pol: [u8; SYM_CAP];
var cy_line: [u64; SYM_CAP];
var cy_list: [u64; CY_MAX];
@capacity(CY_MAX, fatal) var cy_nv: u64;
var cy_pn: u64;
var cy_pp: u64;
var cy_ps: u64;                // a bound named by a const: its symbol + 1
var cy_ns: [u64; SYM_CAP];
var cy_ins: u64;
var cy_fat: u64;
var cy_tru: u64;
// 76 stops build0: every program declares its counters (check0 lists
// them too).
const CY_STRICT = 1;
var cy_die: [u8; SF_FN];        // the function never returns: it exits or traps
var cy_bang: [u8; SF_FN];       // the function is declared "fn f(..) -> !"
// The @capacity counters a function may store, itself or through a callee: bit
// k of cy_wa (k < 64) or cy_wb (k - 64 < 64) for the counter cy_list[k];
// cy_wo when it stores one past the 128th or calls through a pointer.
var cy_wa: [u64; SF_FN];
var cy_wb: [u64; SF_FN];
var cy_wo: [u8; SF_FN];
var cy_ix: [u64; SYM_CAP];
var cy_words: [u8; 32] = "full fatal drop trusted evict ";
var cy_txt: [u8; 48] = "capacity vars \0 inserts \0 fatal \0 trusted \0";

// The policy word symbol s spells (1 full, 2 fatal, 3 drop, 4 trusted,
// 5 evict), or 0.
@total fn cy_word(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let st = sym_start[s];
    if st >= POOL_CAP {
        fail_at(1, 0);
    }
    let i = 0;
    let w = 1;
    let ws = 0;
    while i < 32 fuel 32 {
        let c = cy_words[i];
        if c == 0 {
            return 0;
        }
        if c == ' ' {
            // ws is the word's start, at most i; w counts words, at most i + 1.
            if ws > i || w > 32 {
                fail_at(1, 0);
            }
            let wn = i - ws;
            if wn == n {
                let k = 0;
                let j = ws;
                let q = st;
                while k < wn && j < 32 && q < POOL_CAP && sym_pool[q] == cy_words[j] fuel 32 {
                    k = k + 1;
                    j = j + 1;
                    q = q + 1;
                }
                if k == n {
                    return w;
                }
            }
            w = w + 1;
            ws = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Pass 1, after "@capacity": "(N, policy)".
@total fn cy_attr() -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    // A const name may be declared later in the program: cy_check reads it.
    let v = 0;
    cy_ps = 0;
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_COMMA) {
        let c = tok_val[t];
        if c >= SYM_CAP {
            fail_at(1, 0);
        }
        cy_ps = c + 1;
        tp = t + 1;
    } else {
        v = ce_value(ce_expr(1));
    }
    want_p(P_COMMA);
    let u = tp;
    if u >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[u] != TK_IDENT {
        t0_fail(60);
    }
    let p = cy_word(tok_val[u]);
    if p == 0 || v == T0_U64_MAX {
        t0_fail(60);
    }
    tp = u + 1;
    want_p(P_RP);
    cy_pn = v + 1;
    cy_pp = p;
    return 0;
}

// The var item name's @capacity.
fn cy_attr_var(name: u64) -> u64 {
    if cy_pn != 0 {
        if cy_nv == CY_MAX {
            t0_fail(45);
        }
        // cy_pp is a policy word (1..5); tp is past the var's name.
        let pp = cy_pp;
        let t = tp;
        if pp > 255 || t == 0 || t > MAX_TOK {
            fail_at(1, 0);
        }
        cy_n[name] = cy_pn;
        cy_pol[name] = pp;
        cy_ns[name] = cy_ps;
        cy_line[name] = tok_line[t - 1];
        cy_list[cy_nv] = name;
        cy_nv = cy_nv + 1;
    }
    cy_pn = 0;
    cy_pp = 0;
    cy_ps = 0;
    return 0;
}

// Every @capacity counter is back in [0, N]: at a function's entry, after a
// call to a user function (which may insert or reset).
@total fn cy_reset() -> u64 {
    let i = 0;
    while i < cy_nv fuel CY_MAX {
        let s = cy_list[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let c = cy_n[s];
        if c == 0 {
            fail_at(1, 0);
        }
        sf_set(s, 1, 0, c - 1);
        i = i + 1;
    }
    return 0;
}

// The largest value s holds once an assignment left it unknown (safety.tl's
// havoc): N for a @capacity counter, which every store keeps.
@total fn cy_hi(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let c = cy_n[s];
    if c != 0 {
        return c - 1;
    }
    return T0_U64_MAX;
}

@total fn cy_dies_at(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT || !sf_isp(t + 1, P_LP) {
        return 0;
    }
    let s = tok_val[t];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if s == S_EXIT {
        return 1;
    }
    // syscall6(60, ...) and syscall6(231, ...): exit and exit_group.
    if s == S_SYSCALL6 && t <= MAX_TOK - 3 && tok_kind[t + 2] == TK_NUM && (tok_val[t + 2] == 60 || tok_val[t + 2] == 231) && sf_isp(t + 3, P_COMMA) {
        return 1;
    }
    // sf_fi holds a function's index + 1.
    let fi = sf_fi[s];
    if fi > SF_FN {
        fail_at(1, 0);
    }
    return fi != 0 && cy_die[fi - 1] != 0;
}

// Whether tokens b..e call exit or a function that never returns.
fn cy_calls_exit(b: u64, e: u64) -> u64 {
    let t = b;
    while t < e fuel MAX_TOK {
        if cy_dies_at(t) {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

var cy_jlo: u64;
var cy_jhi: u64;

// The first @capacity counter tokens b..e store, as its symbol + 1, or 0.
@total fn cy_first(b: u64, e: u64) -> u64 {
    if b == 0 {
        fail_at(1, 0);
    }
    // With no counter declared nothing is found: return at once when no
    // token it reads names a symbol past SYM_CAP (sf_tt_big).
    if sf_tt_ok != 0 && cy_nv == 0 && sf_tt_big == 0 && e <= sf_tt_lim {
        return 0;
    }
    // Only the tokens that may be stores (tl0c/safety.tl sf_nxt).
    let t = sf_nxt(b);
    let q = 0;
    while t < T0_TOK1 && t + 1 < e && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        if t == 0 {
            fail_at(1, 0);
        }
        if tok_kind[t] == TK_IDENT {
            let s = tok_val[t];
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && cy_n[s] != 0 && cy_pol[s] != 4 {
                return s + 1;
            }
        }
        t = sf_nxt(t + 1);
    }
    return 0;
}

// Widen [cy_jlo, cy_jhi] by counter jx's interval here (jx symbol + 1).
@total fn cy_join(jx: u64) -> u64 {
    if jx == 0 {
        return 0;
    }
    let x = jx - 1;
    if x >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_loc[x] == 0 {
        cy_jlo = 0;
        cy_jhi = cy_hi(x);
        return 0;
    }
    cy_jlo = sf_min(cy_jlo, sf_vlo[x]);
    cy_jhi = sf_max(cy_jhi, sf_vhi[x]);
    return 0;
}

// Whether tokens b..e evict from ring counter x: a store "x = x - ...".
@total fn cy_evicts(x: u64, b: u64, e: u64) -> u64 {
    let t = b;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    while t < e && t + 3 < e fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && tok_val[t] == x && sf_isp(t + 1, P_EQ) && tok_kind[t + 2] == TK_IDENT && tok_val[t + 2] == x && sf_isp(t + 3, P_MINUS) {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// safety.tl's statement "x = ...;" at token t gave x a value of at most hi:
// 73 and 74 for a @capacity counter.
@total fn cy_store(x: u64, t: u64, hi: u64, line: u64) -> u64 {
    if x >= SYM_CAP || t >= MAX_TOK {
        fail_at(1, 0);
    }
    let c = cy_n[x];
    if c == 0 {
        return 0;
    }
    if cy_pol[x] == 4 {
        if sf_quiet == 0 {
            let n = cy_tru;
            if n >= T0_U64_MAX {
                fail_at(1, 0);
            }
            cy_tru = n + 1;
        }
        return 0;
    }
    if hi > c - 1 {
        sf_viol(73, line);
    }
    // t + 2 and t + 3 are inside the statement "x = ...;".
    if !(un_tk(t + 2) == TK_IDENT && un_tv(t + 2) == x && sf_isp(t + 3, P_PLUS)) {
        return 0;
    }
    if sf_quiet == 0 {
        let n = cy_ins;
        if n >= T0_U64_MAX {
            fail_at(1, 0);
        }
        cy_ins = n + 1;
    }
    let p = cy_pol[x];
    // sf_cur is the function being walked.
    let i = sf_cur;
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let f = fl_sym[i];
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    if p == 1 && (sf_attr[f] & SF_A_MUST) == 0 {
        sf_viol(74, line);
    }
    if p == 5 && cy_evicts(x, sf_bs[i], sf_be[i]) == 0 {
        sf_viol(74, line);
    }
    if p == 2 {
        if cy_calls_exit(sf_bs[i], sf_be[i]) == 0 {
            sf_viol(74, line);
        } else if sf_quiet == 0 {
            let n = cy_fat;
            if n >= T0_U64_MAX {
                fail_at(1, 0);
            }
            cy_fat = n + 1;
        }
    }
    return 0;
}

fn cy_iscmp(t: u64) -> u64 {
    let p = tok_val[t];
    return tok_kind[t] == TK_P && (p == P_EQEQ || p == P_NE || p == P_LT || p == P_LE || p == P_GT || p == P_GE);
}

// Whether tokens b..e compare global g with a const (g op C or C op g).
fn cy_cmp_const(g: u64, b: u64, e: u64) -> u64 {
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = b + 2;
    while t < MAX_TOK && t + 2 < e fuel MAX_TOK {
        if cy_iscmp(t) {
            let l = t - 1;
            let r = t + 1;
            if tok_kind[l] == TK_IDENT && tok_kind[r] == TK_IDENT && !sf_isp(l - 1, P_DOT) && !sf_isp(r + 1, P_DOT) && !sf_isp(r + 1, P_LS) && !sf_isp(r + 1, P_LP) && !sf_isp(r + 1, P_PLUS) && !sf_isp(r + 1, P_MINUS) && !sf_isp(r + 1, P_STAR) && !sf_isp(r + 1, P_SLASH) && !sf_isp(r + 1, P_PCT) {
                let a = tok_val[l];
                let c = tok_val[r];
                if a >= SYM_CAP || c >= SYM_CAP {
                    fail_at(1, 0);
                }
                if (a == g && cn_def[c] && !sf_isp(l - 1, P_PLUS) && !sf_isp(l - 1, P_MINUS) && !sf_isp(l - 1, P_STAR)) || (c == g && cn_def[a] && !sf_isp(l - 1, P_PLUS) && !sf_isp(l - 1, P_MINUS) && !sf_isp(l - 1, P_STAR)) {
                    return 1;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// 76: in function i, a statement "g = g + K;" (K a literal) of a global
// u64 g without @capacity that the function also compares with a const.
fn cy_scan(i: u64) -> u64 {
    let b = sf_bs[i];
    let e = sf_be[i];
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = b + 1;
    while t < MAX_TOK && t + 5 < e fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_EQ) && tok_kind[t + 2] == TK_IDENT && tok_val[t + 2] == tok_val[t] && sf_isp(t + 3, P_PLUS) && tok_kind[t + 4] == TK_NUM && sf_isp(t + 5, P_SEMI) && (sf_isp(t - 1, P_SEMI) || sf_isp(t - 1, P_LB) || sf_isp(t - 1, P_RB)) {
            let g = tok_val[t];
            if g >= SYM_CAP {
                fail_at(1, 0);
            }
            if gv_def[g] && cy_n[g] == 0 && sf_vrng[g] == 0 {
                let ty = gv_ty[g];
                if ty >= MAX_TY {
                    fail_at(1, 0);
                }
                if ty_kind[ty] == TYK_U64 && cy_cmp_const(g, b, e) && (CY_STRICT || sf_rep) {
                    sf_viol(76, tok_line[t]);
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether token t, a divisor in function i, is always 0: the literal 0, or
// a local declared "let z = 0;" at the top level of i's body (brace depth 1,
// before t) that nothing stores again.
@total fn cy_zero(i: u64, t: u64) -> u64 {
    if i >= SF_FN || t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        return tok_val[t] == 0;
    }
    if tok_kind[t] != TK_IDENT {
        return 0;
    }
    let s = tok_val[t];
    let b = sf_bs[i];
    let e = sf_be[i];
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    let k = b + 1;
    let d = 1;
    let init = 0;
    while k < e && k < MAX_TOK fuel MAX_TOK {
        // The body's braces nest: d stays in [1, k].
        if sf_isp(k, P_LB) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(k, P_RB) {
            if d == 0 {
                fail_at(1, 0);
            }
            d = d - 1;
        }
        if tok_kind[k] == TK_IDENT && tok_val[k] == s && !sf_isp(k - 1, P_DOT) {
            if sf_iskw(k - 1, S_LET) {
                if init || d != 1 || k > t || !sf_isp(k + 1, P_EQ) || un_tk(k + 2) != TK_NUM || un_tv(k + 2) != 0 || !sf_isp(k + 3, P_SEMI) {
                    return 0;
                }
                init = 1;
            } else if sf_isp(k + 1, P_EQ) {
                return 0;
            }
        }
        k = k + 1;
    }
    return init;
}

// Whether function i never returns: a top-level statement of its body (brace
// depth 1, before any return) is a call to exit or to such a function,
// returns the result of one, or traps: ends in a division (/ or %) by a
// divisor that is always 0 (cy_zero) and has no && or || that could skip it.
@total fn cy_die_fn(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let b = sf_bs[i];
    let e = sf_be[i];
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = b + 1;
    let d = 1;
    let first = 1;
    let ret = 0;
    let sc = 0;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && tok_val[t] == S_RETURN {
            if d != 1 || !first {
                return 0;
            }
            // "return f(..);" of a function that never returns never returns.
            if cy_dies_at(t + 1) {
                return 1;
            }
            ret = 1;
        }
        // The body's braces nest: d stays in [1, t].
        if sf_isp(t, P_LB) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(t, P_RB) {
            if d == 0 {
                fail_at(1, 0);
            }
            d = d - 1;
        }
        if sf_isp(t, P_ANDAND) || sf_isp(t, P_OROR) {
            sc = 1;
        }
        if d == 1 && sc == 0 && (sf_isp(t, P_SLASH) || sf_isp(t, P_PCT)) && sf_isp(t + 2, P_SEMI) && cy_zero(i, t + 1) {
            return 1;
        }
        if d == 1 && first && cy_dies_at(t) {
            return 1;
        }
        if ret && sf_isp(t, P_SEMI) {
            return 0;
        }
        first = sf_isp(t, P_SEMI) || sf_isp(t, P_RB) || sf_isp(t, P_LB);
        if first {
            sc = 0;
        }
        t = t + 1;
    }
    return 0;
}

// Function i's own stores to @capacity counters (and calls through a pointer).
@total fn cy_wr_fn(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let b = sf_bs[i];
    let e = sf_be[i];
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = b + 1;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT {
            let v = tok_val[t];
            if v >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && cy_n[v] != 0 {
                // cy_check numbered every counter (cy_n != 0) in cy_ix.
                let ix = cy_ix[v];
                if ix == 0 {
                    fail_at(1, 0);
                }
                let k = ix - 1;
                if k < 64 {
                    cy_wa[i] = cy_wa[i] | (1 << k);
                } else if k < 128 {
                    cy_wb[i] = cy_wb[i] | (1 << (k - 64));
                } else {
                    cy_wo[i] = 1;
                }
            }
        }
        if tok_kind[t] == TK_IDENT && tok_val[t] == S_CALL2 && sf_isp(t + 1, P_LP) {
            cy_wo[i] = 1;
            cy_wa[i] = T0_U64_MAX;
            cy_wb[i] = T0_U64_MAX;
        }
        t = t + 1;
    }
    return 0;
}

// A condition's facts (safety.tl sf_assume): its tokens run left to right,
// so a fact about counter x read at or after cy_clb no longer holds once a
// call later in the same condition (before cy_cle) may store x: the call's
// havoc ran while the condition was walked, before the facts are assumed.
var cy_clb: u64;
var cy_cle: u64;

// Whether a fact about x in the current condition is stale (0 outside one).
@total fn cy_stale(x: u64) -> u64 {
    if x >= SYM_CAP {
        fail_at(1, 0);
    }
    if cy_cle == 0 || cy_n[x] == 0 {
        return 0;
    }
    // cy_check numbered every counter (cy_n != 0) in cy_ix.
    let ix = cy_ix[x];
    if ix == 0 {
        fail_at(1, 0);
    }
    let k = ix - 1;
    let t = cy_clb;
    let e = cy_cle;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
            let v = tok_val[t];
            if v == S_CALL2 {
                return 1;
            }
            if v >= SYM_CAP {
                fail_at(1, 0);
            }
            let fi = sf_fi[v];
            if fi > SF_FN {
                fail_at(1, 0);
            }
            if fi != 0 {
                let j = fi - 1;
                let w = cy_wo[j];
                if k < 64 {
                    w = (cy_wa[j] >> k) & 1;
                } else if k < 128 {
                    w = (cy_wb[j] >> (k - 64)) & 1;
                }
                if w != 0 {
                    return 1;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// After a call to function j: the counters it may store are back in [0, N].
fn cy_after(j: u64) -> u64 {
    let k = 0;
    while k < cy_nv fuel CY_MAX {
        let w = cy_wo[j];
        if k < 64 {
            w = (cy_wa[j] >> k) & 1;
        } else if k < 128 {
            w = (cy_wb[j] >> (k - 64)) & 1;
        }
        if w != 0 {
            // Every counter's bound + 1 is at least 1 (cy_attr, cy_check).
            let s = cy_list[k];
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            let c = cy_n[s];
            if c == 0 {
                fail_at(1, 0);
            }
            sf_set(s, 1, 0, c - 1);
        }
        k = k + 1;
    }
    return 0;
}

// Before the walks: every @capacity is on a u64 scalar (60), and 76 in every
// function.
fn cy_check() -> u64 {
    let i = 0;
    while i < cy_nv fuel CY_MAX {
        let s = cy_list[i];
        if gv_def[s] == 0 || ty_kind[gv_ty[s]] != TYK_U64 {
            fail_at(60, cy_line[s]);
        }
        let ns = cy_ns[s];
        if ns != 0 {
            // cy_attr's const symbol + 1.
            let c = ns - 1;
            if c >= SYM_CAP {
                fail_at(1, 0);
            }
            let cv = cn_val[c];
            if cn_def[c] == 0 || cv == T0_U64_MAX {
                fail_at(60, cy_line[s]);
            }
            cy_n[s] = cv + 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < cy_nv fuel CY_MAX {
        cy_ix[cy_list[i]] = i + 1;
        i = i + 1;
    }
    i = 0;
    while i < n_fl fuel SF_FN {
        cy_wr_fn(i);
        i = i + 1;
    }
    // Each round carries every bit one more edge along the call graph, so
    // the rounds stop within n_fl (r never reaches SF_FN with more set).
    let more = 1;
    let r = 0;
    while more && r < SF_FN fuel SF_FN {
        r = r + 1;
        more = 0;
        i = 0;
        while i < n_fl fuel SF_FN {
            // Function i's edges are sf_edge[ef .. ef + en], inside sf_ne.
            let en = sf_en[i];
            let ef = sf_ef[i];
            if en > SF_MAXE || ef > SF_MAXE {
                fail_at(1, 0);
            }
            let e = 0;
            while e < en fuel SF_MAXE {
                let x = ef + e;
                if x >= SF_MAXE {
                    fail_at(1, 0);
                }
                let c = sf_edge[x];
                let a = cy_wa[i] | cy_wa[c];
                let b = cy_wb[i] | cy_wb[c];
                let o = cy_wo[i] | cy_wo[c];
                if a != cy_wa[i] || b != cy_wb[i] || o != cy_wo[i] {
                    cy_wa[i] = a;
                    cy_wb[i] = b;
                    cy_wo[i] = o;
                    more = 1;
                }
                e = e + 1;
            }
            i = i + 1;
        }
    }
    if more {
        fail_at(1, 0);
    }
    let k = 0;
    more = 1;
    while more && k < 16 fuel 16 {
        more = 0;
        i = 0;
        while i < n_fl fuel SF_FN {
            if cy_die[i] == 0 && cy_die_fn(i) {
                cy_die[i] = 1;
                more = 1;
            }
            i = i + 1;
        }
        k = k + 1;
    }
    // fn f() -> ! (tl0c/lex.tl ds0_fn): f never returns, by the rule above (183).
    ds0_never_check();
    i = 0;
    while i < n_fl fuel SF_FN {
        cy_scan(i);
        i = i + 1;
    }
    return 0;
}

@total fn cy_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 48 fuel 48 {
        if cy_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 48 && cy_txt[i] != 0 fuel 48 {
        put(cy_txt[i]);
        i = i + 1;
    }
    return 0;
}

// check0's line after the summary.
@total fn cy_report() -> u64 {
    if cy_nv == 0 {
        return 0;
    }
    cy_putw(0);
    put_num(cy_nv);
    cy_putw(1);
    put_num(cy_ins);
    cy_putw(2);
    put_num(cy_fat);
    cy_putw(3);
    put_num(cy_tru);
    sf_putw(24);
    return 0;
}
// The sugar "fn f() -> !" (tl0c/lex.tl, ds0_fn) is "fn f() -> u64" whose
// body never returns by cy_die_fn's rule: a top-level call of exit or of a
// function that never returns, or a trap. Error 183 at f's name otherwise.
@total fn ds0_never_check() -> u64 {
    let r = 0;
    while r < ds0_nnv && r < DS_NV fuel DS_NV {
        let i = 0;
        while i < n_fl && i < SF_FN fuel SF_FN {
            let s = fl_sym[i];
            let t = fl_tok[i];
            let n = ds0_nvl[r];
            if s < SYM_CAP && t > 0 && t <= MAX_TOK && n <= 4096 && sym_len[s] == n && tok_line[t - 1] == ds0_nvline[r] {
                let b = sym_start[s];
                let o = ds0_nvo[r];
                let k = 0;
                while k < n && b < POOL_CAP && o < DS_NVB fuel 4096 {
                    let q1 = b + k;
                    let q2 = o + k;
                    if q1 >= POOL_CAP || q2 >= DS_NVB || sym_pool[q1] != ds0_nvb[q2] {
                        break;
                    }
                    k = k + 1;
                }
                if k == n {
                    cy_bang[i] = 1;
                    if cy_die[i] == 0 {
                        sf_viol(183, ds0_nvline[r]);
                    }
                }
            }
            i = i + 1;
        }
        r = r + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
