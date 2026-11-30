// tl0c slot regions (docs/ARCHITECTURE.md, "tl0 safety: past bug classes
// as compile errors"): owners for the slots of shared scratch arrays such
// as secp256k1.tl's k6v, so that two modules' use of one slot fails to
// compile. The constant-time ECDH ladder once cleared k6v slots 37..39,
// which secp256k1_jit.tl keeps p, n and its argument words in, and the next
// ecrecover never finished its inversion.
//
//     @slots(A, N) const R = S;      R owns slots S .. S + N - 1 of A
//     @slots(A, N, P) const R = S;   R is a part of region P (its owner's
//                                    scratch: parts of one region may
//                                    overlap each other)
//     @slots(A, p, q, ...) fn f(...) f's parameters p, q, ... are slots
//                                    of A
//     @slots(A, p, B, q) fn f(...)   p is a slot of A and q one of B
//
// The checks (run with the others in sf_check, on by default):
//     96  two regions of A that are not parts of one another overlap
//     97  a part is not inside its region (or P is not a region of A)
//     98  R + K with a literal or const K at least R's N
//     99  a call passes a slot parameter of A a literal, or a const that
//         is not a region of A (or R + K for such a const)
//     100 a slot argument the check cannot follow (ow_ok) outside a
//         @trusted function
// Followed (ow_nck): a region R of A, R + K, R + any expression, the
// caller's own slot parameter of A (+ anything; its callers are checked)
// and a local let once from one of these and never assigned again. The
// rest, only in @trusted functions, is counted (ow_nun); the report's
// summary gives both as slot_args and slot_trusted.

const OW_CAP = 4096;
var ow_rn: [u64; OW_CAP];
var ow_ra: [u64; OW_CAP];
var ow_rs: [u64; OW_CAP];
var ow_rl: [u64; OW_CAP];
var ow_rp: [u64; OW_CAP];
var ow_rt: [u64; OW_CAP];
// OW_TOK1: guard bounds as named consts (check0 reads a const, not an expression, in a condition).
const OW_TOK1 = MAX_TOK - 1;

@capacity(OW_CAP, fatal) var ow_nr: u64;
var ow_fs: [u64; OW_CAP];
var ow_ft: [u64; OW_CAP];
@capacity(OW_CAP, fatal) var ow_nf: u64;
// Per symbol: its region + 1, its function's slot array + 1, and the slot
// parameter mask.
var ow_ri: [u64; SYM_CAP];
var ow_fa: [u64; SYM_CAP];
var ow_fm: [u64; SYM_CAP];
// A second array's slot parameters (@slots(A, p, B, q)).
var ow_fb: [u64; SYM_CAP];
var ow_fq: [u64; SYM_CAP];
var ow_nck: u64;
var ow_nun: u64;

// sf_attrs: @slots's "(" + 1 before the item at token j (const or fn).
@total fn ow_note(j: u64, p: u64) -> u64 {
    if ow_nr == OW_CAP || ow_nf == OW_CAP {
        t0_fail(45);
    }
    if j >= OW_TOK1 {
        fail_at(1, 0);
    }
    if sf_iskw(j, S_CONST) {
        ow_rn[ow_nr] = tok_val[j + 1];
        ow_rt[ow_nr] = p;
        ow_nr = ow_nr + 1;
    } else {
        ow_fs[ow_nf] = tok_val[j + 1];
        ow_ft[ow_nf] = p;
        ow_nf = ow_nf + 1;
    }
    return 0;
}

// The index of parameter name s in function token t's list, or SF_NONE.
@total fn ow_param(t0: u64, s: u64) -> u64 {
    let k = 0;
    let t = t0;
    let e = sf_find_p(t, P_LB);
    // The list ends at the "{" before the EOF token, so t + 1 is a token.
    while t < e && t < OW_TOK1 fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_COLON) {
            if tok_val[t] == s {
                return k;
            }
            if k >= MAX_TOK {
                fail_at(1, 0);
            }
            k = k + 1;
        }
        t = t + 1;
    }
    return SF_NONE;
}

// Region + 1 of the identifier at token t, or 0.
@total fn ow_rof(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT {
        return 0;
    }
    let v = tok_val[t];
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    return ow_ri[v];
}

// Whether token t names a const.
@total fn ow_iscn(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT {
        return 0;
    }
    let v = tok_val[t];
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    return cn_def[v] != 0;
}

// Read the regions' and the functions' attributes.
@total fn ow_read() -> u64 {
    let i = 0;
    while i < ow_nr fuel OW_CAP {
        // ow_note's token: the array's name, then "," and more before EOF.
        let t = ow_rt[i];
        if t >= OW_TOK1 {
            fail_at(1, 0);
        }
        tp = t;
        let line = tok_line[t];
        let a = tok_val[t];
        if a >= SYM_CAP {
            fail_at(1, 0);
        }
        if tok_kind[t] != TK_IDENT || gv_def[a] == 0 || !sf_isp(t + 1, P_COMMA) {
            fail_at(60, line);
        }
        tp = t + 2;
        let rn = ow_rn[i];
        if rn >= SYM_CAP {
            fail_at(1, 0);
        }
        ow_ra[i] = a;
        ow_rl[i] = ce_value(ce_expr(1));
        ow_rs[i] = cn_val[rn];
        ow_rp[i] = SF_NONE;
        if eat_p(P_COMMA) {
            ow_rp[i] = p_ident();
        }
        want_p(P_RP);
        if ow_ri[rn] != 0 || ow_rl[i] == 0 || ow_rs[i] > T0_U64_MAX - ow_rl[i] {
            fail_at(60, line);
        }
        ow_ri[rn] = i + 1;
        i = i + 1;
    }
    i = 0;
    while i < ow_nf fuel OW_CAP {
        let t = ow_ft[i];
        if t >= OW_TOK1 {
            fail_at(1, 0);
        }
        tp = t;
        let line = tok_line[t];
        let a = tok_val[t];
        let f = ow_fs[i];
        if a >= SYM_CAP || f >= SYM_CAP {
            fail_at(1, 0);
        }
        if tok_kind[t] != TK_IDENT || gv_def[a] == 0 || ow_fa[f] != 0 {
            fail_at(60, line);
        }
        let fi = sf_fi[f];
        if fi > MAX_FN {
            fail_at(1, 0);
        }
        tp = t + 1;
        ow_fa[f] = a + 1;
        // At most 64 slot parameters (k < 64 below); a 65th "," fails want_p.
        let n = 0;
        while n < 64 && eat_p(P_COMMA) fuel 64 {
            n = n + 1;
            let w = p_ident();
            if w >= SYM_CAP {
                fail_at(1, 0);
            }
            // f's function (none for a var ow_note took as one: no
            // attribute check catches that).
            if fi == 0 {
                fail_at(60, line);
            }
            let k = ow_param(fl_tok[fi - 1], w);
            // A parameter's name wins over a global array's.
            if gv_def[w] != 0 && k == SF_NONE {
                if ow_fb[f] != 0 || w == a {
                    fail_at(60, line);
                }
                ow_fb[f] = w + 1;
            } else {
                if k >= 64 {
                    fail_at(60, line);
                }
                if ow_fb[f] == 0 {
                    ow_fm[f] = ow_fm[f] | (1 << k);
                } else {
                    ow_fq[f] = ow_fq[f] | (1 << k);
                }
            }
        }
        want_p(P_RP);
        i = i + 1;
    }
    return 0;
}

@total fn ow_regions() -> u64 {
    let i = 0;
    while i < ow_nr fuel OW_CAP {
        let t = ow_rt[i];
        if t >= MAX_TOK {
            fail_at(1, 0);
        }
        let line = tok_line[t];
        // ow_read failed (60) on a region past the u64 range.
        let si = ow_rs[i];
        let li = ow_rl[i];
        if si > T0_U64_MAX - li {
            fail_at(1, 0);
        }
        let rp = ow_rp[i];
        if rp != SF_NONE {
            if rp >= SYM_CAP {
                fail_at(1, 0);
            }
            let q = ow_ri[rp];
            if q > OW_CAP {
                fail_at(1, 0);
            }
            if q == 0 {
                sf_viol(97, line);
            } else {
                let sq = ow_rs[q - 1];
                let lq = ow_rl[q - 1];
                if sq > T0_U64_MAX - lq {
                    fail_at(1, 0);
                }
                if ow_ra[q - 1] != ow_ra[i] || si < sq || si + li > sq + lq {
                    sf_viol(97, line);
                }
            }
        } else {
            let j = 0;
            while j < i fuel OW_CAP {
                let sj = ow_rs[j];
                let lj = ow_rl[j];
                if sj > T0_U64_MAX - lj {
                    fail_at(1, 0);
                }
                if ow_rp[j] == SF_NONE && ow_ra[j] == ow_ra[i] && si < sj + lj && sj < si + li {
                    sf_viol(96, line);
                    break;
                }
                j = j + 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

@total fn ow_tight(t: u64) -> u64 {
    return sf_isp(t, P_STAR) || sf_isp(t, P_SLASH) || sf_isp(t, P_PCT) || sf_isp(t, P_SHL) || sf_isp(t, P_SHR);
}

// A literal or const at t: its value, or SF_NONE.
@total fn ow_num(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        return tok_val[t];
    }
    if ow_iscn(t) {
        let v = tok_val[t];
        if v >= SYM_CAP {
            fail_at(1, 0);
        }
        return cn_val[v];
    }
    return SF_NONE;
}

// Whether token t names a slot parameter of array a of function i.
@total fn ow_pslot(i: u64, a: u64, t: u64) -> u64 {
    if i >= MAX_FN || t >= MAX_TOK {
        fail_at(1, 0);
    }
    let f = fl_sym[i];
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    let m = ow_fm[f];
    if ow_fb[f] == a + 1 {
        m = ow_fq[f];
    } else if ow_fa[f] != a + 1 {
        return 0;
    }
    if tok_kind[t] != TK_IDENT {
        return 0;
    }
    let k = ow_param(fl_tok[i], tok_val[t]);
    return k < 64 && ((m >> k) & 1) == 1;
}

// Whether token u of a body is an assignment v = ... of name v (not a
// let's). A body starts after its function's name, never at token 0.
@total fn ow_isset(u: u64, v: u64) -> u64 {
    if u >= MAX_TOK || u == 0 {
        fail_at(1, 0);
    }
    return tok_kind[u] == TK_IDENT && tok_val[u] == v && sf_isp(u + 1, P_EQ) && !(un_tk(u - 1) == TK_IDENT && un_tv(u - 1) == S_LET);
}

// The first token of local t's initializer in function i's body: its
// binding is the nearest let before t in a block around t, and nothing in
// the body assigns that name again; else SF_NONE.
@total fn ow_let(i: u64, t: u64) -> u64 {
    if i >= SF_FN || t >= MAX_TOK {
        fail_at(1, 0);
    }
    let v = tok_val[t];
    let u = sf_bs[i];
    let e = sf_be[i];
    while u < e && u < MAX_TOK fuel MAX_TOK {
        if ow_isset(u, v) {
            return SF_NONE;
        }
        u = u + 1;
    }
    return ow_bind(i, t);
}

// The first token of local t's initializer in function i's body, its
// binding the nearest let before t in a block around t (assigned again or
// not); else SF_NONE.
@total fn ow_bind(i: u64, t: u64) -> u64 {
    if i >= SF_FN || t >= MAX_TOK {
        fail_at(1, 0);
    }
    let v = tok_val[t];
    let b = sf_bs[i];
    // A body starts after its function's name, never at token 0.
    if b == 0 {
        fail_at(1, 0);
    }
    let u = t;
    let d = 0;
    // u < MAX_TOK falls by one a step, so k never reaches MAX_TOK.
    let k = 0;
    while k < MAX_TOK && u > b fuel MAX_TOK {
        k = k + 1;
        u = u - 1;
        if sf_isp(u, P_RB) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(u, P_LB) && d > 0 {
            d = d - 1;
        } else if d == 0 && tok_kind[u] == TK_IDENT && tok_val[u] == v && u > 0 && tok_kind[u - 1] == TK_IDENT && tok_val[u - 1] == S_LET {
            let w = u + 1;
            if sf_isp(w, P_COLON) {
                w = w + 2;
            }
            if sf_isp(w, P_EQ) {
                return w + 1;
            }
            return SF_NONE;
        }
    }
    return SF_NONE;
}

// Whether a slot argument of array a in tokens s..e of function i's body
// can be followed: a literal or const (99 unless a region of a), R + K or
// R + any expression (R a region of a; the offset is its owner's), i's own
// slot parameter of a alone or + anything (its callers are checked), or a
// local let once from one of these and never assigned again. A local
// assigned again stops it (ow_stop is then its token).
var ow_stop: u64;

@total fn ow_ok1(i: u64, a: u64, s0: u64, e0: u64, line: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    ow_stop = SF_NONE;
    let s = s0;
    let e = e0;
    let d = 0;
    while d < 8 fuel 8 {
        // s .. e is a nonempty argument or initializer inside the body.
        if e < s || s >= OW_TOK1 {
            fail_at(1, 0);
        }
        let n = e - s;
        let plus = n == 1 || sf_isp(s + 1, P_PLUS);
        if ow_pslot(i, a, s) && plus {
            return 1;
        }
        let lone = n == 1 || (n == 3 && sf_isp(s + 1, P_PLUS));
        if ow_rof(s) != 0 && n >= 3 && sf_isp(s + 1, P_PLUS) {
            lone = 1;
        }
        if lone && (tok_kind[s] == TK_NUM || ow_iscn(s)) {
            let r = ow_rof(s);
            if r > OW_CAP {
                fail_at(1, 0);
            }
            if r == 0 || ow_ra[r - 1] != a {
                sf_viol(99, line);
            }
            return 1;
        }
        if tok_kind[s] != TK_IDENT || !plus {
            return 0;
        }
        let v = ow_let(i, s);
        if v == SF_NONE {
            ow_stop = s;
            return 0;
        }
        s = v;
        e = ow_end(i, v);
        d = d + 1;
    }
    return 0;
}

// The end of the expression from token s in function i's body: its ";"
// (or the body's end).
@total fn ow_end(i: u64, s: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let e = s;
    let be = sf_be[i];
    // Each step moves e on by at least one token.
    let k = 0;
    while k < MAX_TOK && e < be && !sf_isp(e, P_SEMI) fuel MAX_TOK {
        k = k + 1;
        if sf_isp(e, P_LP) || sf_isp(e, P_LS) {
            e = sf_match(e);
        }
        e = e + 1;
    }
    if k >= MAX_TOK {
        fail_at(1, 0);
    }
    return e;
}

// ow_ok1, and a local assigned again (token t, ow_stop) is followed when
// its let's initializer and every value the body assigns it can be (by
// ow_ok1: one level, so a chain of such locals is not): it names one of
// those slots wherever it is read, as a branch per value would.
@total fn ow_ok(i: u64, a: u64, s0: u64, e0: u64, line: u64) -> u64 {
    if ow_ok1(i, a, s0, e0, line) {
        return 1;
    }
    let t = ow_stop;
    if t == SF_NONE || i >= SF_FN || t >= MAX_TOK {
        return 0;
    }
    let w = ow_bind(i, t);
    if w == SF_NONE || !ow_ok1(i, a, w, ow_end(i, w), line) {
        return 0;
    }
    let v = tok_val[t];
    let u = sf_bs[i];
    let be = sf_be[i];
    while u < be && u < OW_TOK1 fuel MAX_TOK {
        if ow_isset(u, v) {
            let r = u + 2;
            if !ow_ok1(i, a, r, ow_end(i, r), line) {
                return 0;
            }
        }
        u = u + 1;
    }
    return 1;
}

// A slot argument (ow_ok): one that cannot be followed is 100 outside
// @trusted functions, where it is counted.
@total fn ow_arg(i: u64, a: u64, s: u64, e: u64, line: u64) -> u64 {
    if ow_ok(i, a, s, e, line) {
        let n = ow_nck;
        if n >= T0_U64_MAX {
            fail_at(1, 0);
        }
        ow_nck = n + 1;
        return 0;
    }
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let f = fl_sym[i];
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    if (sf_attr[f] & SF_A_TRUSTED) == 0 {
        sf_viol(100, line);
    }
    let n = ow_nun;
    if n >= T0_U64_MAX {
        fail_at(1, 0);
    }
    ow_nun = n + 1;
    return 0;
}

// Calls with slot parameters, and R + K, in function i's body.
@total fn ow_body(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[i];
    let e = sf_be[i];
    // A body starts after its function's name, never at token 0.
    if t == 0 {
        fail_at(1, 0);
    }
    while t < e && t < MAX_TOK fuel MAX_TOK {
        let r0 = ow_rof(t);
        if r0 != 0 && sf_isp(t + 1, P_PLUS) && !ow_tight(t - 1) && !ow_tight(t + 3) {
            if r0 > OW_CAP {
                fail_at(1, 0);
            }
            let k = ow_num(t + 2);
            let r = r0 - 1;
            if k != SF_NONE && k >= ow_rl[r] {
                sf_viol(98, tok_line[t]);
            }
        }
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
            let f = tok_val[t];
            if f >= SYM_CAP {
                fail_at(1, 0);
            }
            let fa = ow_fa[f];
            if fa != 0 && fn_def[f] != 0 {
                let a = fa - 1;
                let m = ow_fm[f];
                let q = ow_fq[f];
                let close = sf_match(t + 1);
                let s = t + 2;
                let k = 0;
                let u = s;
                // Each step moves u on by at least one token.
                let n = 0;
                while n < MAX_TOK && u <= close fuel MAX_TOK {
                    n = n + 1;
                    if u == close || sf_isp(u, P_COMMA) {
                        if k < 64 && ((m >> k) & 1) == 1 && u > s {
                            ow_arg(i, a, s, u, tok_line[t]);
                        } else if k < 64 && ((q >> k) & 1) == 1 && u > s {
                            // q's bits are set only with a second array.
                            let fb = ow_fb[f];
                            if fb == 0 {
                                fail_at(1, 0);
                            }
                            ow_arg(i, fb - 1, s, u, tok_line[t]);
                        }
                        if k >= MAX_TOK {
                            fail_at(1, 0);
                        }
                        k = k + 1;
                        s = u + 1;
                    } else if sf_isp(u, P_LP) || sf_isp(u, P_LS) {
                        u = sf_match(u);
                    }
                    u = u + 1;
                }
                if n >= MAX_TOK {
                    fail_at(1, 0);
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

@total fn ow_check() -> u64 {
    if ow_nr == 0 && ow_nf == 0 {
        return 0;
    }
    let save = tp;
    ow_read();
    tp = save;
    ow_regions();
    let i = 0;
    while i < n_fl fuel SF_FN {
        ow_body(i);
        i = i + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
