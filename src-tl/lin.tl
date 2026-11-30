// Linear forms over sizes, and their parser and check (docs/HILLCLIMB.md,
// "Implemented: aara"): the shared core of tl-ledger's cost clauses
// (aara.tl) and of tl0c's linear @insns/@cost budgets. It reads rt.tl's
// source buffer and output and proves with prover.tl (num.tl's I512
// slots); it uses no lexer, parser or checker table, so any compiler
// built on rt.tl and prover.tl can link it.
//
// Forms. A form is c + k_0 * x_0 + .. + k_15 * x_15 over the sizes x_i of
// one function or op (a list's length, a walk's, a u64 parameter): form
// f's constant is ln_c[f] and its coefficients ln_k[f * LN_NS + i], each
// at most LN_INF (2^40), where the arithmetic saturates. LN_NF forms; the
// caller numbers them.
//   ln_clear(f)            f = 0
//   ln_copy(d, a)          d = a
//   ln_add(d, a)           d = d + a (each coefficient, saturating)
//   ln_max(d, a)           d = the coefficient-wise larger of d and a
//                          (an upper bound of both, the sizes being >= 0)
//   ln_scale(f, m)         f = m * f
//   ln_add_c(f, n)         c += n
//   ln_add_k(f, i, n)      k_i += n
// The box. Sizes 0 .. ln_nb - 1 range over 0 <= x_i <= ln_bn[i] (LN_INF:
// unbounded), and ln_nms/ln_nme name each (a span of src):
//   ln_box(n)              n sizes, each unbounded and unnamed
//   ln_bound(i, n)         x_i <= n
//   ln_name(i, s, e)       x_i is named src[s..e]
//   ln_ge(a, b)            1 if prover.tl's Fourier-Motzkin proves
//                          a(x) - b(x) >= 0 for every x in the box (exact:
//                          a form's least value over a box is at a corner)
//   ln_put(f, w)           print "C + K * NAME .." (w 1: "K * len(NAME)"),
//                          C always, each nonzero term in size order
//
// Parsing. ln_parse_form(s, e) reads a form at src[s], ln_parse_clause(s, e)
// a clause whose '(' is at src[s], neither past e, skipping spaces, tabs,
// newlines and // comments as the lexers do:
//   clause := '(' WORD form { ',' WORD form } ')'
//   form   := term { '+' term }
//   term   := factor { '*' factor }
//   factor := NUMBER | NAME | 'len' '(' NAME ')'
// NUMBER is decimal, at most 12 digits, below LN_INF; NAME and WORD are
// identifiers. They resolve no name: each term goes to the term table,
// ln_to[t] its offset, ln_tc[t] the product of its numbers (1 with none),
// ln_tnn[t] how many there are and ln_tn2[t] the offset of the second
// (LN_NIL with fewer than two); its atoms, NAME or len(NAME) (at most
// LN_TA), at t * LN_TA + j: ln_tna[t] their count, ln_as/ln_ae the name's
// span, ln_al 1 for len(NAME), ln_ao the factor's offset. A clause's entries go to ln_ews,
// ln_ewe (the WORD's span) and ln_et0, ln_ent (its terms). Each returns
// LN_OK, with ln_end past what it read, or an error (LN_E_SYNTAX,
// LN_E_NUM a number that is not one, LN_E_FULL past a table) with ln_eoff
// the offset where it stopped. Everything read before an error stays in
// the tables, the term it cut short too (its factors so far), so a caller
// that resolves entries and terms in order and then reports the error
// reports the first problem in source order. The caller maps words to its
// resources and atoms to its sizes and fills forms with ln_add_c and
// ln_add_k: aara.tl takes len(X) of a list or walk of the op and at most
// one number and one atom a term; tl0c names a parameter.

const LN_INF = 1099511627776;
const LN_NIL = 18446744073709551615;
const LN_NS = 16;
const LN_NS2 = 32;
const LN_NF = 32;
const LN_NFS = 512;
const LN_MAXT = 256;
const LN_TA = 4;
const LN_MAXTA = 1024;
const LN_MAXF = 8;
const LN_MAXE = 64;
const LN_OK = 0;
const LN_E_SYNTAX = 1;
const LN_E_NUM = 2;
const LN_E_FULL = 3;

var ln_c: [u64; LN_NF];
var ln_k: [u64; LN_NFS];
var ln_nb: u64;
var ln_bn: [u64; LN_NS];
var ln_nms: [u64; LN_NS];
var ln_nme: [u64; LN_NS];

// The term table.
var ln_nt: u64;
var ln_tc: [u64; LN_MAXT];
var ln_tnn: [u64; LN_MAXT];
var ln_tn2: [u64; LN_MAXT];
var ln_tna: [u64; LN_MAXT];
var ln_to: [u64; LN_MAXT];
var ln_as: [u64; LN_MAXTA];
var ln_ae: [u64; LN_MAXTA];
var ln_al: [u64; LN_MAXTA];
var ln_ao: [u64; LN_MAXTA];
// A clause's entries.
var ln_ne: u64;
var ln_ews: [u64; LN_MAXE];
var ln_ewe: [u64; LN_MAXE];
var ln_et0: [u64; LN_MAXE];
var ln_ent: [u64; LN_MAXE];
// Results: past what was read; where an error stopped; a number's value;
// where the last term or form ended (spaces after it skipped).
var ln_end: u64;
var ln_eoff: u64;
var ln_nv: u64;
var ln_pos: u64;

// ---- saturating arithmetic ----

@total fn ln_sat_add(a: u64, b: u64) -> u64 {
    if a >= LN_INF || b >= LN_INF {
        return LN_INF;
    }
    let s = a + b;
    if s >= LN_INF {
        return LN_INF;
    }
    return s;
}

@total fn ln_sat_mul(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 {
        return 0;
    }
    if a >= LN_INF || b >= LN_INF {
        return LN_INF;
    }
    // a, b < 2^40: a product past LN_INF is caught before it can wrap
    if a > LN_INF / b {
        return LN_INF;
    }
    let p = a * b;
    if p >= LN_INF {
        return LN_INF;
    }
    return p;
}

// ---- forms ----

@total fn ln_clear(f: u64) -> u64 {
    if f >= LN_NF {
        rt_fatal(1);
        return 0;
    }
    ln_c[f] = 0;
    let i = 0;
    while i < LN_NS fuel LN_NS {
        ln_k[f * LN_NS + i] = 0;
        i = i + 1;
    }
    return 0;
}

@total fn ln_copy(d: u64, a: u64) -> u64 {
    if d >= LN_NF || a >= LN_NF {
        rt_fatal(1);
        return 0;
    }
    ln_c[d] = ln_c[a];
    let i = 0;
    while i < LN_NS fuel LN_NS {
        ln_k[d * LN_NS + i] = ln_k[a * LN_NS + i];
        i = i + 1;
    }
    return 0;
}

@total fn ln_add(d: u64, a: u64) -> u64 {
    if d >= LN_NF || a >= LN_NF {
        rt_fatal(1);
        return 0;
    }
    ln_c[d] = ln_sat_add(ln_c[d], ln_c[a]);
    let i = 0;
    while i < LN_NS fuel LN_NS {
        ln_k[d * LN_NS + i] = ln_sat_add(ln_k[d * LN_NS + i], ln_k[a * LN_NS + i]);
        i = i + 1;
    }
    return 0;
}

@total fn ln_max(d: u64, a: u64) -> u64 {
    if d >= LN_NF || a >= LN_NF {
        rt_fatal(1);
        return 0;
    }
    if ln_c[a] > ln_c[d] {
        ln_c[d] = ln_c[a];
    }
    let i = 0;
    while i < LN_NS fuel LN_NS {
        if ln_k[a * LN_NS + i] > ln_k[d * LN_NS + i] {
            ln_k[d * LN_NS + i] = ln_k[a * LN_NS + i];
        }
        i = i + 1;
    }
    return 0;
}

@total fn ln_scale(f: u64, m: u64) -> u64 {
    if f >= LN_NF {
        rt_fatal(1);
        return 0;
    }
    ln_c[f] = ln_sat_mul(ln_c[f], m);
    let i = 0;
    while i < LN_NS fuel LN_NS {
        ln_k[f * LN_NS + i] = ln_sat_mul(ln_k[f * LN_NS + i], m);
        i = i + 1;
    }
    return 0;
}

@total fn ln_add_c(f: u64, n: u64) -> u64 {
    if f >= LN_NF {
        rt_fatal(1);
        return 0;
    }
    ln_c[f] = ln_sat_add(ln_c[f], n);
    return 0;
}

@total fn ln_add_k(f: u64, i: u64, n: u64) -> u64 {
    if f >= LN_NF || i >= LN_NS {
        rt_fatal(1);
        return 0;
    }
    ln_k[f * LN_NS + i] = ln_sat_add(ln_k[f * LN_NS + i], n);
    return 0;
}

// ---- the box ----

@total fn ln_box(n: u64) -> u64 {
    if n > LN_NS {
        rt_fatal(1);
        return 0;
    }
    ln_nb = n;
    let i = 0;
    while i < LN_NS fuel LN_NS {
        ln_bn[i] = LN_INF;
        ln_nms[i] = 0;
        ln_nme[i] = 0;
        i = i + 1;
    }
    return 0;
}

@total fn ln_bound(i: u64, n: u64) -> u64 {
    if i >= LN_NS {
        rt_fatal(1);
        return 0;
    }
    if n >= LN_INF {
        ln_bn[i] = LN_INF;
    } else {
        ln_bn[i] = n;
    }
    return 0;
}

@total fn ln_name(i: u64, s: u64, e: u64) -> u64 {
    if i >= LN_NS || e < s || e > MAX_SRC {
        rt_fatal(1);
        return 0;
    }
    ln_nms[i] = s;
    ln_nme[i] = e;
    return 0;
}

// ---- the check: prover rows ----

// The first slot of prover table 0's row r, zeroed (r below MAX_ROWS).
@ensures(result < P_ROW) @total fn ln_prow(r: u64) -> u64 {
    if r >= MAX_ROWS {
        rt_fatal(1);
        return 0;
    }
    let b = p_row(0, r);
    p_zero_row(b);
    return b;
}

// Prover value slot s = sign ? -m : m (m < 2^63). Callers pass a slot of
// a row ln_prow gave (below P_ROW + LW) or a temporary.
@pre(s < W_SLOTS) @total fn ln_ival(s: u64, m: u64, sign: u64) -> u64 {
    i_zero(s);
    w[s * 8] = m;
    if sign {
        if i_neg(s, s) {
            rt_fatal(1);
        }
    }
    return 0;
}

// Prover slot s += sign ? -1 : 1 (a coefficient of a row).
@pre(s < W_SLOTS) @total fn ln_ibump(s: u64, sign: u64) -> u64 {
    if sign {
        i_minus_one(I_T5);
    } else {
        ln_ival(I_T5, 1, 0);
    }
    if i_add(s, s, I_T5) {
        rt_fatal(1);
    }
    return 0;
}

// Prover slot s = a - b (a, b at most LN_INF).
@pre(s < W_SLOTS) @total fn ln_idiff(s: u64, a: u64, b: u64) -> u64 {
    if a >= b {
        return ln_ival(s, a - b, 0);
    }
    return ln_ival(s, b - a, 1);
}

// 1 if Fourier-Motzkin proves a(x) - b(x) >= 0 over the box: the rows
// x_i >= 0 and, for a bounded size, N_i - x_i >= 0, then the goal.
fn ln_ge(a: u64, b: u64) -> u64 {
    if a >= LN_NF || b >= LN_NF {
        return 0;
    }
    let n = 0;
    let i = 0;
    while i < ln_nb && i < LN_NS && n < LN_NS2 fuel LN_NS {
        let r = ln_prow(n);
        ln_ibump(r + 1 + i, 0);
        n = n + 1;
        if ln_bn[i] < LN_INF {
            r = ln_prow(n);
            ln_ival(r, ln_bn[i], 0);
            ln_ibump(r + 1 + i, 1);
            n = n + 1;
        }
        i = i + 1;
    }
    let g = ln_prow(n);
    ln_idiff(g, ln_c[a], ln_c[b]);
    i = 0;
    while i < ln_nb && i < LN_NS fuel LN_NS {
        ln_idiff(g + 1 + i, ln_k[a * LN_NS + i], ln_k[b * LN_NS + i]);
        i = i + 1;
    }
    let ok = prove_nonneg(n);
    p_over = 0;
    return ok;
}

// ---- printing ----

@total fn ln_put(f: u64, wlen: u64) -> u64 {
    if f >= LN_NF {
        rt_fatal(1);
        return 0;
    }
    put_num(ln_c[f]);
    let i = 0;
    while i < ln_nb && i < LN_NS fuel LN_NS {
        let k = ln_k[f * LN_NS + i];
        if k != 0 {
            put(' ');
            put('+');
            put(' ');
            put_num(k);
            put(' ');
            put('*');
            put(' ');
            if wlen {
                put('l');
                put('e');
                put('n');
                put('(');
            }
            put_src(ln_nms[i], ln_nme[i]);
            if wlen {
                put(')');
            }
        }
        i = i + 1;
    }
    return 0;
}

// ---- parsing ----

// The byte at i when i < e, else 0.
@total fn ln_b(i: u64, e: u64) -> u64 {
    if i >= e {
        return 0;
    }
    return at(i);
}

@total fn ln_ids(c: u64) -> u64 {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

@total fn ln_idc(c: u64) -> u64 {
    return ln_ids(c) || (c >= '0' && c <= '9');
}

// The first offset at or after i that is not a space, tab, CR, newline or
// in a // comment (e if none before it).
@total fn ln_skip(i0: u64, e: u64) -> u64 {
    let i = i0;
    let cm = 0;
    while i < e && i < MAX_SRC fuel MAX_SRC {
        let c = at(i);
        if c == '\n' {
            cm = 0;
        } else if cm != 0 {
            cm = 1;
        } else if c == '/' && ln_b(i + 1, e) == '/' {
            cm = 1;
        } else if c != ' ' && c != '\t' && c != '\r' {
            return i;
        }
        i = i + 1;
    }
    return i;
}

// Past the word characters at i (letters, digits, '_').
@total fn ln_word_end(i0: u64, e: u64) -> u64 {
    let i = i0;
    while i < e && i < MAX_SRC && ln_idc(ln_b(i, e)) fuel MAX_SRC {
        i = i + 1;
    }
    return i;
}

// The identifier at i: its end, or i when none starts there.
@total fn ln_ident(i: u64, e: u64) -> u64 {
    if !ln_ids(ln_b(i, e)) {
        return i;
    }
    return ln_word_end(i, e);
}

// The number at i (a digit there): its end with its value in ln_nv, or
// LN_NIL when the word is not at most 12 decimal digits below LN_INF.
@total fn ln_number(i: u64, e: u64) -> u64 {
    let j = ln_word_end(i, e);
    if j <= i || j - i > 12 {
        return LN_NIL;
    }
    let v = 0;
    let q = i;
    let d = 0;
    while d < 12 && q < j fuel 12 {
        let c = ln_b(q, e);
        if c < '0' || c > '9' || v >= LN_INF {
            return LN_NIL;
        }
        v = v * 10 + (c - '0');
        q = q + 1;
        d = d + 1;
    }
    if v >= LN_INF {
        return LN_NIL;
    }
    ln_nv = v;
    return j;
}

// 1 if src[s..e] is "len".
@total fn ln_is_len(s: u64, e: u64) -> u64 {
    if e < s || e - s != 3 {
        return 0;
    }
    return at(s) == 'l' && at(s + 1) == 'e' && at(s + 2) == 'n';
}

// A term at i0 into the term table, ln_pos past it; LN_OK or an error
// (the term so far kept when it has a factor).
@total fn ln_term(i0: u64, e: u64) -> u64 {
    let t = ln_nt;
    if t >= LN_MAXT {
        ln_eoff = i0;
        return LN_E_FULL;
    }
    ln_tc[t] = 1;
    ln_tnn[t] = 0;
    ln_tn2[t] = LN_NIL;
    ln_tna[t] = 0;
    ln_to[t] = ln_skip(i0, e);
    let i = i0;
    let f = 0;
    while f < LN_MAXF fuel LN_MAXF {
        i = ln_skip(i, e);
        let c = ln_b(i, e);
        if c >= '0' && c <= '9' {
            let j = ln_number(i, e);
            if j == LN_NIL {
                ln_eoff = i;
                return LN_E_NUM;
            }
            if ln_tnn[t] == 1 {
                ln_tn2[t] = i;
            }
            let nn = ln_tnn[t];
            if nn < LN_MAXF {
                ln_tnn[t] = nn + 1;
            }
            ln_tc[t] = ln_sat_mul(ln_tc[t], ln_nv);
            i = j;
        } else if ln_ids(c) {
            let j = ln_word_end(i, e);
            let a = ln_tna[t];
            if a >= LN_TA {
                ln_eoff = i;
                return LN_E_FULL;
            }
            let ns = i;
            let ne = j;
            let wl = 0;
            if ln_is_len(i, j) {
                let p = ln_skip(j, e);
                if p < e && ln_b(p, e) == '(' {
                    ns = ln_skip(p + 1, e);
                    ne = ln_ident(ns, e);
                    let q = ln_skip(ne, e);
                    if ne == ns || q >= e || ln_b(q, e) != ')' {
                        ln_eoff = i;
                        return LN_E_SYNTAX;
                    }
                    wl = 1;
                    j = q + 1;
                }
            }
            let ai = t * LN_TA + a;
            ln_as[ai] = ns;
            ln_ae[ai] = ne;
            ln_al[ai] = wl;
            ln_ao[ai] = i;
            ln_tna[t] = a + 1;
            i = j;
        } else {
            ln_eoff = i;
            return LN_E_SYNTAX;
        }
        // a factor read: the term is kept from here on
        ln_nt = t + 1;
        let k = ln_skip(i, e);
        if k >= e || ln_b(k, e) != '*' {
            ln_pos = k;
            return LN_OK;
        }
        i = k + 1;
        f = f + 1;
    }
    ln_eoff = ln_skip(i, e);
    return LN_E_FULL;
}

// A form at i0, ln_pos past it.
@total fn ln_form(i0: u64, e: u64) -> u64 {
    let i = i0;
    let n = 0;
    while n < LN_MAXT fuel LN_MAXT {
        let r = ln_term(ln_skip(i, e), e);
        if r != LN_OK {
            return r;
        }
        i = ln_pos;
        if i >= e || ln_b(i, e) != '+' {
            return LN_OK;
        }
        i = i + 1;
        n = n + 1;
    }
    ln_eoff = ln_skip(i, e);
    return LN_E_FULL;
}

@total fn ln_parse_form(s: u64, e: u64) -> u64 {
    ln_nt = 0;
    ln_ne = 0;
    let r = ln_form(s, e);
    if r == LN_OK {
        ln_end = ln_pos;
    }
    return r;
}

@total fn ln_parse_clause(s: u64, e: u64) -> u64 {
    ln_nt = 0;
    ln_ne = 0;
    let i = ln_skip(s, e);
    if i >= e || ln_b(i, e) != '(' {
        ln_eoff = i;
        return LN_E_SYNTAX;
    }
    i = i + 1;
    let n = 0;
    while n < LN_MAXE fuel LN_MAXE {
        i = ln_skip(i, e);
        let j = ln_ident(i, e);
        if j == i {
            ln_eoff = i;
            return LN_E_SYNTAX;
        }
        ln_ews[n] = i;
        ln_ewe[n] = j;
        let t0 = ln_nt;
        ln_et0[n] = t0;
        ln_ent[n] = 0;
        ln_ne = n + 1;
        let r = ln_form(j, e);
        let t1 = ln_nt;
        if t1 >= t0 {
            ln_ent[n] = t1 - t0;
        }
        if r != LN_OK {
            return r;
        }
        i = ln_pos;
        let c = ln_b(i, e);
        if i >= e || (c != ')' && c != ',') {
            ln_eoff = i;
            return LN_E_SYNTAX;
        }
        if c == ')' {
            ln_end = i + 1;
            return LN_OK;
        }
        if c != ',' {
            ln_eoff = i;
            return LN_E_SYNTAX;
        }
        i = i + 1;
        n = n + 1;
    }
    ln_eoff = ln_skip(i, e);
    return LN_E_FULL;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
