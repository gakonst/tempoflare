// tl0c sum types: enums, exhaustive match and enum-typed values, a token
// rewrite between the lexer and tl0c/scope.tl (so a priv enum's items are
// file-private like any other item).
//
//     enum Halt { None "", Revert "Revert", Oog "OutOfGas", }
//     enum Kind { A, B = 7, C, }          // C is 8
//
// declares the consts Halt.None = 0, Halt.Revert = 1, ... (one symbol each,
// spelled with the dot), Halt.count (the number of variants) and, when the
// variants carry names, the byte table Halt.names: each name followed by
// '|', in value order (names need the default values 0, 1, 2, ...), so a
// name cannot drift from its variant. A variant is written Halt.Oog;
// Halt(x) is the explicit cast of a u64 to Halt; Halt in a type (a
// parameter, a return, a let, a var, a field or an array element) is a u64
// at run time.
//
//     match h {
//         Halt.Revert | Halt.Oog => { ... }
//         Halt.None => { ... }
//         _ => { ... }
//     }
//
// becomes if h == Halt.Revert || h == Halt.Oog { ... } else if ... else
// { ... }: a scrutinee that is not a plain name is evaluated once into a
// hidden let first, and the last arm of a match that covers every variant
// is a plain else (no compare), so the code is the hand-written chain's.
//
//     var msgs: [u8; Halt] = { Halt.None => "", Halt.Revert => "reverted", ... };
//
// is a byte table of one string per variant, each followed by '|', in value
// order whatever the order of its arms; a missing variant is error 80.
// The checks, each a compile error naming what is involved:
//
//   80  a match without _ misses a variant (it names the missing ones);
//   81  a variant in two arms, or declared twice;
//   82  kinds mixed: an arm of another enum; a match on a value that is not
//       of the arms' enum (a u64 needs the cast E(x)); an argument, return,
//       let or assignment of an enum-typed place given another enum, a
//       number or plain const, or an untyped u64; a comparison (== != <
//       > <= >=) between two enums, or between an enum and a number;
//   83  no such variant;
//   84  a malformed enum or match;
//   85  an unreachable arm (one after _, or _ after every variant);
//   86  an enum name declared twice or also naming another item;
//   87  two variants with the same value (checked after pass 1, en_post);
//   88  names on an enum with explicit values;
//   89  a comparison (== != < > <= >=) with a folded variant;
//  160  == or != with a const of a kind family (below) outside a file
//       marked @kinds("why");
//  161  a gated enum compared, matched or cast outside its file and its
//       gate functions (below);
//  162  a malformed @expand function or call (below);
//  163  a call of an @expand function marked @needs(g) in a function that
//       does not call g itself (the chainspec's schedule needs its reader).
//
// A variant declared "V folded" is a value another state also runs as (the
// node's Genesis hardfork runs as Fork.T0 with gas_genesis set), so a
// comparison with it cannot tell them apart and is no gate: the enum's
// owner gives a predicate that can (tempo_is_t0, #104). Assigning,
// passing or returning a folded variant is fine.
//
// A value's type is known when it is a variant, a cast, a call of a
// function returning an enum, a parameter, let or global declared (or a
// let inferred) with an enum type, or one of those in parentheses; else it
// is u64 (0), and a number or plain const is EN_LIT.

const EN_MAXE = 4096;
const EN_XDEPTH = 16;           // @expand calls nested in arguments
const EN_MAXRP = 4096;          // casts of primaries open at once (their ) dropped)
const EN_FAM_ON = 1;            // error 160 (kind families) on
const EN_MAXV = 65536;
const EN_MAXP = 262144;
const EN_MAXM = 1024;
const EN_LIT = 4294967295;
const EN_NONE = 18446744073709551615;

var en_text: [u8; 96] = "enum match names count priv _ __en folded expand gate kinds needs Ok ignore ";
var en_nbuf: [u8; 512];
var en_sym_enum: u64;           // symbol + 1, 0 when the source never spells it
var en_sym_match: u64;
var en_sym_names: u64;
var en_sym_count: u64;
var en_sym_priv: u64;
var en_sym_us: u64;
var en_sym_folded: u64;          // symbol + 1, 0 when the source never spells it

// Per symbol.
var en_ename: [u64; SYM_CAP];   // an enum's name: its id + 1
var en_vt: [u64; SYM_CAP];      // a variant's symbol (E.V): enum id + 1
var en_vix: [u64; SYM_CAP];     // a variant's symbol: its index in en_vs + 1
var en_cst: [u8; SYM_CAP];      // a plain const
var en_gv: [u64; SYM_CAP];      // a global's enum + 1
var en_gae: [u64; SYM_CAP];     // a global array's element enum + 1 (var T: [E; N])
var en_lv: [u64; SYM_CAP];      // a local's enum + 1, valid when en_lst is the fn's stamp
var en_lst: [u64; SYM_CAP];
var en_fret: [u64; SYM_CAP];    // a function's return enum + 1
var en_fp: [u64; SYM_CAP];      // its first parameter in en_pty + 1 (0: no enum parameter)
var en_fnp: [u64; SYM_CAP];
var en_pty: [u64; EN_MAXP];
// EN_TOK1, EN_TOK2: guard bounds as named consts (check0 reads a const, not an expression, in a condition).
const EN_TOK1 = MAX_TOK - 1;
const EN_TOK2 = MAX_TOK - 2;

@capacity(EN_MAXP, fatal) var en_npty: u64;

// Enums and their variants.
var en_esym: [u64; EN_MAXE];
var en_eline: [u64; EN_MAXE];
var en_vfirst: [u64; EN_MAXE];
var en_nv: [u64; EN_MAXE];
var en_named: [u8; EN_MAXE];
var en_explicit: [u8; EN_MAXE];
var en_nmsym: [u64; EN_MAXE];   // E.names
var en_cntsym: [u64; EN_MAXE];  // E.count
@capacity(EN_MAXE, fatal) var en_n: u64;
var en_vs: [u64; EN_MAXV];      // the variant's own word
var en_vm: [u64; EN_MAXV];      // its symbol E.V
var en_cov: [u64; EN_MAXV];     // the stamp of the match that covered it
var en_vfold: [u8; EN_MAXV];    // declared folded (error 89)
@capacity(EN_MAXV, fatal) var en_nev: u64;

// The rewritten tokens.
var en_ok: [u8; MAX_TOK];
var en_ov: [u64; MAX_TOK];
var en_ol: [u64; MAX_TOK];
var en_oline: [u64; MAX_TOK];
@capacity(MAX_TOK, fatal) var en_nout: u64;

// Open matches: the brace depth outside, the compared symbol, the next
// arm, the arm count, whether the last arm is _, and the input index of
// the match's closing brace.
var en_msdepth: [u64; EN_MAXM];
var en_mssym: [u64; EN_MAXM];
var en_msk: [u64; EN_MAXM];
var en_msn: [u64; EN_MAXM];
var en_mswild: [u64; EN_MAXM];
var en_msend: [u64; EN_MAXM];
@capacity(EN_MAXM, fatal) var en_nms: u64;
var en_stamp: u64;              // the current function's locals
var en_mstamp: u64;             // the current match's coverage
var en_fn: u64;                 // the current function's symbol + 1
var en_tmp: u64;                // hidden scrutinee lets so far

var en_msg: [u8; 1024] = "match on | misses |expected |, found |a number or plain const|u64 (cast with |(x))|duplicate arm |no variant | in |arm |unreachable arm after _|_ arm after every variant|duplicate enum name |malformed enum|malformed match|duplicate value in |names need default values in |comparing | with | with arms of |duplicate variant | is folded (another state runs as it), so a comparison with it is no gate: use its predicate|error result of | dropped: handle it or mark it @ignore(why)| == Ok: a failure falls through (no else, the branch does not leave)|@ignore covers no dropped or falling-through error result|malformed @ignore(why)|";

// ---- errors ----

@total fn en_err(code: u64, line: u64) -> u64 {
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
    err_put(':');
    err_put(' ');
    return 0;
}

// Message k of en_msg.
@total fn en_m(k: u64) -> u64 {
    let p = 0;
    let j = 0;
    if k >= 64 {
        fail_at(1, 0);
    }
    while j < k fuel 64 {
        while p < 1024 && en_msg[p] != '|' fuel 1024 {
            p = p + 1;
        }
        if p >= 1024 {
            fail_at(1, 0);
        }
        p = p + 1;
        j = j + 1;
    }
    while p < 1024 && en_msg[p] != '|' fuel 1024 {
        err_put(en_msg[p]);
        p = p + 1;
    }
    return 0;
}

@total fn en_sym(s: u64) -> u64 {
    let k = 0;
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let b = sym_start[s];
    if n > POOL_CAP || b > POOL_CAP {
        fail_at(1, 0);
    }
    while k < n fuel MAX_SRC {
        let p = b + k;
        if p >= POOL_CAP {
            fail_at(1, 0);
        }
        err_put(sym_pool[p]);
        k = k + 1;
    }
    return 0;
}

@total fn en_end() -> ! {
    err_put('\n');
    err_flush();
    rt_fatal(1);
    return 0;
}

// A type in a message: an enum's name, a number, or u64 with the cast.
@total fn en_tyname(t: u64, want: u64) -> u64 {
    if t == EN_LIT {
        en_m(4);
    } else if t == 0 {
        en_m(5);
        if want == 0 || want > EN_MAXE {
            fail_at(1, 0);
        }
        en_sym(en_esym[want - 1]);
        en_m(6);
    } else {
        if t == 0 || t > EN_MAXE {
            fail_at(1, 0);
        }
        en_sym(en_esym[t - 1]);
    }
    return 0;
}

@total fn en_fail(code: u64, line: u64, k: u64) -> ! {
    en_err(code, line);
    en_m(k);
    en_end();
    return 0;
}

// ---- tokens ----

@total fn en_p(i: u64, p: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[i] == TK_P && tok_val[i] == p;
}

@total fn en_isid(i: u64, s1: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    return s1 != 0 && tok_kind[i] == TK_IDENT && tok_val[i] == s1 - 1;
}

@total fn en_enum_at(i: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[i] == TK_IDENT {
        let v = tok_val[i];
        if v >= SYM_CAP {
            fail_at(1, 0);
        }
        return en_ename[v];
    }
    return 0;
}

// The matching closer of the (, [ or { at i.
@total fn en_close(i: u64) -> u64 {
    let d = 0;
    let j = i;
    while j < MAX_TOK && tok_kind[j] != TK_EOF fuel MAX_TOK {
        if tok_kind[j] == TK_P {
            let v = tok_val[j];
            if v == P_LP || v == P_LS || v == P_LB {
                if d >= MAX_TOK {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if v == P_RP || v == P_RS || v == P_RB {
                if d == 0 {
                    fail_at(1, 0);
                }
                d = d - 1;
                if d == 0 {
                    return j;
                }
            }
        }
        j = j + 1;
    }
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    en_fail(84, tok_line[i], 15);
    return 0;
}

// The matching opener of the ) or ] at i, or EN_NONE.
@total fn en_open(i: u64) -> u64 {
    let d = 0;
    let j = i;
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    let c = 0;
    while c < MAX_TOK && j < MAX_TOK fuel MAX_TOK {
        c = c + 1;
        if tok_kind[j] == TK_P {
            let v = tok_val[j];
            if v == P_RP || v == P_RS {
                if d >= MAX_TOK {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if v == P_LP || v == P_LS {
                if d == 0 {
                    fail_at(1, 0);
                }
                d = d - 1;
                if d == 0 {
                    return j;
                }
            } else if v == P_LB || v == P_RB || v == P_SEMI {
                return EN_NONE;
            }
        }
        if j == 0 {
            return EN_NONE;
        }
        j = j - 1;
    }
    return EN_NONE;
}

// The end of the expression at i: the first , ) ] ; { or } at depth 0.
@total fn en_expr_end(i: u64) -> u64 {
    let d = 0;
    let j = i;
    while j < MAX_TOK && tok_kind[j] != TK_EOF fuel MAX_TOK {
        if tok_kind[j] == TK_P {
            let v = tok_val[j];
            if v == P_LP || v == P_LS {
                if d >= MAX_TOK {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if v == P_RP || v == P_RS {
                if d == 0 {
                    return j;
                }
                d = d - 1;
            } else if d == 0 && (v == P_COMMA || v == P_SEMI || v == P_LB || v == P_RB) {
                return j;
            }
        }
        j = j + 1;
    }
    if j >= MAX_TOK {
        fail_at(1, 0);
    }
    return j;
}

// ---- symbols ----

@total fn en_buf_sym(s: u64, n: u64) -> u64 {
    let k = 0;
    if s >= SYM_CAP || n >= 500 {
        fail_at(1, 0);
    }
    let len = sym_len[s];
    let b = sym_start[s];
    if len > MAX_SRC || b > POOL_CAP {
        fail_at(1, 0);
    }
    while k < len fuel MAX_SRC {
        if n + k >= 500 {
            fail_at(84, 0);
        }
        let o = n + k;
        let q = b + k;
        if o >= 500 || q >= POOL_CAP {
            fail_at(1, 0);
        }
        en_nbuf[o] = sym_pool[q];
        k = k + 1;
    }
    return n + k;
}

// The symbol spelled a.b.
@total fn en_dot(a: u64, b: u64) -> u64 {
    let n = en_buf_sym(a, 0);
    if n >= 500 {
        fail_at(1, 0);
    }
    en_nbuf[n] = '.';
    n = en_buf_sym(b, n + 1);
    return sym_intern(2, 0, n);
}

// The symbol of en_text's word k, + 1; with always 0, only when the source
// spelled it (it was interned before), else 0.
@total fn en_word(k: u72, always: u72) -> u72 {
    let p = 0;
    let j = 0;
    if k >= 16 {
        fail_at(1, 0);
    }
    while j < k fuel 16 {
        while p < 96 && en_text[p] != ' ' fuel 96 {
            p = p + 1;
        }
        // Every word of en_text ends with a space.
        if p >= 96 {
            fail_at(1, 0);
        }
        p = p + 1;
        j = j + 1;
    }
    let n = 0;
    if p >= 96 {
        fail_at(1, 0);
    }
    let q = p;
    while n < 96 && q < 96 && en_text[q] != ' ' fuel 96 {
        en_nbuf[n] = en_text[q];
        n = n + 1;
        q = q + 1;
    }
    let before = n_sym;
    let s = sym_intern(2, 0, n);
    if s >= before && always == 0 {
        return 0;
    }
    return s + 1;
}

// ---- output ----

fn en_out(kind: u64, val: u64, n: u64, line: u64) -> u64 {
    if en_mute != 0 {
        return 0;
    }
    if en_nout == MAX_TOK {
        fail_lim(0, line);
    }
    let ln = line;
    if en_lnov != 0 {
        ln = en_lnov;
    }
    en_ok[en_nout] = kind;
    en_ov[en_nout] = val;
    en_ol[en_nout] = n;
    en_oline[en_nout] = ln;
    en_nout = en_nout + 1;
    return 0;
}

@total fn en_copy(i: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    return en_out(tok_kind[i], tok_val[i], tok_len[i], tok_line[i]);
}

@total fn en_outp(p: u64, line: u64) -> u64 {
    return en_out(TK_P, p, 0, line);
}

@total fn en_outid(s: u64, line: u64) -> u64 {
    return en_out(TK_IDENT, s, 0, line);
}

// The symbol of E . V at i (i is E): a variant, E.names or E.count.
@total fn en_member(i: u64) -> u64 {
    let e = en_enum_at(i);
    if i >= EN_TOK2 {
        fail_at(1, 0);
    }
    if tok_kind[i + 2] != TK_IDENT {
        if i >= MAX_TOK {
            fail_at(1, 0);
        }
        en_fail(84, tok_line[i], 14);
    }
    let v = tok_val[i + 2];
    if e == 0 || e > EN_MAXE || en_sym_names == 0 || en_sym_count == 0 {
        fail_at(1, 0);
    }
    if v == en_sym_names - 1 && en_named[e - 1] {
        return en_nmsym[e - 1];
    }
    if v == en_sym_count - 1 {
        return en_cntsym[e - 1];
    }
    let k = en_vfirst[e - 1];
    let kend = en_vfirst[e - 1] + en_nv[e - 1];
    if kend > EN_MAXV {
        fail_at(1, 0);
    }
    while k < kend fuel EN_MAXV {
        if en_vs[k] == v {
            return en_vm[k];
        }
        k = k + 1;
    }
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    en_err(83, tok_line[i]);
    en_m(8);
    en_sym(v);
    en_m(9);
    en_sym(tok_val[i]);
    en_end();
    return 0;
}

// Copies the tokens s..e, rewriting variants, casts and enum types.
@total fn en_emit(s: u64, e: u64) -> u64 {
    let i = s;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    let c = 0;
    while i < e && c < MAX_TOK fuel MAX_TOK {
        i = en_emit1(i);
        c = c + 1;
    }
    return 0;
}

// Copies the token at i (or the variant starting there, or the call of an
// @expand function): the next index.
fn en_emit1(i: u64) -> u64 {
    return en_emit1d(EN_XDEPTH, i);
}

// en_emit1 with dep more @expand calls nested in arguments allowed.
@rec(EN_XDEPTH) fn en_emit1d(dep: u64, i: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    if en_xcall(i) {
        return en_expand(dep - 1, i);
    }
    return en_emit1n(i);
}

// Whether the token at i calls an @expand function.
@total fn en_xcall(i: u64) -> u64 {
    if i >= MAX_TOK || i + 1 >= MAX_TOK || tok_kind[i] != TK_IDENT || en_p(i + 1, P_LP) == 0 {
        return 0;
    }
    let v = tok_val[i];
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    return en_xb[v] != 0 && (i == 0 || tok_kind[i - 1] != TK_IDENT || tok_val[i - 1] != S_FN);
}

// en_emit1 without expansion (an expansion's own tokens).
fn en_emit1n(i: u64) -> u64 {
    let e = en_enum_at(i);
    if e {
        if en_p(i + 1, P_DOT) {
            if i >= MAX_TOK {
                fail_at(1, 0);
            }
            en_outid(en_member(i), tok_line[i]);
            return i + 3;
        }
        if en_p(i + 1, P_LP) {
            if i >= EN_TOK2 {
                fail_at(1, 0);
            }
            en_gate_chk(e, tok_line[i]);
            // The cast E(x) is (x), and x alone when x is a primary (a
            // name, a number, a variant or a call): parentheses around a
            // call's argument or a returned call are not free in tl0c's
            // code, so the cast costs nothing either way.
            let c = en_close(i + 1);
            if en_prim(i + 2, c) {
                // drop the ( here and its ) when it is reached
                if en_nrps == EN_MAXRP {
                    fail_lim(13, tok_line[i]);
                }
                if en_nrps >= EN_MAXRP {
                    t0_lim(13);
                }
                en_rps[en_nrps] = c;
                en_nrps = en_nrps + 1;
                return i + 2;
            }
            return i + 1;
        }
        if i >= MAX_TOK {
            fail_at(1, 0);
        }
        en_outid(S_U64, tok_line[i]);
        return i + 1;
    }
    if en_nrps > 0 && en_nrps <= EN_MAXRP && en_rps[en_nrps - 1] == i {
        en_nrps = en_nrps - 1;
        return i + 1;
    }
    en_copy(i);
    return i + 1;
}

// ---- types ----

@total fn en_local(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if en_fn != 0 && en_lst[s] == en_stamp {
        return en_lv[s];
    }
    return en_gv[s];
}

@total fn en_set_local(s: u64, t: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    en_lst[s] = en_stamp;
    en_lv[s] = t;
    return 0;
}

// The type of the expression s..e: an enum id + 1, EN_LIT or 0 (u64).
fn en_type(s: u64, e: u64) -> u64 {
    return en_type_d(ASM_MAX_DEPTH, s, e);
}

// en_type with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn en_type_d(dep: u64, s: u64, e: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if e <= s {
        return 0;
    }
    if e == s + 1 {
        if s >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[s] == TK_NUM {
            return EN_LIT;
        }
        if tok_kind[s] == TK_IDENT {
            let y = tok_val[s];
            let t = en_local(y);
            if t != 0 {
                return t;
            }
            if y >= SYM_CAP {
                fail_at(1, 0);
            }
            if en_cst[y] && (en_fn == 0 || en_lst[y] != en_stamp) {
                return EN_LIT;
            }
        }
        return 0;
    }
    if s >= MAX_TOK {
        fail_at(1, 0);
    }
    let e0 = en_enum_at(s);
    if e0 && e == s + 3 && en_p(s + 1, P_DOT) {
        let m = en_member(s);
        if m >= SYM_CAP {
            fail_at(1, 0);
        }
        if en_vt[m] {
            return en_vt[m];
        }
        if m == en_cntsym[e0 - 1] {
            return EN_LIT;
        }
        return 0;
    }
    if s >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[s] == TK_IDENT && en_p(s + 1, P_LS) && en_close(s + 1) == e - 1 {
        let ga = tok_val[s];
        if ga >= SYM_CAP {
            fail_at(1, 0);
        }
        if en_fn == 0 || en_lst[ga] != en_stamp {
            return en_gae[ga];
        }
        return 0;
    }
    if tok_kind[s] == TK_IDENT && en_p(s + 1, P_LP) && en_close(s + 1) == e - 1 {
        if e0 {
            return e0;
        }
        let v = tok_val[s];
        if v >= SYM_CAP {
            fail_at(1, 0);
        }
        return en_fret[v];
    }
    if en_p(s, P_LP) && en_close(s) == e - 1 {
        return en_type_d(dep - 1, s + 1, e - 1);
    }
    return 0;
}

// The value at s..e must have type want (an enum id + 1).
fn en_want(want: u64, s: u64, e: u64, line: u64) -> u64 {
    let t = en_type(s, e);
    if t == want {
        return 0;
    }
    if want == 0 || want > EN_MAXE {
        fail_at(1, 0);
    }
    en_err(82, line);
    en_m(2);
    en_sym(en_esym[want - 1]);
    en_m(3);
    en_tyname(t, want);
    en_end();
    return 0;
}

// ---- kind families, gated enums and @expand functions ----
//
// A kind family is a run of three or more top-level consts, one after
// another with nothing else between them (comments are not tokens), each
// const NAME = number; (or priv const), NAME starting with a capital, whose names share the part before
// their first '_' (E_, TX_, XR_) and whose values count up by one (E_A = 1,
// E_B = 2, E_C = 3). Such a run names kinds, so == or != with one of its
// consts is error 160: the family should be an enum. A file may opt out
// with the module attribute @kinds("why"); (the meter counts it). Bit
// flags, offsets and sizes do not count up by one and are not families.
//
// enum E gate(f, g) { .. } declares a gated enum: its values are compared
// (== != < > <= >=), matched or cast E(x) only in the file that declares it
// and in the bodies of the functions it names (error 161 elsewhere), so
// code elsewhere asks the file's predicates (exec/gas.tl's Fork: tempo_at,
// fork_at, ..., and na_tempo, the one place a block's fork is made from the
// chainspec schedule's ordinal).
//
// @expand fn p(a: A, b: B) -> T { return expr; } is a predicate whose
// calls this pass replaces by (expr) with each parameter replaced by its
// argument: it has no body at run time, and a call compiles to the
// expression it stands for (the follower's and validator's ELFs are those
// of the hand-written comparisons). Its body is one return and calls no
// @expand function (an argument may, EN_XDEPTH deep); an argument whose
// parameter the body names more than once is a name, a number or a variant, which
// reads nothing that the expression could change, so naming a parameter
// twice or out of order means what the call meant. Error 162 for a
// malformed one or a call that breaks these.

const EN_MAXF = 8192;
const EN_MAXR = 4096;
const EN_MAXXP = 4096;
const EN_MAXXA = 16;

var en_msg2: [u8; 1024] = " is a kind (family | from |, | consts, line |): make it an enum or mark the file @kinds(reason)|@kinds needs a reason| is gated: compare it through its predicates (declared line |)|malformed @expand function: fn f(params) -> T { return expr; }|an @expand argument used twice is a name, a number or a variant|an @expand call has the wrong number of arguments|an @expand body calls an @expand function, or calls nest too deep| needs a call of | in each function that calls it|";

var en_fam: [u64; SYM_CAP];     // a kind family's const: its family + 1
var en_fmsym: [u64; EN_MAXF];   // the family's first const
var en_fmline: [u64; EN_MAXF];
var en_fmn: [u64; EN_MAXF];
@capacity(EN_MAXF, fatal) var en_nf: u64;
var en_rbuf: [u64; EN_MAXR];    // the run being read
@capacity(EN_MAXR, fatal) var en_rn: u64;
var en_rline: u64;
var en_rval: u64;
var en_rnext: u64;              // the token after the run's last ;
var en_fesc: [u8; MAX_FILES1];  // a file's @kinds escape
var en_xb: [u64; SYM_CAP];      // an @expand function: its expression's first token + 1
var en_xe: [u64; SYM_CAP];      // its ;
var en_xp: [u64; SYM_CAP];      // its first parameter in en_xps
var en_xn: [u64; SYM_CAP];      // its parameter count
var en_xps: [u64; EN_MAXXP];
var en_xpu: [u64; EN_MAXXP];    // how often the body names it
@capacity(EN_MAXXP, fatal) var en_nxp: u64;
var en_xas: [u64; EN_MAXXA];    // the call being expanded: its arguments
var en_xae: [u64; EN_MAXXA];
var en_gfn: [u8; SYM_CAP];      // a gate function (of the enums in en_gpe)
const EN_MAXG = 1024;
var en_gpf: [u64; EN_MAXG];     // the gate lists: function, enum + 1
var en_gpe: [u64; EN_MAXG];
@capacity(EN_MAXG, fatal) var en_ngp: u64;
var en_egate: [u8; EN_MAXE];
var en_ehome: [u64; EN_MAXE];   // a gated enum's file + 1
var en_curf: u64;               // the rewrite's file + 1
var en_mute: u64;               // 1 inside an @expand function's own item
var en_sym_ok: u64;              // Ok, symbol + 1 (0 when never spelled)
var en_sym_ignore: u64;          // ignore, symbol + 1
var en_ign: u64;                 // the token an @ignore(why) precedes + 1, 0 none
var en_ign_used: u64;            // that @ignore covered an error-result site
var en_noret: [u8; SYM_CAP];     // a function declared -> !
var en_nook: [u8; SYM_CAP];      // a function whose every return is a constant failure
var en_lnov: u64;               // the line of the call being expanded
var en_inx: u64;                // 1 while an expansion is emitted
var en_sym_expand: u64;
var en_rps: [u64; EN_MAXRP];    // the ) of each open cast of a primary, innermost last
@capacity(EN_MAXRP, fatal) var en_nrps: u64;
var en_sym_gate: u64;
var en_sym_kinds: u64;
var en_sym_needs: u64;
var en_npend: u64;              // pass 1: the @needs(f) before the next @expand, f + 1
var en_xneed: [u64; SYM_CAP];   // an @expand function's @needs(f): f + 1
var en_fb0: u64;                // the function being rewritten: its fn and its body's }
var en_fb1: u64;
var en_famon: u64;              // 1: kind families are checked in this program

// Message k of en_msg2.
@total fn en_m2(k: u64) -> u64 {
    let p = 0;
    let j = 0;
    if k >= 64 {
        fail_at(1, 0);
    }
    while j < k fuel 64 {
        while p < 1024 && en_msg2[p] != '|' fuel 1024 {
            p = p + 1;
        }
        if p >= 1000 {
            fail_at(1, 0);
        }
        p = p + 1;
        j = j + 1;
    }
    while p < 1024 && en_msg2[p] != '|' fuel 1024 {
        err_put(en_msg2[p]);
        p = p + 1;
    }
    return 0;
}

// The file (+ 1) that token i is in: fs_tok holds each file's first token.
@total fn en_file_at(i: u64) -> u64 {
    let f = 0;
    while f < n_fs && f < MAX_FILES && fs_tok[f] <= i fuel MAX_FILES {
        f = f + 1;
    }
    return f;
}

// The length of s's part before its first '_' (0: none, a leading _, or a
// name that does not start with a capital: a family is spelled E_A, E_B).
@total fn en_pfx(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let b = sym_start[s];
    if n > MAX_SRC || b >= POOL_CAP {
        fail_at(1, 0);
    }
    let c0 = sym_pool[b];
    if c0 < 'A' || c0 > 'Z' {
        return 0;
    }
    let k = 0;
    while k < n fuel MAX_SRC {
        let p = b + k;
        if p >= POOL_CAP {
            fail_at(1, 0);
        }
        if sym_pool[p] == '_' {
            return k;
        }
        k = k + 1;
    }
    return 0;
}

// Whether a and b have the same nonempty part before their first '_'.
@total fn en_pfx_eq(a: u64, b: u64) -> u64 {
    let n = en_pfx(a);
    if n == 0 || n != en_pfx(b) {
        return 0;
    }
    if a >= SYM_CAP || b >= SYM_CAP {
        fail_at(1, 0);
    }
    let pa = sym_start[a];
    let pb = sym_start[b];
    let k = 0;
    while k < n fuel MAX_SRC {
        let x = pa + k;
        let y = pb + k;
        if x >= POOL_CAP || y >= POOL_CAP {
            fail_at(1, 0);
        }
        if sym_pool[x] != sym_pool[y] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// The run read so far is a family when it has three consts or more.
@total fn en_fam_commit() -> u64 {
    let n = en_rn;
    en_rn = 0;
    if n < 3 {
        return 0;
    }
    if en_nf == EN_MAXF {
        fail_lim(13, en_rline);
    }
    if en_nf >= EN_MAXF {
        t0_lim(13);
    }
    let fid = en_nf;
    en_nf = en_nf + 1;
    let k = 0;
    while k < n && k < EN_MAXR fuel EN_MAXR {
        let s = en_rbuf[k];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        en_fam[s] = fid + 1;
        k = k + 1;
    }
    en_fmsym[fid] = en_rbuf[0];
    en_fmline[fid] = en_rline;
    en_fmn[fid] = n;
    return 0;
}

// Pass 1: the const at i (the word const, at the top level) in a run.
@total fn en_fam_const(i: u64) -> u64 {
    if i + 5 >= MAX_TOK {
        return 0;
    }
    if tok_kind[i + 1] != TK_IDENT || en_p(i + 2, P_EQ) == 0 || tok_kind[i + 3] != TK_NUM || en_p(i + 4, P_SEMI) == 0 {
        return 0;
    }
    let n = tok_val[i + 1];
    let v = tok_val[i + 3];
    let st = i;
    if i > 0 && en_isid(i - 1, en_sym_priv) {
        st = i - 1;
    }
    let more = 0;
    if en_rn > 0 && en_rn < EN_MAXR && st == en_rnext && en_rval < T0_U64_MAX && v == en_rval + 1 {
        more = en_pfx_eq(en_rbuf[0], n);
    }
    if more {
        if en_rn >= EN_MAXR {
            t0_lim(13);
        }
        en_rbuf[en_rn] = n;
        en_rn = en_rn + 1;
    } else {
        en_fam_commit();
        if en_pfx(n) != 0 {
            en_rbuf[0] = n;
            en_rn = 1;
            en_rline = tok_line[i];
        }
    }
    en_rval = v;
    en_rnext = i + 5;
    return 0;
}

// Whether the identifier s is a family's const here (no local shadows it).
@total fn en_famc(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if en_fam[s] == 0 {
        return 0;
    }
    if en_fn != 0 && en_lst[s] == en_stamp {
        return 0;
    }
    return 1;
}

// The == or != at input token i: an operand next to it that is a
// family's const is error 160, unless the file carries @kinds.
@total fn en_fam_chk(i: u64) -> u64 {
    if en_famon == 0 {
        return 0;
    }
    let cf = en_curf;
    if cf == 0 || cf > MAX_FILES || i == 0 || i + 2 >= MAX_TOK {
        return 0;
    }
    if en_fesc[cf - 1] {
        return 0;
    }
    let y = EN_NONE;
    if tok_kind[i - 1] == TK_IDENT && (i < 2 || en_p(i - 2, P_DOT) == 0) {
        if en_famc(tok_val[i - 1]) {
            y = tok_val[i - 1];
        }
    }
    if y == EN_NONE && tok_kind[i + 1] == TK_IDENT && en_p(i + 2, P_LP) == 0 && en_p(i + 2, P_DOT) == 0 && en_p(i + 2, P_LS) == 0 {
        if en_famc(tok_val[i + 1]) {
            y = tok_val[i + 1];
        }
    }
    if y == EN_NONE {
        return 0;
    }
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    let f1 = en_fam[y];
    if f1 == 0 || f1 > EN_MAXF {
        fail_at(1, 0);
    }
    let fid = f1 - 1;
    let fs = en_fmsym[fid];
    en_err(160, tok_line[i]);
    en_sym(y);
    en_m2(0);
    // the family's prefix: its first const up to and with the first '_'
    let n = en_pfx(fs);
    if fs >= SYM_CAP {
        fail_at(1, 0);
    }
    let b = sym_start[fs];
    let k = 0;
    while k <= n && k < MAX_SRC fuel MAX_SRC {
        let p = b + k;
        if p >= POOL_CAP {
            fail_at(1, 0);
        }
        err_put(sym_pool[p]);
        k = k + 1;
    }
    en_m2(1);
    en_sym(fs);
    en_m2(2);
    err_num(en_fmn[fid]);
    en_m2(3);
    err_num(en_fmline[fid]);
    en_m2(4);
    en_end();
    return 0;
}

// Error 161 when e (an enum + 1) is gated and the code here is neither in
// its file nor in one of its gate functions.
@total fn en_gate_chk(e: u64, line: u64) -> u64 {
    if e == 0 || e > EN_MAXE || en_inx != 0 {
        return 0;
    }
    if en_egate[e - 1] == 0 || en_curf == en_ehome[e - 1] {
        return 0;
    }
    let fs = en_fn;
    if fs != 0 && fs <= SYM_CAP && en_gfn[fs - 1] != 0 {
        let k = 0;
        while k < en_ngp && k < EN_MAXG fuel EN_MAXG {
            if en_gpf[k] == fs - 1 && en_gpe[k] == e {
                return 0;
            }
            k = k + 1;
        }
    }
    en_err(161, line);
    en_sym(en_esym[e - 1]);
    en_m2(6);
    err_num(en_eline[e - 1]);
    en_m2(7);
    en_end();
    return 0;
}

// The comparison at input token i: an operand next to it that is a name
// of a gated enum's type, or a variant of one, is error 161 outside the
// enum's file and gate functions, whatever the rest of the operand is
// (en_cmp checks whole operands it can delimit; this catches the rest,
// such as gas_tempo < table[i]).
@total fn en_gate_adj(i: u64) -> u64 {
    if i < 4 || i + 4 >= MAX_TOK {
        return 0;
    }
    let line = tok_line[i];
    // left: a name, or the V of E.V
    if tok_kind[i - 1] == TK_IDENT {
        if en_p(i - 2, P_DOT) {
            en_gate_chk(en_enum_at(i - 3), line);
        } else {
            en_gate_chk(en_local(tok_val[i - 1]), line);
        }
    }
    // right: a name (not a call, field or element), or E.V
    if tok_kind[i + 1] == TK_IDENT {
        let e = en_enum_at(i + 1);
        if e != 0 && en_p(i + 2, P_DOT) {
            en_gate_chk(e, line);
        } else if en_p(i + 2, P_LP) == 0 && en_p(i + 2, P_DOT) == 0 && en_p(i + 2, P_LS) == 0 {
            en_gate_chk(en_local(tok_val[i + 1]), line);
        }
    }
    return 0;
}

// The { of the enum declared at i (the word enum), past a gate list.
@total fn en_enum_lb(i: u64) -> u64 {
    if i + 3 >= MAX_TOK {
        fail_at(1, 0);
    }
    let b = i + 2;
    if en_isid(b, en_sym_gate) && en_p(b + 1, P_LP) {
        let c = en_close(b + 1);
        b = c + 1;
    }
    return b;
}

// Pass 1: the gate list of the gated enum id declared at i.
@total fn en_scan_gate(i: u64, id: u64) -> u64 {
    if i + 3 >= MAX_TOK || id >= EN_MAXE {
        fail_at(1, 0);
    }
    let b = i + 2;
    if en_isid(b, en_sym_gate) == 0 || en_p(b + 1, P_LP) == 0 {
        return 0;
    }
    en_egate[id] = 1;
    en_ehome[id] = en_file_at(i);
    let c = en_close(b + 1);
    let j = b + 2;
    while j < c && j < MAX_TOK fuel MAX_TOK {
        if tok_kind[j] == TK_IDENT {
            let g = tok_val[j];
            if g >= SYM_CAP {
                fail_at(1, 0);
            }
            en_gfn[g] = 1;
            if en_ngp == EN_MAXG {
                fail_lim(13, tok_line[j]);
            }
            if en_ngp >= EN_MAXG {
                t0_lim(13);
            }
            en_gpf[en_ngp] = g;
            en_gpe[en_ngp] = id + 1;
            en_ngp = en_ngp + 1;
        } else if en_p(j, P_COMMA) == 0 {
            en_fail(84, tok_line[j], 14);
        }
        j = j + 1;
    }
    return 0;
}

@total fn en_xfail(k: u64, line: u64) -> ! {
    en_err(162, line);
    en_m2(k);
    en_end();
}

// Pass 1: the @expand function at i (the word fn).
@total fn en_scan_expand(i: u64) -> u64 {
    if i + 4 >= MAX_TOK {
        fail_at(1, 0);
    }
    let line = tok_line[i];
    if tok_kind[i] != TK_IDENT || tok_val[i] != S_FN || tok_kind[i + 1] != TK_IDENT || en_p(i + 2, P_LP) == 0 {
        en_xfail(8, line);
    }
    let f = tok_val[i + 1];
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    let c = en_close(i + 2);
    let first = en_nxp;
    let np = 0;
    let j = i + 3;
    while np < MAX_TOK && j < c fuel MAX_TOK {
        if j + 2 >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[j] != TK_IDENT || en_p(j + 1, P_COLON) == 0 {
            en_xfail(8, line);
        }
        if en_nxp == EN_MAXXP {
            fail_lim(15, line);
        }
        if en_nxp >= EN_MAXXP {
            t0_lim(15);
        }
        en_xps[en_nxp] = tok_val[j];
        en_nxp = en_nxp + 1;
        np = np + 1;
        j = en_expr_end(j + 2);
        if en_p(j, P_COMMA) {
            j = j + 1;
        }
    }
    if np > EN_MAXXA {
        en_xfail(8, line);
    }
    let b = c + 1;
    if en_p(b, P_ARROW) {
        b = b + 2;
    }
    if b + 2 >= MAX_TOK {
        fail_at(1, 0);
    }
    if en_p(b, P_LB) == 0 || tok_kind[b + 1] != TK_IDENT || tok_val[b + 1] != S_RETURN {
        en_xfail(8, line);
    }
    let s = b + 2;
    let e = en_expr_end(s);
    if e <= s || e + 1 >= MAX_TOK {
        en_xfail(8, line);
    }
    if en_p(e, P_SEMI) == 0 || en_p(e + 1, P_RB) == 0 {
        en_xfail(8, line);
    }
    // how often the body names each parameter
    let t = s;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if t > 0 && tok_kind[t] == TK_IDENT && en_p(t - 1, P_DOT) == 0 {
            let q = 0;
            while q < np && q < EN_MAXXA fuel EN_MAXXA {
                let pq = first + q;
                if pq >= EN_MAXXP {
                    fail_at(1, 0);
                }
                let u = en_xpu[pq];
                if en_xps[pq] == tok_val[t] && u < MAX_TOK {
                    en_xpu[pq] = u + 1;
                }
                q = q + 1;
            }
        }
        t = t + 1;
    }
    en_xb[f] = s + 1;
    en_xe[f] = e;
    en_xneed[f] = en_npend;
    en_xp[f] = first;
    en_xn[f] = np;
    return 0;
}

// Whether the tokens a..e are a primary: a name, a number, a variant or a
// call, which parentheses would not change.
@total fn en_prim(a: u64, e: u64) -> u64 {
    if a >= EN_TOK2 || e > MAX_TOK || e <= a {
        return 0;
    }
    if e == a + 1 {
        return tok_kind[a] == TK_IDENT || tok_kind[a] == TK_NUM;
    }
    if e == a + 3 && en_enum_at(a) && en_p(a + 1, P_DOT) {
        return 1;
    }
    if tok_kind[a] == TK_IDENT && en_p(a + 1, P_LP) && en_close(a + 1) + 1 == e {
        return 1;
    }
    return 0;
}

// Whether the tokens a..e hold || outside parentheses.
@total fn en_has_or(a: u64, e: u64) -> u64 {
    let d = 0;
    let k = a;
    while k < e && k < MAX_TOK fuel MAX_TOK {
        if tok_kind[k] == TK_P {
            let v = tok_val[k];
            if v == P_LP || v == P_LS {
                if d < MAX_TOK {
                    d = d + 1;
                }
            } else if v == P_RP || v == P_RS {
                if d > 0 {
                    d = d - 1;
                }
            } else if v == P_OROR && d == 0 {
                return 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// Whether the function being rewritten calls g (an identifier g followed
// by '(' in its body).
@total fn en_called_here(g: u64) -> u64 {
    let k = en_fb0;
    while k < en_fb1 && k + 1 < MAX_TOK fuel MAX_TOK {
        if tok_kind[k] == TK_IDENT && tok_val[k] == g && en_p(k + 1, P_LP) {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// Pass 2: the call of an @expand function at i: (its expression), with
// each parameter replaced by its argument. The next input index.
@rec(EN_XDEPTH) fn en_expand(dep: u64, i: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if i >= EN_TOK2 {
        fail_at(1, 0);
    }
    if i + 2 >= MAX_TOK {
        fail_at(1, 0);
    }
    let f = tok_val[i];
    let line = tok_line[i];
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    let c = en_close(i + 1);
    let np = en_xn[f];
    let p0 = en_xp[f];
    if np > EN_MAXXA {
        fail_at(1, 0);
    }
    let j = i + 2;
    let k = 0;
    while k < MAX_TOK && j < c fuel MAX_TOK {
        let e = en_expr_end(j);
        if e + 1 >= MAX_TOK || j + 1 >= MAX_TOK {
            fail_at(1, 0);
        }
        if k >= np || k >= EN_MAXXA {
            en_xfail(10, line);
        }
        // An argument whose parameter the body names more than once is a
        // name, a number or a variant; one named once is evaluated where
        // it stands, as the expression it replaces would be.
        let ok = 0;
        if e == j + 1 && (tok_kind[j] == TK_IDENT || tok_kind[j] == TK_NUM) {
            ok = 1;
        }
        if e == j + 3 && en_enum_at(j) && en_p(j + 1, P_DOT) {
            ok = 1;
        }
        let pq = p0 + k;
        if pq >= EN_MAXXP {
            fail_at(1, 0);
        }
        if en_xpu[pq] <= 1 {
            ok = 1;
        }
        if ok == 0 {
            en_xfail(9, line);
        }
        // its own checks
        let a = j;
        while a < e && a + 1 < MAX_TOK fuel MAX_TOK {
            en_check(a);
            a = a + 1;
        }
        en_xas[k] = j;
        en_xae[k] = e;
        k = k + 1;
        j = e;
        if en_p(j, P_COMMA) {
            j = j + 1;
        }
    }
    if k != np {
        en_xfail(10, line);
    }
    let nd = en_xneed[f];
    if nd != 0 && en_called_here(nd - 1) == 0 {
        en_err(163, line);
        en_sym(f);
        en_m2(12);
        en_sym(nd - 1);
        en_m2(13);
        en_end();
    }
    en_lnov = line;
    en_inx = 1;
    let t = en_xb[f];
    if t == 0 {
        fail_at(1, 0);
    }
    t = t - 1;
    let te = en_xe[f];
    // (expr), but a lone name or number stands as itself (parentheses
    // around an operand of arithmetic are not free in tl0c's code)
    let lone = en_prim(t, te);
    // An expression in a place that ends it on both sides (if, while,
    // return, an argument, a let, && or || next to it) needs no
    // parentheses unless it has || of its own: the predicates' comparisons
    // then cost the tokens they did as written (the inliner counts them).
    if lone == 0 && i > 0 && c + 1 < MAX_TOK && en_lbound(i - 1) && en_rbound(c + 1) && en_has_or(t, te) == 0 {
        lone = 1;
    }
    if lone && te == t + 1 && tok_kind[t] == TK_IDENT && t < MAX_TOK {
        // a lone parameter takes its argument's shape: parenthesized unless
        // the argument is a primary (a name, a number, a variant or a call)
        let q = 0;
        while q < np && q < EN_MAXXA fuel EN_MAXXA {
            let pq = p0 + q;
            if pq >= EN_MAXXP {
                fail_at(1, 0);
            }
            if en_xps[pq] == tok_val[t] && en_prim(en_xas[q], en_xae[q]) == 0 {
                lone = 0;
            }
            q = q + 1;
        }
    }
    if lone == 0 {
        en_outp(P_LP, line);
    }
    let it = 0;
    while it < MAX_TOK && t < te && t < EN_TOK1 fuel MAX_TOK {
        it = it + 1;
        // the parameter t names, if any
        let hit = EN_NONE;
        if tok_kind[t] == TK_IDENT && (t == 0 || en_p(t - 1, P_DOT) == 0) {
            let q = 0;
            while q < np && q < EN_MAXXA fuel EN_MAXXA {
                let pq = p0 + q;
                if pq >= EN_MAXXP {
                    fail_at(1, 0);
                }
                if en_xps[pq] == tok_val[t] {
                    hit = q;
                }
                q = q + 1;
            }
        }
        if hit != EN_NONE && hit < EN_MAXXA {
            let a = en_xas[hit];
            let ae = en_xae[hit];
            let ia = 0;
            while ia < MAX_TOK && a < ae fuel MAX_TOK {
                if dep >= 2 {
                    a = en_emit1d(dep - 1, a);
                } else {
                    if en_xcall(a) {
                        en_xfail(11, line);
                    }
                    a = en_emit1n(a);
                }
                ia = ia + 1;
            }
            t = t + 1;
        } else {
            if tok_kind[t] == TK_IDENT && en_p(t + 1, P_LP) {
                let g = tok_val[t];
                if g >= SYM_CAP {
                    fail_at(1, 0);
                }
                if en_xb[g] != 0 {
                    en_xfail(11, line);
                }
            }
            t = en_emit1n(t);
        }
    }
    if lone == 0 {
        en_outp(P_RP, line);
    }
    en_lnov = 0;
    en_inx = 0;
    return c + 1;
}

// ---- pass 1: enums, signatures, globals and consts ----

@total fn en_scan_enum(i: u64) -> u64 {
    let lb = en_enum_lb(i);
    if en_p(lb, P_LB) == 0 {
        if i >= MAX_TOK {
            fail_at(1, 0);
        }
        en_fail(84, tok_line[i], 14);
    }
    if i >= EN_TOK1 {
        fail_at(1, 0);
    }
    let name = tok_val[i + 1];
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if en_ename[name] {
        if i >= MAX_TOK {
            fail_at(1, 0);
        }
        en_err(86, tok_line[i]);
        en_m(13);
        en_sym(name);
        en_end();
    }
    if en_n == EN_MAXE {
        if i >= MAX_TOK {
            fail_at(1, 0);
        }
        fail_lim(13, tok_line[i]);
    }
    let id = en_n;
    en_n = en_n + 1;
    en_ename[name] = id + 1;
    if id >= EN_MAXE {
        fail_at(1, 0);
    }
    en_esym[id] = name;
    if i >= MAX_TOK || id >= EN_MAXE {
        fail_at(1, 0);
    }
    en_eline[id] = tok_line[i];
    en_vfirst[id] = en_nev;
    let sn = en_sym_names;
    let sc = en_sym_count;
    if sn == 0 || sc == 0 {
        fail_at(1, 0);
    }
    en_nmsym[id] = en_dot(name, sn - 1);
    en_cntsym[id] = en_dot(name, sc - 1);
    en_scan_gate(i, id);
    let c = en_close(lb);
    let j = lb + 1;
    if c >= MAX_TOK {
        fail_at(1, 0);
    }
    // Each variant moves j forward, so at most MAX_TOK of them.
    let it = 0;
    while it < MAX_TOK && j < c fuel MAX_TOK {
        it = it + 1;
        if tok_kind[j] != TK_IDENT {
            en_fail(84, tok_line[j], 14);
        }
        let v = tok_val[j];
        let k = en_vfirst[id];
        while k < en_nev fuel EN_MAXV {
            if en_vs[k] == v {
                en_err(81, tok_line[j]);
                en_m(21);
                en_sym(name);
                err_put('.');
                en_sym(v);
                en_end();
            }
            k = k + 1;
        }
        if en_nev == EN_MAXV {
            fail_lim(14, tok_line[j]);
        }
        let m = en_dot(name, v);
        if en_nev >= EN_MAXV {
            t0_lim(14);
        }
        en_vs[en_nev] = v;
        en_vfold[en_nev] = en_isid(j + 1, en_sym_folded);
        en_vm[en_nev] = m;
        en_vt[m] = id + 1;
        en_vix[m] = en_nev + 1;
        en_nev = en_nev + 1;
        j = j + 1;
        if en_isid(j, en_sym_folded) {
            j = j + 1;
        }
        if j >= MAX_TOK {
            fail_at(1, 0);
        }
        if en_p(j, P_EQ) {
            en_explicit[id] = 1;
            j = en_expr_end(j + 1);
            if j == 0 || j >= MAX_TOK {
                fail_at(1, 0);
            }
            if tok_kind[j - 1] == TK_STR {
                en_named[id] = 1;
            }
        } else if tok_kind[j] == TK_STR {
            if id >= EN_MAXE {
                fail_at(1, 0);
            }
            en_named[id] = 1;
            j = j + 1;
        }
        if j >= MAX_TOK {
            fail_at(1, 0);
        }
        if en_p(j, P_COMMA) {
            j = j + 1;
        } else if j != c {
            en_fail(84, tok_line[j], 14);
        }
    }
    if j < c {
        fail_at(1, 0);
    }
    let nev = en_nev;
    let vf = en_vfirst[id];
    if nev < vf {
        fail_at(1, 0);
    }
    en_nv[id] = nev - vf;
    if en_named[id] && en_explicit[id] {
        if i >= MAX_TOK {
            fail_at(1, 0);
        }
        en_err(88, tok_line[i]);
        en_m(17);
        en_sym(name);
        en_end();
    }
    return c + 1;
}

// A type at i: an enum's id + 1 when it is exactly one enum name.
fn en_ty_at(i: u64) -> u64 {
    let e = en_enum_at(i);
    if e && en_p(i + 1, P_DOT) == 0 && en_p(i + 1, P_LP) == 0 {
        return e;
    }
    return 0;
}

// Function f at line was declared "-> !" (the sugar's table, tl0c/lex.tl
// ds0_nvb): it never returns, so a branch ending in its call leaves (237).
@total fn en_noret_mark(f: u64, line: u64) -> u64 {
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    let r = 0;
    while r < ds0_nnv && r < DS_NV fuel DS_NV {
        let n = ds0_nvl[r];
        if n <= 4096 && sym_len[f] == n && ds0_nvline[r] == line {
            let b = sym_start[f];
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
                en_noret[f] = 1;
            }
        }
        r = r + 1;
    }
    return 0;
}

// Function f returns enum en_fret[f], its type at t: when it is an error
// result and every return in the body is "return E.V;" with V not Ok, f
// cannot report success (np_rev writes revert data and always returns
// PcStatus.Rev), so its result holds no failure to handle (237's drop rule
// skips it).
@total fn en_nook_mark(f: u64, t: u64) -> u64 {
    if f >= SYM_CAP || t >= EN_TOK1 {
        fail_at(1, 0);
    }
    let e = en_fret[f];
    if e == 0 {
        return 0;
    }
    let lb = t + 1;
    if en_p(lb, P_LB) == 0 {
        return 0;
    }
    let rb = en_close(lb);
    let j = lb;
    let nret = 0;
    while j < rb && j < MAX_TOK - 5 fuel MAX_TOK {
        if tok_kind[j] == TK_IDENT && tok_val[j] == S_RETURN {
            if en_enum_at(j + 1) != e || en_p(j + 2, P_DOT) == 0 || tok_kind[j + 3] != TK_IDENT || en_isid(j + 3, en_sym_ok) || en_p(j + 4, P_SEMI) == 0 {
                return 0;
            }
            nret = 1;
        }
        j = j + 1;
    }
    if nret > 0 {
        en_nook[f] = 1;
    }
    return 0;
}

@total fn en_scan_fn(i: u64) -> u64 {
    if i >= EN_TOK1 {
        fail_at(1, 0);
    }
    let f = tok_val[i + 1];
    if en_p(i + 2, P_LP) == 0 {
        return 0;
    }
    let c = en_close(i + 2);
    let j = i + 3;
    if c >= EN_TOK1 {
        fail_at(1, 0);
    }
    let first = en_npty;
    let np = 0;
    let any = 0;
    // Each parameter moves j forward, so np stays under MAX_TOK.
    while np < MAX_TOK && j < c fuel MAX_TOK {
        // name : type
        let t = en_ty_at(j + 2);
        if en_npty == EN_MAXP {
            fail_lim(15, tok_line[j]);
        }
        en_pty[en_npty] = t;
        en_npty = en_npty + 1;
        if t {
            any = 1;
        }
        np = np + 1;
        j = en_expr_end(j + 2);
        if en_p(j, P_COMMA) {
            j = j + 1;
        }
    }
    if any {
        if f >= SYM_CAP {
            fail_at(1, 0);
        }
        en_fp[f] = first + 1;
        en_fnp[f] = np;
    } else {
        en_npty = first;
    }
    if en_p(c + 1, P_ARROW) {
        if f >= SYM_CAP {
            fail_at(1, 0);
        }
        en_fret[f] = en_ty_at(c + 2);
        en_noret_mark(f, tok_line[i]);
        en_nook_mark(f, c + 2);
    }
    return 0;
}

@total fn en_pass1() -> u64 {
    // Enum names first: signatures may name enums declared later.
    let i = 0;
    let depth = 0;
    let it = 0;
    // Each pass moves i forward; depth <= i.
    while it < MAX_TOK && i < EN_TOK1 && tok_kind[i] != TK_EOF fuel MAX_TOK {
        it = it + 1;
        if en_p(i, P_LB) {
            if depth >= MAX_TOK {
                fail_at(1, 0);
            }
            depth = depth + 1;
            i = i + 1;
        } else if en_p(i, P_RB) {
            // A stray } at the top level is the parser's error, not an underflow.
            if depth > 0 {
                depth = depth - 1;
            }
            i = i + 1;
        } else if depth == 0 && en_isid(i, en_sym_enum) && tok_kind[i + 1] == TK_IDENT {
            i = en_scan_enum(i);
        } else {
            i = i + 1;
        }
    }
    if i < EN_TOK1 && tok_kind[i] != TK_EOF {
        fail_at(1, 0);
    }
    i = 0;
    depth = 0;
    while i < EN_TOK1 && tok_kind[i] != TK_EOF fuel MAX_TOK {
        if en_p(i, P_LB) {
            if depth >= MAX_TOK {
                fail_at(1, 0);
            }
            depth = depth + 1;
        } else if en_p(i, P_RB) {
            if depth > 0 {
                depth = depth - 1;
            }
        } else if depth == 0 && en_p(i, P_AT) && en_isid(i + 1, en_sym_needs) && en_p(i + 2, P_LP) {
            if i + 6 >= MAX_TOK {
                fail_at(1, 0);
            }
            if tok_kind[i + 3] != TK_IDENT || en_p(i + 4, P_RP) == 0 || en_p(i + 5, P_AT) == 0 || en_isid(i + 6, en_sym_expand) == 0 {
                en_xfail(8, tok_line[i]);
            }
            let nd = tok_val[i + 3];
            if nd >= T0_U64_MAX {
                fail_at(1, 0);
            }
            en_npend = nd + 1;
        } else if depth == 0 && en_p(i, P_AT) && en_isid(i + 1, en_sym_expand) {
            en_scan_expand(i + 2);
            en_npend = 0;
        } else if depth == 0 && en_p(i, P_AT) && en_isid(i + 1, en_sym_kinds) && en_p(i + 2, P_LP) {
            if i + 5 >= MAX_TOK {
                fail_at(1, 0);
            }
            if tok_kind[i + 3] != TK_STR || tok_len[i + 3] == 0 || en_p(i + 4, P_RP) == 0 {
                en_err(160, tok_line[i]);
                en_m2(5);
                en_end();
            }
            let kf = en_file_at(i);
            if kf == 0 || kf > MAX_FILES {
                fail_at(1, 0);
            }
            en_fesc[kf - 1] = 1;
        } else if depth == 0 && tok_kind[i] == TK_IDENT && tok_kind[i + 1] == TK_IDENT && tok_val[i] <= S_FN {
            let n = tok_val[i + 1];
            if n >= SYM_CAP {
                fail_at(1, 0);
            }
            if en_ename[n] {
                en_err(86, tok_line[i]);
                en_m(13);
                en_sym(n);
                en_end();
            }
            if tok_val[i] == S_CONST {
                en_cst[n] = 1;
                en_fam_const(i);
            } else if tok_val[i] == S_VAR && en_p(i + 2, P_COLON) {
                if n >= SYM_CAP {
                    fail_at(1, 0);
                }
                en_gv[n] = en_ty_at(i + 3);
                if en_p(i + 3, P_LS) && i + 5 < MAX_TOK && en_p(i + 5, P_SEMI) {
                    en_gae[n] = en_ty_at(i + 4);
                }
            } else if tok_val[i] == S_FN {
                en_scan_fn(i);
            }
        }
        i = i + 1;
    }
    en_fam_commit();
    return 0;
}

// ---- pass 2: the rewrite ----

// Pushes the bytes of the string token t onto the string pool.
@total fn en_push_str(t: u64, line: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let n = tok_len[t];
    let b = tok_val[t];
    // A string token's bytes lie in str_pool and are no longer than the source.
    if n > MAX_SRC || b > STR_CAP {
        fail_at(1, 0);
    }
    let q = 0;
    while q < n fuel MAX_SRC {
        let p = b + q;
        if p >= STR_CAP {
            fail_at(1, 0);
        }
        str_push(str_pool[p], line);
        q = q + 1;
    }
    return 0;
}

// An enum declaration at i (the word enum): its items.
@total fn en_decl(i: u64, priv: u64) -> u64 {
    if i >= EN_TOK1 {
        fail_at(1, 0);
    }
    let name = tok_val[i + 1];
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    let e1 = en_ename[name];
    let id = EN_MAXE;
    if e1 != 0 {
        id = e1 - 1;
    }
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    let line = tok_line[i];
    let lb = en_enum_lb(i);
    let c = en_close(lb);
    let j = lb + 1;
    let k = 0;
    let s0 = n_str;
    let pv = en_sym_priv;
    if c >= MAX_TOK || id >= EN_MAXE || pv == 0 {
        fail_at(1, 0);
    }
    // Each variant moves j forward, so k stays under MAX_TOK.
    while k < MAX_TOK && j < c fuel MAX_TOK {
        if id >= EN_MAXE {
            fail_at(1, 0);
        }
        // k < en_nv[id]: pass 1 counted the same variants.
        let vf = en_vfirst[id];
        if vf >= EN_MAXV {
            fail_at(1, 0);
        }
        let vi = vf + k;
        if vi >= EN_MAXV {
            fail_at(1, 0);
        }
        let m = en_vm[vi];
        let vl = tok_line[j];
        if priv {
            en_outid(pv - 1, vl);
        }
        en_outid(S_CONST, vl);
        en_outid(m, vl);
        en_outp(P_EQ, vl);
        j = j + 1;
        if en_isid(j, en_sym_folded) {
            j = j + 1;
        }
        if j >= MAX_TOK {
            fail_at(1, 0);
        }
        if en_p(j, P_EQ) {
            let e = en_expr_end(j + 1);
            en_emit(j + 1, e);
            j = e;
        } else if k == 0 {
            en_out(TK_NUM, 0, 0, vl);
        } else {
            if vi == 0 {
                fail_at(1, 0);
            }
            en_outid(en_vm[vi - 1], vl);
            en_outp(P_PLUS, vl);
            en_out(TK_NUM, 1, 0, vl);
        }
        en_outp(P_SEMI, vl);
        if j >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[j] == TK_STR {
            en_push_str(j, vl);
            j = j + 1;
        }
        if en_named[id] {
            str_push('|', vl);
        }
        if en_p(j, P_COMMA) {
            j = j + 1;
        }
        k = k + 1;
    }
    if j < c {
        fail_at(1, 0);
    }
    if priv {
        en_outid(pv - 1, line);
    }
    en_outid(S_CONST, line);
    if id >= EN_MAXE {
        fail_at(1, 0);
    }
    en_outid(en_cntsym[id], line);
    en_outp(P_EQ, line);
    en_out(TK_NUM, en_nv[id], 0, line);
    en_outp(P_SEMI, line);
    if en_named[id] {
        let ns = n_str;
        if ns < s0 {
            fail_at(1, 0);
        }
        let n = ns - s0;
        if priv {
            en_outid(pv - 1, line);
        }
        en_outid(S_VAR, line);
        en_outid(en_nmsym[id], line);
        en_outp(P_COLON, line);
        en_outp(P_LS, line);
        en_outid(S_U8, line);
        en_outp(P_SEMI, line);
        en_out(TK_NUM, n + 1, 0, line);
        en_outp(P_RS, line);
        en_outp(P_EQ, line);
        en_out(TK_STR, s0, n, line);
        en_outp(P_SEMI, line);
    }
    return c + 1;
}

// An enum-indexed table at i (the word var): var T: [u8; E] = { E.A =>
// "a", E.B => "b", }; every variant once, in any order. It becomes the byte
// table T with each string followed by '|', in value order, so the k-th
// entry is variant k's however the source lists them.
var en_tabtok: [u64; EN_MAXV];

@total fn en_table_at(i: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[i] == TK_IDENT && tok_val[i] == S_VAR && un_tk(i + 1) == TK_IDENT && en_p(i + 2, P_COLON) && en_p(i + 3, P_LS) && un_tk(i + 4) == TK_IDENT && un_tv(i + 4) == S_U8 && en_p(i + 5, P_SEMI) && en_enum_at(i + 6) && en_p(i + 7, P_RS) && en_p(i + 8, P_EQ) && en_p(i + 9, P_LB);
}

fn en_table(i: u64) -> u64 {
    let e = en_enum_at(i + 6);
    if i >= MAX_TOK || e == 0 || e > EN_MAXE {
        fail_at(1, 0);
    }
    let line = tok_line[i];
    if en_explicit[e - 1] {
        en_err(88, line);
        en_m(17);
        en_sym(en_esym[e - 1]);
        en_end();
    }
    let ms = en_mstamp;
    if ms >= T0_U64_MAX {
        fail_at(1, 0);
    }
    en_mstamp = ms + 1;
    let c = en_close(i + 9);
    let j = i + 10;
    if c >= MAX_TOK {
        fail_at(1, 0);
    }

    // Each entry moves j forward, so at most MAX_TOK of them.
    let it = 0;
    while it < MAX_TOK && j < c fuel MAX_TOK {
        it = it + 1;
        if en_enum_at(j) == 0 || en_p(j + 1, P_DOT) == 0 {
            en_fail(84, tok_line[j], 15);
        }
        let m = en_member(j);
        if m >= SYM_CAP {
            fail_at(1, 0);
        }
        if en_vt[m] != e {
            en_err(82, tok_line[j]);
            en_m(10);
            en_sym(m);
            en_m(9);
            if i >= EN_TOK1 {
                fail_at(1, 0);
            }
            en_sym(tok_val[i + 1]);
            en_end();
        }
        // m is a variant of e, so en_vix[m] is set.
        let x1 = en_vix[m];
        if x1 == 0 || x1 > EN_MAXV {
            fail_at(1, 0);
        }
        let x = x1 - 1;
        if en_cov[x] == en_mstamp {
            en_err(81, tok_line[j]);
            en_m(7);
            en_sym(m);
            en_end();
        }
        en_cov[x] = en_mstamp;
        if en_p(j + 3, P_EQ) == 0 || en_p(j + 4, P_GT) == 0 || un_tk(j + 5) != TK_STR {
            en_fail(84, tok_line[j], 15);
        }
        en_tabtok[x] = j + 5;
        j = j + 6;
        if en_p(j, P_COMMA) {
            j = j + 1;
        }
    }
    if j < c {
        fail_at(1, 0);
    }
    let k = en_vfirst[e - 1];
    let kend = en_vfirst[e - 1] + en_nv[e - 1];
    if kend > EN_MAXV {
        fail_at(1, 0);
    }
    let first = 1;
    while k < kend fuel EN_MAXV {
        if en_cov[k] != en_mstamp {
            if first {
                en_err(80, line);
                if i >= EN_TOK1 {
                    fail_at(1, 0);
                }
                en_sym(tok_val[i + 1]);
                en_m(1);
            } else {
                err_put(',');
                err_put(' ');
            }
            first = 0;
            en_sym(en_vm[k]);
        }
        k = k + 1;
    }
    if first == 0 {
        en_end();
    }
    let s0 = n_str;
    k = en_vfirst[e - 1];
    while k < kend fuel EN_MAXV {
        en_push_str(en_tabtok[k], line);
        str_push('|', line);
        k = k + 1;
    }
    let ns = n_str;
    if ns < s0 {
        fail_at(1, 0);
    }
    let n = ns - s0;
    en_outid(S_VAR, line);
    en_copy(i + 1);
    en_outp(P_COLON, line);
    en_outp(P_LS, line);
    en_outid(S_U8, line);
    en_outp(P_SEMI, line);
    en_out(TK_NUM, n + 1, 0, line);
    en_outp(P_RS, line);
    en_outp(P_EQ, line);
    en_out(TK_STR, s0, n, line);
    en_outp(P_SEMI, line);
    if en_p(c + 1, P_SEMI) == 0 {
        en_fail(84, line, 15);
    }
    return c + 2;
}

// The arms of the match whose scrutinee is st..b and body b..c: checks
// them; returns the arm count (en_mswild[en_nms]: whether the last is _).
fn en_arms(b: u64, c: u64, st: u64, line: u64) -> u64 {
    let ms = en_mstamp;
    if ms >= T0_U64_MAX || c >= MAX_TOK {
        fail_at(1, 0);
    }
    en_mstamp = ms + 1;
    let stamp = ms + 1;
    let e = 0;
    let n = 0;
    let wild = 0;
    let cov = 0;
    let j = b + 1;
    // Each arm moves j forward, so n stays under MAX_TOK.
    while n < MAX_TOK && j < c fuel MAX_TOK {
        if wild {
            en_fail(85, tok_line[j], 11);
        }
        // The patterns a | b | ...: each moves j forward.
        let pn = 0;
        let more = 1;
        while pn < MAX_TOK && more fuel MAX_TOK {
            pn = pn + 1;
            if j >= MAX_TOK {
                fail_at(1, 0);
            }
            if en_isid(j, en_sym_us) {
                wild = 1;
                j = j + 1;
            } else if en_enum_at(j) && en_p(j + 1, P_DOT) {
                let m = en_member(j);
                if m >= SYM_CAP {
                    fail_at(1, 0);
                }
                let ev = en_vt[m];
                if ev == 0 {
                    en_fail(84, tok_line[j], 15);
                }
                if e == 0 {
                    e = ev;
                    en_gate_chk(e, tok_line[j]);
                } else if ev != e {
                    if e > EN_MAXE {
                        fail_at(1, 0);
                    }
                    en_err(82, tok_line[j]);
                    en_m(10);
                    en_sym(m);
                    en_m(9);
                    en_m(0);
                    en_sym(en_esym[e - 1]);
                    en_end();
                }
                let x1 = en_vix[m];
                if x1 == 0 || x1 > EN_MAXV {
                    fail_at(1, 0);
                }
                let x = x1 - 1;
                if en_cov[x] == stamp {
                    en_err(81, tok_line[j]);
                    en_m(7);
                    en_sym(m);
                    en_end();
                }
                en_cov[x] = stamp;
                // Each covered variant is distinct, so cov < EN_MAXV.
                if cov >= EN_MAXV {
                    fail_at(1, 0);
                }
                cov = cov + 1;
                j = j + 3;
            } else {
                en_fail(84, tok_line[j], 15);
            }
            if j >= MAX_TOK {
                fail_at(1, 0);
            }
            if en_p(j, P_PIPE) == 0 {
                more = 0;
            } else {
                if wild {
                    en_fail(84, tok_line[j], 15);
                }
                j = j + 1;
            }
        }
        if more || j >= MAX_TOK {
            fail_at(1, 0);
        }
        if en_p(j, P_EQ) == 0 || en_p(j + 1, P_GT) == 0 || en_p(j + 2, P_LB) == 0 {
            en_fail(84, tok_line[j], 15);
        }
        let cl = en_close(j + 2);
        if cl >= MAX_TOK {
            fail_at(1, 0);
        }
        j = cl + 1;
        if en_p(j, P_COMMA) {
            j = j + 1;
        }
        n = n + 1;
    }
    if j < c {
        fail_at(1, 0);
    }
    if n == 0 {
        en_fail(84, line, 15);
    }
    if e != 0 {
        if e > EN_MAXE {
            fail_at(1, 0);
        }
        // The scrutinee is of the arms' enum.
        let t = en_type(st, b);
        if t != e {
            en_err(82, line);
            en_m(0);
            en_tyname(t, e);
            en_m(20);
            en_sym(en_esym[e - 1]);
            en_end();
        }
        let nv = en_nv[e - 1];
        if wild && cov == nv {
            en_fail(85, line, 12);
        }
        if wild == 0 && cov < nv {
            en_err(80, line);
            en_m(0);
            en_sym(en_esym[e - 1]);
            en_m(1);
            let k = en_vfirst[e - 1];
            let kend = en_vfirst[e - 1] + nv;
            if kend > EN_MAXV {
                fail_at(1, 0);
            }
            let first = 1;
            while k < kend fuel EN_MAXV {
                if en_cov[k] != stamp {
                    if first == 0 {
                        err_put(',');
                        err_put(' ');
                    }
                    first = 0;
                    en_sym(en_vm[k]);
                }
                k = k + 1;
            }
            en_end();
        }
    }
    // en_match checked that a match is free.
    let nm = en_nms;
    if nm >= EN_MAXM {
        fail_at(1, 0);
    }
    en_mswild[nm] = wild;
    return n;
}

// The next arm of the innermost match, at j: emits its if, else if or
// else and returns the index of its block's brace.
@total fn en_arm_head(j: u64) -> u64 {
    // Called with a match open; it has fewer arms than tokens.
    let ns = en_nms;
    if ns == 0 || ns > EN_MAXM || j >= MAX_TOK {
        fail_at(1, 0);
    }
    let m = ns - 1;
    let k = en_msk[m];
    if k >= MAX_TOK {
        fail_at(1, 0);
    }
    en_msk[m] = k + 1;
    let line = tok_line[j];
    let last = k + 1 == en_msn[m];
    if en_isid(j, en_sym_us) || (last && en_mswild[m] == 0) {
        if k == 0 {
            en_outid(S_IF, line);
            en_out(TK_NUM, 1, 0, line);
        } else {
            en_outid(S_ELSE, line);
        }
        while j < MAX_TOK && en_p(j, P_LB) == 0 fuel MAX_TOK {
            j = j + 1;
        }
        if j >= MAX_TOK {
            fail_at(1, 0);
        }
        return j;
    }
    if k > 0 {
        en_outid(S_ELSE, line);
    }
    en_outid(S_IF, line);
    let first = 1;
    // Each pattern moves j forward.
    let pn = 0;
    let more = 1;
    while pn < MAX_TOK && more fuel MAX_TOK {
        pn = pn + 1;
        if first == 0 {
            en_outp(P_OROR, line);
        }
        first = 0;
        en_outid(en_mssym[m], line);
        en_outp(P_EQEQ, line);
        if j >= MAX_TOK {
            fail_at(1, 0);
        }
        en_outid(en_member(j), line);
        j = j + 3;
        if j >= MAX_TOK {
            fail_at(1, 0);
        }
        if en_p(j, P_PIPE) == 0 {
            more = 0;
        } else {
            j = j + 1;
        }
    }
    if more || j >= MAX_TOK {
        fail_at(1, 0);
    }
    return j + 2;
}

// A match statement at i (the word match).
fn en_match(i: u64, depth: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    let line = tok_line[i];
    let st = i + 1;
    let b = st;
    let d = 0;
    // The scan stops at EOF (an error) before the end of the tokens; d <= b.
    while b < MAX_TOK fuel MAX_TOK {
        if tok_kind[b] == TK_EOF {
            en_fail(84, line, 15);
        }
        if tok_kind[b] == TK_P {
            let v = tok_val[b];
            if v == P_LP || v == P_LS {
                if d >= MAX_TOK {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if v == P_RP || v == P_RS {
                if d == 0 {
                    fail_at(1, 0);
                }
                d = d - 1;
            } else if v == P_LB && d == 0 {
                break;
            } else if v == P_SEMI || v == P_RB {
                en_fail(84, line, 15);
            }
        }
        b = b + 1;
    }
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    if b == st {
        en_fail(84, line, 15);
    }
    let c = en_close(b);
    if en_nms == EN_MAXM {
        fail_at(48, line);
    }
    let n = en_arms(b, c, st, line);
    let sym = 0;
    if b == st + 1 && tok_kind[st] == TK_IDENT {
        if st >= MAX_TOK {
            fail_at(1, 0);
        }
        sym = tok_val[st];
    } else {
        // let __enN = scrutinee;
        let w = en_word(6, 1);
        if w == 0 {
            fail_at(1, 0);
        }
        let p = en_buf_sym(w - 1, 0);
        // p is the length of __en.
        if p >= 480 {
            fail_at(1, 0);
        }
        let v = en_tmp;
        if v >= T0_U64_MAX {
            fail_at(1, 0);
        }
        en_tmp = v + 1;
        let digits = 1;
        let x = v;
        // A u64 has at most 20 digits.
        while digits < 20 && x >= 10 fuel 20 {
            x = x / 10;
            digits = digits + 1;
        }
        if digits > 20 {
            fail_at(1, 0);
        }
        let r = 0;
        let q = digits;
        x = v;
        while r < 20 && q > 0 fuel 20 {
            r = r + 1;
            q = q - 1;
            en_nbuf[p + q] = '0' + x % 10;
            x = x / 10;
        }
        sym = sym_intern(2, 0, p + digits);
        en_outid(S_LET, line);
        en_outid(sym, line);
        en_outp(P_EQ, line);
        en_emit(st, b);
        en_outp(P_SEMI, line);
    }
    if en_nms >= EN_MAXM {
        fail_at(48, line);
    }
    en_msdepth[en_nms] = depth;
    en_mssym[en_nms] = sym;
    en_msk[en_nms] = 0;
    en_msn[en_nms] = n;
    en_msend[en_nms] = c;
    en_nms = en_nms + 1;
    return en_arm_head(b + 1);
}

// Whether the token before i ends a statement or opens or closes a block.
@total fn en_stmt_start(i: u64) -> u64 {
    return i > 0 && (en_p(i - 1, P_SEMI) || en_p(i - 1, P_LB) || en_p(i - 1, P_RB));
}

// Whether the token at i can come just before an operand of == or !=.
@total fn en_lbound(i: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[i] == TK_P {
        let v = tok_val[i];
        return v == P_LP || v == P_COMMA || v == P_ANDAND || v == P_OROR || v == P_EQ || v == P_LB || v == P_SEMI;
    }
    if tok_kind[i] == TK_IDENT {
        let v = tok_val[i];
        return v == S_IF || v == S_WHILE || v == S_RETURN;
    }
    return 0;
}

@total fn en_rbound(i: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[i] == TK_P {
        let v = tok_val[i];
        return v == P_RP || v == P_COMMA || v == P_ANDAND || v == P_OROR || v == P_SEMI || v == P_LB || v == P_RS;
    }
    return tok_kind[i] == TK_EOF;
}

// Error 89 when s..e is a folded variant E.V.
fn en_fold(s: u64, e: u64) -> u64 {
    if s >= EN_TOK2 || e != s + 3 || en_enum_at(s) == 0 || en_p(s + 1, P_DOT) == 0 {
        return 0;
    }
    let m = en_member(s);
    if m >= SYM_CAP {
        fail_at(1, 0);
    }
    let x = en_vix[m];
    if x == 0 || x > EN_MAXV {
        return 0;
    }
    if en_vfold[x - 1] {
        en_err(89, tok_line[s]);
        en_sym(m);
        en_m(22);
        en_end();
    }
    return 0;
}

// A comparison (== != < > <= >=) at i: two enums must be the same, and an
// enum is no number.
fn en_cmp(i: u64) -> u64 {
    if i < 2 {
        return 0;
    }
    let s = EN_NONE;
    let j = i - 1;
    if en_p(j, P_RP) {
        let o = en_open(j);
        if o != EN_NONE && o > 0 && o < MAX_TOK {
            s = o;
            if tok_kind[o - 1] == TK_IDENT {
                s = o - 1;
            }
        }
    } else if tok_kind[j] == TK_IDENT {
        s = j;
        if j >= 2 && en_p(j - 1, P_DOT) && en_enum_at(j - 2) {
            s = j - 2;
        }
    } else if tok_kind[j] == TK_NUM {
        s = j;
    }
    if s == EN_NONE || s == 0 {
        return 0;
    }
    if en_lbound(s - 1) == 0 {
        return 0;
    }
    let r = i + 1;
    let e = EN_NONE;
    if r >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[r] == TK_IDENT {
        e = r + 1;
        if en_p(r + 1, P_LP) {
            e = en_close(r + 1) + 1;
        } else if en_p(r + 1, P_DOT) && un_tk(r + 2) == TK_IDENT {
            e = r + 3;
        }
    } else if tok_kind[r] == TK_NUM {
        e = r + 1;
    } else if en_p(r, P_LP) {
        e = en_close(r) + 1;
    }
    if e == EN_NONE {
        return 0;
    }
    if en_rbound(e) == 0 {
        return 0;
    }
    en_fold(s, i);
    en_fold(r, e);
    let a = en_type(s, i);
    let b = en_type(r, e);
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    en_gate_chk(a, tok_line[i]);
    en_gate_chk(b, tok_line[i]);
    let bad = 0;
    if a != 0 && a != EN_LIT && b != 0 && b != EN_LIT && a != b {
        bad = 1;
    }
    if (a == EN_LIT && b != 0 && b != EN_LIT) || (b == EN_LIT && a != 0 && a != EN_LIT) {
        bad = 1;
    }
    if bad {
        if i >= MAX_TOK {
            fail_at(1, 0);
        }
        en_err(82, tok_line[i]);
        en_m(18);
        if a == EN_LIT {
            en_m(4);
        } else {
            // bad: a is an enum here.
            if a == 0 || a > EN_MAXE {
                fail_at(1, 0);
            }
            en_sym(en_esym[a - 1]);
        }
        en_m(19);
        if b == EN_LIT {
            en_m(4);
        } else {
            if b == 0 || b > EN_MAXE {
                fail_at(1, 0);
            }
            en_sym(en_esym[b - 1]);
        }
        en_end();
    }
    return 0;
}

// A call of f at i: its enum-typed parameters' arguments.
fn en_call(i: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    let f = tok_val[i];
    let c = en_close(i + 1);
    let j = i + 2;
    let k = 0;
    if f >= SYM_CAP || c >= MAX_TOK {
        fail_at(1, 0);
    }
    // Called only when f has enum parameters (en_fp[f] != 0).
    let fp = en_fp[f];
    if fp == 0 || fp > EN_MAXP {
        fail_at(1, 0);
    }
    // Each argument moves j forward, so k stays under MAX_TOK.
    while k < MAX_TOK && j < c && k < en_fnp[f] fuel MAX_TOK {
        let e = en_expr_end(j);
        if e >= MAX_TOK {
            fail_at(1, 0);
        }
        let pi = fp - 1 + k;
        if pi >= EN_MAXP {
            fail_at(1, 0);
        }
        let t = en_pty[pi];
        if t {
            en_want(t, j, e, tok_line[j]);
        }
        k = k + 1;
        j = e + 1;
    }
    return 0;
}

// ---- error results (237) ----
//
// An enum whose first variant (value 0) is Ok is an error result: IfRes,
// PcStatus, XeStat, EvStatus, PpErr, ... Its non-Ok values are failures a
// caller must handle on every path; two shapes are error 237:
//
//   - a call of a function declared to return one, as an expression
//     statement (f(x);): the failure is thrown away;
//   - a positive test of success, f(x) == E.Ok, as a top-level term of an
//     if or else-if condition whose chain has no else and whose branch does
//     not leave (its last statement is not return, break, continue or a
//     call of a function that never returns): a failure falls through to
//     the code after the chain, which runs as if the step had succeeded
//     (imp_body's transactions-root check, 764af903 / #782).
//
// An intended ignore says why: @ignore("why") just before the statement
// (the call, or the if whose condition holds the test; else @ignore("why")
// if ... for an else-if). The attribute emits nothing, an @ignore that
// covers no such site is 237 too, and scripts/meter.d/ignores.sh counts
// them under a ratchet.

// Whether enum e (id + 1) is an error result: its first variant is Ok.
@total fn en_isres(e: u64) -> u64 {
    if e == 0 || en_sym_ok == 0 {
        return 0;
    }
    if e > EN_MAXE {
        fail_at(1, 0);
    }
    if en_nv[e - 1] == 0 {
        return 0;
    }
    let x = en_vfirst[e - 1];
    if x >= EN_MAXV {
        fail_at(1, 0);
    }
    return en_vs[x] == en_sym_ok - 1;
}

// A 237 at line, message k (with the callee's symbol f when f != EN_NONE).
@total fn en_res_err(line: u64, f: u64, k: u64) -> ! {
    en_err(237, line);
    if f != EN_NONE {
        en_m(23);
        en_sym(f);
    }
    en_m(k);
    en_end();
    return 0;
}

// The statement at i is covered by an @ignore: it is used.
@total fn en_ign_at(i: u64) -> u64 {
    if en_ign != 0 && en_ign == i + 1 {
        en_ign_used = 1;
        return 1;
    }
    return 0;
}

// The pending @ignore covered nothing: 237.
@total fn en_ign_close() -> u64 {
    if en_ign != 0 && en_ign_used == 0 {
        let t = en_ign - 1;
        if t >= MAX_TOK {
            fail_at(1, 0);
        }
        en_res_err(tok_line[t], EN_NONE, 26);
    }
    en_ign = 0;
    en_ign_used = 0;
    return 0;
}

// A call statement at i (en_fret[f] an error result): dropped unless
// ignored.
fn en_res_drop(i: u64) -> u64 {
    if i >= EN_TOK1 {
        fail_at(1, 0);
    }
    let f = tok_val[i];
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    if en_isres(en_fret[f]) == 0 || en_nook[f] != 0 || en_p(i + 1, P_LP) == 0 {
        return 0;
    }
    if en_stmt_start(i) == 0 && en_ign != i + 1 {
        return 0;
    }
    let c = en_close(i + 1);
    if c >= EN_TOK1 || en_p(c + 1, P_SEMI) == 0 {
        return 0;
    }
    if en_ign_at(i) {
        return 0;
    }
    en_res_err(tok_line[i], f, 24);
    return 0;
}

// The { that opens the block after a condition starting at i (skipping
// bracket groups), or EN_NONE at ; or }.
@total fn en_cond_lb(i: u64) -> u64 {
    let m = i;
    let it = 0;
    while it < MAX_TOK && m < MAX_TOK && tok_kind[m] != TK_EOF fuel MAX_TOK {
        it = it + 1;
        if en_p(m, P_LB) {
            return m;
        }
        if en_p(m, P_SEMI) || en_p(m, P_RB) {
            return EN_NONE;
        }
        if en_p(m, P_LP) || en_p(m, P_LS) {
            m = en_close(m);
        }
        m = m + 1;
    }
    return EN_NONE;
}

// Whether the block lb..rb surely leaves: its last statement is return,
// break, continue, exit(...) or a call of a function that never returns.
@total fn en_leaves(lb: u64, rb: u64) -> u64 {
    if rb >= MAX_TOK || lb >= MAX_TOK || rb < lb + 2 || en_p(rb - 1, P_SEMI) == 0 {
        return 0;
    }
    let k = rb - 2;
    let it = 0;
    while it < MAX_TOK && k > lb fuel MAX_TOK {
        it = it + 1;
        if en_p(k, P_SEMI) || en_p(k, P_LB) || en_p(k, P_RB) {
            break;
        }
        if en_p(k, P_RP) || en_p(k, P_RS) {
            let o = en_open(k);
            if o >= MAX_TOK || o <= lb {
                return 0;
            }
            k = o;
        }
        k = k - 1;
    }
    let st = k + 1;
    if st >= MAX_TOK || tok_kind[st] != TK_IDENT {
        return 0;
    }
    let v = tok_val[st];
    if v == S_RETURN || v == S_BREAK || v == S_CONTINUE || v == S_EXIT {
        return 1;
    }
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    return en_noret[v] != 0 && en_p(st + 1, P_LP);
}

// A comparison == at i: f(..) == E.Ok, E an error result, as a top-level
// term of an if condition whose chain has no else, its branch not leaving.
fn en_res_fall(i: u64) -> u64 {
    if i < 3 || i >= MAX_TOK - 4 {
        return 0;
    }
    let r = i + 1;
    let e = en_enum_at(r);
    if e == 0 || en_p(r + 1, P_DOT) == 0 || en_isid(r + 2, en_sym_ok) == 0 || en_isres(e) == 0 {
        return 0;
    }
    if en_p(i - 1, P_RP) == 0 {
        return 0;
    }
    let o = en_open(i - 1);
    if o >= MAX_TOK {
        return 0;
    }
    if o == 0 || tok_kind[o - 1] != TK_IDENT || en_enum_at(o - 1) != 0 {
        return 0;
    }
    let s = o - 1;
    let f = tok_val[s];
    // Back to the if: other terms may stand before, inside no bracket.
    let k = s;
    let hd = EN_NONE;
    let it = 0;
    while it < MAX_TOK && k > 0 && hd == EN_NONE fuel MAX_TOK {
        it = it + 1;
        k = k - 1;
        if tok_kind[k] == TK_IDENT {
            let v = tok_val[k];
            if v == S_IF {
                hd = k;
                break;
            }
            if v == S_WHILE || v == S_RETURN || v == S_LET || v == S_ELSE {
                return 0;
            }
        } else if tok_kind[k] == TK_P {
            let p = tok_val[k];
            if p == P_SEMI || p == P_LB || p == P_RB || p == P_EQ || p == P_LP || p == P_LS || p == P_COMMA {
                return 0;
            }
            if p == P_RP || p == P_RS {
                let q = en_open(k);
                if q >= MAX_TOK {
                    return 0;
                }
                k = q;
            }
        }
    }
    if hd == EN_NONE {
        return 0;
    }
    let lb = en_cond_lb(r + 3);
    if lb == EN_NONE {
        return 0;
    }
    // The test must end its term: { && or || right after E.Ok.
    if lb != r + 3 && en_p(r + 3, P_ANDAND) == 0 && en_p(r + 3, P_OROR) == 0 {
        return 0;
    }
    if lb >= EN_TOK2 {
        return 0;
    }
    let rb = en_close(lb);
    if rb >= EN_TOK2 || en_leaves(lb, rb) {
        return 0;
    }
    // The rest of the chain: an else { handles the failure.
    let q = rb + 1;
    let n = 0;
    while n < MAX_TOK && q < EN_TOK2 fuel MAX_TOK {
        n = n + 1;
        if tok_kind[q] != TK_IDENT || tok_val[q] != S_ELSE {
            break;
        }
        if en_p(q + 1, P_LB) {
            return 0;
        }
        let lb2 = en_cond_lb(q + 1);
        if lb2 >= EN_TOK2 {
            return 0;
        }
        q = en_close(lb2) + 1;
    }
    if en_ign_at(hd) {
        return 0;
    }
    en_res_err(tok_line[i], f, 25);
    return 0;
}


// The checks at input token i (nothing is emitted).
fn en_check(i: u64) -> u64 {
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    let k = tok_kind[i];
    let v = tok_val[i];
    if k == TK_P {
        if v == P_EQEQ || v == P_NE || v == P_LT || v == P_GT || v == P_LE || v == P_GE {
            en_cmp(i);
        }
        if v == P_EQEQ && en_fn != 0 {
            en_res_fall(i);
        }
        if v == P_EQEQ || v == P_NE || v == P_LT || v == P_GT || v == P_LE || v == P_GE {
            en_gate_adj(i);
        }
        if EN_FAM_ON != 0 && (v == P_EQEQ || v == P_NE) {
            en_fam_chk(i);
        }
        return 0;
    }
    let fs = en_fn;
    if k != TK_IDENT || fs == 0 {
        return 0;
    }
    if fs > SYM_CAP {
        fail_at(1, 0);
    }
    if v == S_LET && un_tk(i + 1) == TK_IDENT {
        if i >= EN_TOK1 {
            fail_at(1, 0);
        }
        let x = tok_val[i + 1];
        let t = 0;
        let s = i + 3;
        let ann = 0;
        if en_p(i + 2, P_COLON) {
            ann = 1;
            t = en_ty_at(i + 3);
            s = i + 4;
            while s < MAX_TOK && en_p(s, P_EQ) == 0 && tok_kind[s] != TK_EOF fuel MAX_TOK {
                s = s + 1;
            }
            if s >= MAX_TOK {
                fail_at(1, 0);
            }
            s = s + 1;
        }
        let e = en_expr_end(s);
        if t {
            en_want(t, s, e, tok_line[i]);
        } else if ann == 0 {
            // an unannotated let takes its value's enum; let x: u64 = v
            // keeps x a plain number
            t = en_type(s, e);
            if t == EN_LIT {
                t = 0;
            }
        }
        en_set_local(x, t);
        return 0;
    }
    if v == S_RETURN && en_fret[fs - 1] {
        en_want(en_fret[fs - 1], i + 1, en_expr_end(i + 1), tok_line[i]);
        return 0;
    }
    if en_p(i + 1, P_EQ) && en_stmt_start(i) {
        let t = en_local(v);
        if t {
            en_want(t, i + 2, en_expr_end(i + 2), tok_line[i]);
        }
        return 0;
    }
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    if en_fret[v] {
        en_res_drop(i);
    }
    // Inside a function body (en_fn != 0), so i > 0.
    if en_fp[v] && en_p(i + 1, P_LP) && (i == 0 || tok_kind[i - 1] != TK_IDENT || tok_val[i - 1] != S_FN) {
        en_call(i);
    }
    return 0;
}

// A function's head at i (the word fn): its parameters' types as locals.
@total fn en_fn_head(i: u64) -> u64 {
    let sp = en_stamp;
    if sp >= T0_U64_MAX || i >= EN_TOK1 {
        fail_at(1, 0);
    }
    en_stamp = sp + 1;
    // The fn's name is an identifier: a symbol.
    let fv = tok_val[i + 1];
    if fv >= SYM_CAP {
        fail_at(1, 0);
    }
    en_fn = fv + 1;
    if en_p(i + 2, P_LP) == 0 {
        return 0;
    }
    let c = en_close(i + 2);
    // the body: the first { after the parameters, to its }
    en_fb0 = i;
    en_fb1 = i;
    let lb = c + 1;
    let q = 0;
    while q < 16 && lb < MAX_TOK && en_p(lb, P_LB) == 0 && tok_kind[lb] != TK_EOF fuel 16 {
        lb = lb + 1;
        q = q + 1;
    }
    if lb < MAX_TOK && en_p(lb, P_LB) {
        en_fb1 = en_close(lb);
    }
    let j = i + 3;
    // Each parameter moves j forward.
    let it = 0;
    while it < MAX_TOK && j < c fuel MAX_TOK {
        it = it + 1;
        en_set_local(tok_val[j], en_ty_at(j + 2));
        j = en_expr_end(j + 2);
        if en_p(j, P_COMMA) {
            j = j + 1;
        }
    }
    return 0;
}

fn en_rewrite() -> u64 {
    let i = 0;
    let depth = 0;
    let f = 0;
    en_nout = 0;
    // Each pass moves i forward and the scan stops at EOF; depth <= i.
    let it = 0;
    let done = 0;
    while it < MAX_TOK && done == 0 fuel MAX_TOK {
        it = it + 1;
        while f < n_fs && fs_tok[f] <= i fuel MAX_FILES {
            fs_tok[f] = en_nout;
            f = f + 1;
        }
        en_curf = f;
        if i >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[i] == TK_EOF {
            en_copy(i);
            done = 1;
            break;
        }
        // h: the token at i was handled (a declaration, table or match).
        let h = 0;
        if depth == 0 && en_p(i, P_AT) && en_isid(i + 1, en_sym_expand) {
            // an @expand function's own item emits nothing (en_out)
            en_mute = 1;
            i = i + 2;
            h = 1;
        } else if depth == 0 && en_p(i, P_AT) && en_isid(i + 1, en_sym_kinds) && en_p(i + 2, P_LP) {
            i = en_close(i + 2) + 1;
            if en_p(i, P_SEMI) {
                i = i + 1;
            }
            h = 1;
        } else if depth == 0 && en_p(i, P_AT) && en_isid(i + 1, en_sym_needs) && en_p(i + 2, P_LP) {
            i = en_close(i + 2) + 1;
            h = 1;
        } else if depth == 0 {
            if en_isid(i, en_sym_enum) && un_tk(i + 1) == TK_IDENT {
                i = en_decl(i, 0);
                h = 1;
            } else if en_isid(i, en_sym_priv) && en_isid(i + 1, en_sym_enum) && un_tk(i + 2) == TK_IDENT {
                i = en_decl(i + 1, 1);
                h = 1;
            } else {
                if tok_kind[i] == TK_IDENT && tok_val[i] == S_FN && un_tk(i + 1) == TK_IDENT {
                    en_fn_head(i);
                }
                if en_table_at(i) {
                    i = en_table(i);
                    h = 1;
                }
            }
        }
        if h == 0 {
            if en_p(i, P_LB) {
                if depth >= MAX_TOK {
                    fail_at(1, 0);
                }
                depth = depth + 1;
                en_copy(i);
                i = i + 1;
            } else if en_p(i, P_RB) {
                if depth > 0 {
                    depth = depth - 1;
                }
                en_copy(i);
                i = i + 1;
                if depth == 0 {
                    en_ign_close();
                    en_fn = 0;
                    en_mute = 0;
                }
                let ns = en_nms;
                if ns > 0 && depth == en_msdepth[ns - 1] {
                    if en_p(i, P_COMMA) {
                        i = i + 1;
                    }
                    if i == en_msend[ns - 1] {
                        en_nms = ns - 1;
                        i = i + 1;
                    } else {
                        i = en_arm_head(i);
                    }
                }
            } else if depth > 0 && en_p(i, P_AT) && en_isid(i + 1, en_sym_ignore) {
                if i >= MAX_TOK - 5 {
                    fail_at(1, 0);
                }
                if en_p(i + 2, P_LP) == 0 || tok_kind[i + 3] != TK_STR || en_p(i + 4, P_RP) == 0 {
                    en_fail(84, tok_line[i], 27);
                }
                en_ign_close();
                en_ign = i + 6;
                i = i + 5;
            } else if depth > 0 && en_isid(i, en_sym_match) && en_stmt_start(i) && en_p(i + 1, P_EQ) == 0 && en_p(i + 1, P_SEMI) == 0 {
                i = en_match(i, depth);
            } else {
                en_check(i);
                i = en_emit1(i);
            }
        }
    }
    if done == 0 {
        fail_at(1, 0);
    }
    let j = 0;
    while j < en_nout fuel MAX_TOK {
        tok_kind[j] = en_ok[j];
        tok_val[j] = en_ov[j];
        tok_len[j] = en_ol[j];
        tok_line[j] = en_oline[j];
        j = j + 1;
    }
    t0_n_tok = en_nout;
    return 0;
}

// After t0_lex, before t0_scope: rewrite enums, matches and @expand calls.
// A program that spells none of enum, expand and kinds is left as it is.
fn t0_enum() -> u64 {
    en_sym_enum = en_word(0, 0);
    en_sym_expand = en_word(8, 0);
    en_sym_kinds = en_word(10, 0);
    en_sym_needs = en_word(11, 0);
    en_sym_ok = en_word(12, 0);
    en_sym_ignore = en_word(13, 0);
    if en_sym_enum == 0 && en_sym_expand == 0 && en_sym_kinds == 0 && en_sym_ignore == 0 {
        return 0;
    }
    // Kind families are checked in programs that declare an enum or an
    // @expand function; one that only spells @kinds (a file it shares with
    // the node, such as x86dec.tl in tlc itself) just drops the attribute.
    en_famon = en_sym_enum != 0 || en_sym_expand != 0;
    en_sym_match = en_word(1, 0);
    en_sym_names = en_word(2, 1);
    en_sym_count = en_word(3, 1);
    en_sym_priv = en_word(4, 1);
    en_sym_us = en_word(5, 1);
    en_sym_folded = en_word(7, 0);
    en_sym_gate = en_word(9, 0);
    en_pass1();
    en_rewrite();
    return 0;
}

// A variant's const after tl0c/scope.tl (a priv enum's were renamed).
@total fn en_post_sym(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if cn_def[s] == 0 && sc_file[s] != 0 {
        return sc_new[s];
    }
    return s;
}

// After pass 1 (decls): an enum's variants have distinct values.
@total fn en_post() -> u64 {
    let e = 0;
    while e < en_n fuel EN_MAXE {
        if en_explicit[e] {
            let a = en_vfirst[e];
            let aend = en_vfirst[e] + en_nv[e];
            if aend > EN_MAXV {
                fail_at(1, 0);
            }
            while a < aend fuel EN_MAXV {
                let b = a + 1;
                while b < aend fuel EN_MAXV {
                    if cn_val[en_post_sym(en_vm[a])] == cn_val[en_post_sym(en_vm[b])] {
                        en_err(87, en_eline[e]);
                        en_m(16);
                        en_sym(en_esym[e]);
                        err_put(':');
                        err_put(' ');
                        en_sym(en_vm[a]);
                        err_put(',');
                        err_put(' ');
                        en_sym(en_vm[b]);
                        en_end();
                    }
                    b = b + 1;
                }
                a = a + 1;
            }
        }
        e = e + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
