// tl0c effect capabilities (docs/ARCHITECTURE.md, "tl0 safety: past bug
// classes as compile errors"): a function that does something only some
// callers may do names it, and every direct caller must hold it.
//
//     @effect(name)      calling this function is the effect name: every
//                     function that calls it must carry @effect(name) too
//                     (the effect passes up) or @grant(name) (90)
//     @grant(name)    this function is where name is allowed: it checked
//                     what the effect needs (a finalized block, a dealing
//                     that matches the one acked), and its callers need
//                     nothing
//
// A function carries at most one @effect and one @grant (a second, or a name
// that is not one identifier, is 60). The check is over the direct call
// graph (call2 through a function pointer is a raw site, as for @total), so
// every path to an effect passes through a grant: the grants are the audit
// list (tlc check0 reports caps, grants and the call sites checked).
//
// Bugs it would have stopped: a block's transactions left the mempool when
// the block was verified, not finalized (a nullified block lost them), and
// a dealer's dealing that differs from the one we acked got that ack again.

var ef_cap: [u64; SYM_CAP];     // @effect name symbol + 1 per function
var ef_grant: [u64; SYM_CAP];   // @grant name symbol + 1 per function
var ef_pc: u64;                 // pending, while pass 1 reads them
var ef_pg: u64;
var ef_ncap: u64;               // functions with @effect
var ef_ngrant: u64;             // functions with @grant
var ef_nsite: u64;              // call sites of @effect functions checked

// sf_attrs read @effect (g 0) or @grant (g 1); tp is at its "(".
@total fn ef_attr(g: u64) -> u64 {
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
    let v0 = tok_val[t];
    if v0 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    let v = v0 + 1;
    tp = t + 1;
    want_p(P_RP);
    if g == 0 {
        ef_pc = v;
    } else {
        ef_pg = v;
    }
    return 0;
}

// decl_fn: function name's @effect and @grant.
@total fn ef_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    ef_cap[name] = ef_pc;
    ef_grant[name] = ef_pg;
    if ef_pc != 0 {
        let c = ef_ncap;
        if c >= T0_U64_MAX {
            fail_at(1, 0);
        }
        ef_ncap = c + 1;
    }
    if ef_pg != 0 {
        let g = ef_ngrant;
        if g >= T0_U64_MAX {
            fail_at(1, 0);
        }
        ef_ngrant = g + 1;
    }
    ef_pc = 0;
    ef_pg = 0;
    return 0;
}

// After sf_graph: every call to a @effect(c) function is in a function with
// @effect(c) or @grant(c), else 90 at the call's line.
@total fn ef_check() -> u64 {
    if ef_ncap == 0 {
        return 0;
    }
    let i = 0;
    while i < n_fl fuel SF_FN {
        let me = fl_sym[i];
        let t = sf_bs[i];
        let e = sf_be[i];
        while t < e fuel MAX_TOK {
            if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
                let s = tok_val[t];
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                if sf_user(s) && ef_cap[s] != 0 {
                    let ns = ef_nsite;
                    if ns >= T0_U64_MAX {
                        fail_at(1, 0);
                    }
                    ef_nsite = ns + 1;
                    if me >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    if ef_cap[me] != ef_cap[s] && ef_grant[me] != ef_cap[s] {
                        sf_viol(90, tok_line[t]);
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

var ef_txt: [u8; 40] = "effects caps \0 grants \0 sites \0";

@total fn ef_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 40 fuel 40 {
        if ef_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 40 && ef_txt[i] != 0 fuel 40 {
        put(ef_txt[i]);
        i = i + 1;
    }
    return 0;
}

// tlc check0's line for programs that use @effect or @grant.
@total fn ef_report() -> u64 {
    if ef_ncap == 0 && ef_ngrant == 0 {
        return 0;
    }
    ef_putw(0);
    put_num(ef_ncap);
    ef_putw(1);
    put_num(ef_ngrant);
    ef_putw(2);
    put_num(ef_nsite);
    put('\n');
    return 0;
}

// ---- @budget: a function's per-stage time budget (no codegen effect) ----
//
//     @budget(stage=NAME, us_tx=NUM, ratchet=NUM, field=EXPR, per=REF)
//
// docs/engine/budgets.md's grammar (W3's, scripts/engine/budget.py reads it):
//     name := [a-z_]+ [ "." [a-z_]+ ]    a.b is a part of stage a
//     num  := digits [ "." digits ]
//     expr := sum { "|" sum }; sum := term { ("+" | "-") term };
//     term := ref [ "*" num ]; ref := ("P" | "PP" | "PD" | "F") "." [a-z_0-9]+
// All five keys, each once, in any order; a function may carry several; a
// stage is budgeted once in the program, and a part a.b needs stage a; a
// field and its per read either F lines or P, PP and PD lines, not both.
// Anything else is error 60, as any malformed attribute. The build does not
// change (the ELF is byte for byte the one without it): tlc build0 syms
// adds one line per budget after the functions' lines,
//     budget <fn> <start> <end> stage=.. us_tx=.. ratchet=.. field=.. per=..
// (the function's address range in the ELF, the values as written), which
// scripts/engine/budget.py --syms reads; tlc check0 prints "budgets N".

const BG_CAP = 1024;
var bg_n: u64;                    // budgets
var bg_p0: u64;                   // the first one sf_attrs is reading (pending)
var bg_fn: [u64; 1024];           // its function's symbol + 1
var bg_line: [u64; 1024];
var bg_vs: [u64; 5120];           // per budget and key: its value's tokens [vs, ve)
var bg_ve: [u64; 5120];
var bg_fam: u64;                  // the lines the expression read: bit 0 P/PP/PD, bit 1 F
var bg_keys: [u8; 48] = "stage us_tx ratchet field per P PP PD F \0";

// A symbol as written (scope.tl renames a file's priv names; sf_orig undoes it).
@total fn bg_orig(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let o = sf_orig[s];
    if o != 0 && o <= SYM_CAP {
        return o - 1;
    }
    return s;
}

// The word of bg_keys symbol s spells: 1 stage .. 5 per, 6 P, 7 PP, 8 PD,
// 9 F, or 0.
@total fn bg_key(s0: u64) -> u64 {
    let s = bg_orig(s0);
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let st = sym_start[s];
    let w = 1;
    let ws = 0;
    let i = 0;
    while i < 48 && bg_keys[i] != 0 fuel 48 {
        if bg_keys[i] == ' ' {
            if i >= ws && i - ws == n {
                let k = 0;
                let same = 1;
                while k < n && k < 48 fuel 48 {
                    let p = st + k;
                    let q = ws + k;
                    if p >= POOL_CAP || q >= 48 {
                        fail_at(1, 0);
                    }
                    if sym_pool[p] != bg_keys[q] {
                        same = 0;
                    }
                    k = k + 1;
                }
                if same {
                    return w;
                }
            }
            if w >= 16 {
                return 0;
            }
            w = w + 1;
            ws = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether symbol s is spelled with [a-z_] (dg 0) or [a-z_0-9] (dg 1) only.
@total fn bg_lower(s0: u64, dg: u64) -> u64 {
    let s = bg_orig(s0);
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let st = sym_start[s];
    if n == 0 || n > MAX_SRC {
        return 0;
    }
    let k = 0;
    while k < n fuel MAX_SRC {
        let p = st + k;
        if p >= POOL_CAP {
            fail_at(1, 0);
        }
        let c = sym_pool[p];
        if !((c >= 'a' && c <= 'z') || c == '_' || (dg && c >= '0' && c <= '9')) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// The source offset of number token t (lex.tl keeps start + 1 in tok_len),
// or MAX_SRC when it has none.
@total fn bg_src(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let o = tok_len[t];
    if tok_kind[t] != TK_NUM || o == 0 || o > MAX_SRC {
        return MAX_SRC;
    }
    return o - 1;
}

// Whether number token t is written with decimal digits only.
@total fn bg_digits(t: u64) -> u64 {
    let o = bg_src(t);
    if o >= MAX_SRC {
        return 0;
    }
    let i = o;
    let n = 0;
    while i < MAX_SRC && t0_is_word(src[i]) fuel MAX_SRC {
        let c = src[i];
        if c < '0' || c > '9' {
            return 0;
        }
        n = n + 1;
        i = i + 1;
    }
    return n != 0;
}

@total fn bg_isp(t: u64, p: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[t] == TK_P && tok_val[t] == p;
}

// Past token tp.
@total fn bg_adv() -> u64 {
    let t = tp;
    if t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    tp = t + 1;
    return 0;
}

// name := [a-z_]+ [ "." [a-z_]+ ]
@total fn bg_name() -> u64 {
    let t = tp;
    if t >= MAX_TOK - 3 {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT || bg_lower(tok_val[t], 0) == 0 {
        t0_fail(60);
    }
    bg_adv();
    if bg_isp(tp, P_DOT) {
        bg_adv();
        let u = tp;
        if u >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[u] != TK_IDENT || bg_lower(tok_val[u], 0) == 0 {
            t0_fail(60);
        }
        bg_adv();
    }
    return 0;
}

// num := digits [ "." digits ]
@total fn bg_num() -> u64 {
    if bg_digits(tp) == 0 {
        t0_fail(60);
    }
    bg_adv();
    if bg_isp(tp, P_DOT) {
        bg_adv();
        if bg_digits(tp) == 0 {
            t0_fail(60);
        }
        bg_adv();
    }
    return 0;
}

// ref := ("P" | "PP" | "PD" | "F") "." [a-z_0-9]+
@total fn bg_ref() -> u64 {
    let t = tp;
    if t >= MAX_TOK - 3 {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT {
        t0_fail(60);
    }
    let w = bg_key(tok_val[t]);
    if w < 6 || w > 9 {
        t0_fail(60);
    }
    if w == 9 {
        bg_fam = bg_fam | 2;
    } else {
        bg_fam = bg_fam | 1;
    }
    bg_adv();
    if bg_isp(tp, P_DOT) == 0 {
        t0_fail(60);
    }
    bg_adv();
    let u = tp;
    if u >= MAX_TOK {
        fail_at(1, 0);
    }
    if !((tok_kind[u] == TK_IDENT && bg_lower(tok_val[u], 1)) || bg_digits(u)) {
        t0_fail(60);
    }
    bg_adv();
    return 0;
}

// expr := sum { "|" sum }; sum := term { ("+" | "-") term }; term := ref [ "*" num ]
@total fn bg_expr() -> u64 {
    let k = 0;
    while k < MAX_TOK fuel MAX_TOK {
        k = k + 1;
        bg_ref();
        if bg_isp(tp, P_STAR) {
            bg_adv();
            bg_num();
        }
        if bg_isp(tp, P_PIPE) || bg_isp(tp, P_PLUS) || bg_isp(tp, P_MINUS) {
            bg_adv();
        } else {
            return 0;
        }
    }
    return 0;
}

// Whether the values of key k of budgets i and j are the same tokens.
@total fn bg_same(i: u64, j: u64, k: u64) -> u64 {
    if i >= BG_CAP || j >= BG_CAP || k >= 5 {
        fail_at(1, 0);
    }
    let a = bg_vs[5 * i + k];
    let ae = bg_ve[5 * i + k];
    let b = bg_vs[5 * j + k];
    let be = bg_ve[5 * j + k];
    if ae < a || be < b || ae - a != be - b || ae > MAX_TOK || be > MAX_TOK {
        return 0;
    }
    let x = a;
    let y = b;
    while x < ae && x < MAX_TOK && y < MAX_TOK fuel MAX_TOK {
        if tok_kind[x] != tok_kind[y] {
            return 0;
        }
        if tok_kind[x] == TK_IDENT {
            if bg_orig(tok_val[x]) != bg_orig(tok_val[y]) {
                return 0;
            }
        } else if tok_val[x] != tok_val[y] {
            return 0;
        }
        x = x + 1;
        y = y + 1;
    }
    return 1;
}

// sf_attrs read one @budget; tp is at its "(".
@total fn bg_attr() -> u64 {
    let i = bg_n;
    if i >= BG_CAP {
        t0_fail(60);
    }
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    let t0 = tp;
    if t0 >= MAX_TOK {
        fail_at(1, 0);
    }
    bg_line[i] = tok_line[t0];
    bg_fam = 0;
    let seen = 0;
    let k = 0;
    while k < 5 fuel 5 {
        k = k + 1;
        let t = tp;
        if t >= MAX_TOK - 2 {
            fail_at(1, 0);
        }
        if tok_kind[t] != TK_IDENT {
            t0_fail(60);
        }
        let w = bg_key(tok_val[t]);
        if w == 0 || w > 5 {
            t0_fail(60);
        }
        let key = w - 1;
        if ((seen >> key) & 1) != 0 {
            t0_fail(60);
        }
        seen = seen | (1 << key);
        bg_adv();
        if eat_p(P_EQ) == 0 {
            t0_fail(60);
        }
        let vs = tp;
        if key == 0 {
            bg_name();
        } else if key == 1 || key == 2 {
            bg_num();
        } else if key == 3 {
            bg_expr();
        } else {
            bg_ref();
        }
        bg_vs[5 * i + key] = vs;
        bg_ve[5 * i + key] = tp;
        if k < 5 && eat_p(P_COMMA) == 0 {
            t0_fail(60);
        }
    }
    if seen != 31 || bg_fam == 3 {
        t0_fail(60);
    }
    if eat_p(P_RP) == 0 {
        t0_fail(60);
    }
    // a stage is budgeted once in the program
    let j = 0;
    while j < i fuel BG_CAP {
        if bg_same(i, j, 0) {
            tp = t0;
            t0_fail(60);
        }
        j = j + 1;
    }
    bg_n = i + 1;
    return 0;
}

// decl_fn: function name carries the pending budgets.
@total fn bg_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    let i = bg_p0;
    while i < bg_n && i < BG_CAP fuel BG_CAP {
        bg_fn[i] = name + 1;
        i = i + 1;
    }
    bg_p0 = bg_n;
    return 0;
}

// sf_attrs found the attributes before something else than a fn: 60 when
// they hold a budget.
@total fn bg_not_fn() -> u64 {
    if bg_n != bg_p0 {
        t0_fail(60);
    }
    return 0;
}

// After decls: every part a.b names a budgeted stage a (60 at the part).
@total fn bg_final() -> u64 {
    let i = 0;
    while i < bg_n && i < BG_CAP fuel BG_CAP {
        let a = bg_vs[5 * i];
        if a >= MAX_TOK - 3 {
            fail_at(1, 0);
        }
        if bg_ve[5 * i] == a + 3 {
            let found = 0;
            let j = 0;
            while j < bg_n && j < BG_CAP fuel BG_CAP {
                let b = bg_vs[5 * j];
                if b >= MAX_TOK {
                    fail_at(1, 0);
                }
                if bg_ve[5 * j] == b + 1 && bg_orig(tok_val[b]) == bg_orig(tok_val[a]) {
                    found = 1;
                }
                j = j + 1;
            }
            if found == 0 {
                fail_at(60, bg_line[i]);
            }
        }
        i = i + 1;
    }
    return 0;
}

// The spelling of symbol s.
@total fn bg_put_sym(s0: u64) -> u64 {
    let s = bg_orig(s0);
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let b = sym_start[s];
    if n > MAX_SRC || b > POOL_CAP {
        fail_at(1, 0);
    }
    let k = 0;
    while k < n fuel MAX_SRC {
        let q = b + k;
        if q >= POOL_CAP {
            fail_at(1, 0);
        }
        put(sym_pool[q]);
        k = k + 1;
    }
    return 0;
}

// Tokens [a, e) as written.
@total fn bg_put_toks(a: u64, e: u64) -> u64 {
    let t = a;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        let kd = tok_kind[t];
        if kd == TK_IDENT {
            bg_put_sym(tok_val[t]);
        } else if kd == TK_NUM {
            let o = bg_src(t);
            if o >= MAX_SRC {
                put_num(tok_val[t]);
            } else {
                let i = o;
                while i < MAX_SRC && t0_is_word(src[i]) fuel MAX_SRC {
                    put(src[i]);
                    i = i + 1;
                }
            }
        } else {
            let v = tok_val[t];
            if v == P_DOT {
                put('.');
            } else if v == P_PIPE {
                put('|');
            } else if v == P_PLUS {
                put('+');
            } else if v == P_MINUS {
                put('-');
            } else if v == P_STAR {
                put('*');
            }
        }
        t = t + 1;
    }
    return 0;
}

var bg_txt: [u8; 64] = "budget \0 stage=\0 us_tx=\0 ratchet=\0 field=\0 per=\0budgets \0";

@total fn bg_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 64 fuel 64 {
        if bg_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 64 && bg_txt[i] != 0 fuel 64 {
        put(bg_txt[i]);
        i = i + 1;
    }
    return 0;
}

// 16 hex digits of a.
@total fn bg_hex(a: u64) -> u64 {
    let sh = 64;
    let i = 0;
    while i < 16 && sh >= 4 fuel 16 {
        i = i + 1;
        sh = sh - 4;
        let d = (a >> sh) & 15;
        if d < 10 {
            put('0' + d);
        } else {
            put('a' + d - 10);
        }
    }
    return 0;
}

// tlc build0 syms: one line per budget, its function's addresses [a, e)
// from code positions pa and pe (asm_label_pos style: offset + 1).
@total fn bg_syms_line(i: u64, base: u64, pa: u64, pe: u64) -> u64 {
    if i >= BG_CAP {
        fail_at(1, 0);
    }
    let f = bg_fn[i];
    if f == 0 || f > SYM_CAP || base > 0x100000000 || pa > 0x100000000 || pe > 0x100000000 {
        return 0;
    }
    bg_putw(0);
    bg_put_sym(f - 1);
    put(' ');
    let a = base;
    if pa > 0 {
        a = base + pa - 1;
    }
    let e = base;
    if pe > 0 {
        e = base + pe - 1;
    }
    bg_hex(a);
    put(' ');
    bg_hex(e);
    let k = 0;
    while k < 5 fuel 5 {
        bg_putw(k + 1);
        bg_put_toks(bg_vs[5 * i + k], bg_ve[5 * i + k]);
        k = k + 1;
    }
    put('\n');
    return 0;
}

@total fn bg_count() -> u64 {
    return bg_n;
}

@total fn bg_fn_of(i: u64) -> u64 {
    if i >= BG_CAP {
        fail_at(1, 0);
    }
    return bg_fn[i];
}

// tlc check0's line for programs that use @budget.
@total fn bg_report() -> u64 {
    if bg_n == 0 {
        return 0;
    }
    bg_putw(6);
    put_num(bg_n);
    put('\n');
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
