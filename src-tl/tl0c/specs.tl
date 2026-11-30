// tl0c state-transition specs by default (docs/PROPERTIES.md, "Cells:
// specs by default"): a function that writes a nonce, balance or supply
// cell states what it does to it, or says why not.
//
//     @cell(K)        before a var: the global is a cell of kind K (nonce,
//                     balance or supply). A function stores it when it
//                     assigns it, stores an element or field of it, or takes
//                     the address of a non-scalar one (es_store_at, as
//                     @modifies counts a store).
//     @cell(K, G)     before a fn: the function is a cell primitive, the one
//     @cell(K)        place a cell kept in raw memory (a heap word, a
//                     storage slot) is stored; every function that calls it
//                     writes that cell, and so does the primitive itself. G,
//                     a global, is the name an @ensures states that cell by
//                     (sx_nonce for acct_set_nonce); without G the cell has
//                     no name an @ensures can state yet.
//     @unspecced("why")  before a fn: the counted escape.
//
// Every function that writes a cell (stores a @cell global, calls a @cell
// primitive, or is one) carries an @ensures whose clause names each cell
// it writes (the global, or the primitive's G), or @unspecced("why"),
// else error 139 at the function, naming it and the cell. The @ensures is
// proven at every build like any other (130), so a writer whose clause
// names its cell has a checked effect on it. Functions of gen0's modules
// (named tlg_*: the spec compiled, checked byte-identical by
// scripts/meter.sh) owe nothing and are counted as generated. Direct
// writers only: a caller of a writer owes nothing (the writer's clause is
// what it assumes). A pointer accessor that both reads and writes
// (acct_balance, sv_bp, xe_cell) is no primitive: a write through the
// pointer it returns is not seen (docs/PROPERTIES.md lists them).
//
// tlc check0 prints "specs cells C writers W ensured E unspecced U
// generated G missing M stale S" and per writer "spec NAME KINDS STATUS"
// (STATUS ensured, unspecced, generated or missing; stale for an
// @unspecced function that writes no cell, or whose every cell its
// @ensures already names), which scripts/meter.d/specs.sh counts over the
// node builds.
//
// Bug class it stops: a nonce, balance or supply write whose effect nobody
// stated (a nonce set backwards, a balance written twice, a supply moved
// without its balance), landing without a checked claim or a counted
// reason.

const SP_HN = 8;            // cells one function writes

var sp_cell: [u8; SYM_CAP];     // @cell kind (1 nonce, 2 balance, 3 supply), + 4 on a fn
var sp_home: [u64; SYM_CAP];    // the cell's name: a var's own symbol + 1, a fn's G + 1
var sp_esc: [u8; SYM_CAP];      // @unspecced
var sp_pk: u64;                 // pending, while pass 1 reads them
var sp_ph: u64;
var sp_pu: u64;
var sp_ncell: u64;
var sp_nesc: u64;
// Per function index: its kinds (bit 1 nonce, 2 balance, 4 supply) and
// status (1 ensured, 2 unspecced, 3 generated, 4 missing, 5 stale).
var sp_wk: [u8; SF_FN];
var sp_ws: [u8; SF_FN];
var sp_hs: [u64; SP_HN];        // the walked function's cells: their name (SF_NONE none)
var sp_hv: [u64; SP_HN];        // the symbol written or called
var sp_hk: [u64; SP_HN];        // its kind
@capacity(SP_HN, drop) var sp_hn: u64;
var sp_n: [u64; 6];             // writers by status

var sp_kw: [u8; 24] = "nonce\0balance\0supply\0";
var sp_txt: [u8; 256] = " writes the \0 cell \0 with no @ensures naming \0 it\0 and no @unspecced(reason)\0specs cells \0 writers \0 ensured \0 unspecced \0 generated \0 missing \0 stale \0spec \0";
var sp_st: [u8; 48] = "-\0ensured\0unspecced\0generated\0missing\0stale\0";

// ---- pass 1 ----

// Whether symbol s spells sp_kw's word w (0 nonce, 1 balance, 2 supply).
@total fn sp_is(s: u64, w: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let i = 0;
    let k = 0;
    while k < w && i < 24 fuel 24 {
        if sp_kw[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    let n = sym_len[s];
    let st = sym_start[s];
    let j = 0;
    while j < n && j < 8 fuel 8 {
        let q = i + j;
        let p = st + j;
        if q >= 24 || p >= POOL_CAP {
            return 0;
        }
        if sp_kw[q] == 0 || sym_pool[p] != sp_kw[q] {
            return 0;
        }
        j = j + 1;
    }
    let q = i + n;
    return n < 8 && q < 24 && sp_kw[q] == 0;
}

// sf_attrs read @cell (m 0) or @unspecced (m 1); tp is after the word.
@total fn sp_attr(m: u64) -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    if m == 1 {
        if sf_tk(tp) != TK_STR || sp_pu != 0 {
            t0_fail(60);
        }
        let tq = tp;
        if tq >= MAX_TOK {
            fail_at(1, 0);
        }
        tp = tq + 1;
        want_p(P_RP);
        sp_pu = 1;
        return 0;
    }
    if sf_tk(tp) != TK_IDENT || sp_pk != 0 {
        t0_fail(60);
    }
    let s = sf_ts(tp);
    let k = 0;
    if sp_is(s, 0) {
        k = 1;
    } else if sp_is(s, 1) {
        k = 2;
    } else if sp_is(s, 2) {
        k = 3;
    } else {
        t0_fail(60);
    }
    let tq = tp;
    if tq >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = tq + 1;
    if eat_p(P_COMMA) {
        if sf_tk(tp) != TK_IDENT {
            t0_fail(60);
        }
        let tr = tp;
        if tr >= MAX_TOK {
            fail_at(1, 0);
        }
        tp = tr + 1;
        sp_ph = tr + 1;
    }
    want_p(P_RP);
    sp_pk = k;
    return 0;
}

// Whether a @cell or @unspecced is pending (a module attribute may not
// carry one).
@total fn sp_pending() -> u64 {
    return sp_pk != 0 || sp_pu != 0;
}

// Whether the pending attributes fit a var: a @cell without G, no
// @unspecced.
@total fn sp_var_only() -> u64 {
    return sp_pk != 0 && sp_ph == 0 && sp_pu == 0;
}

@total fn sp_reset_p() -> u64 {
    sp_pk = 0;
    sp_ph = 0;
    sp_pu = 0;
    return 0;
}

// sf_attr_var: the var's @cell.
@total fn sp_attr_var(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if sp_pu != 0 || sp_ph != 0 {
        t0_fail(60);
    }
    if sp_pk != 0 {
        sp_cell[name] = sp_pk;
        sp_home[name] = name + 1;
        sp_ncell = sf_add64(sp_ncell, 1);
    }
    return sp_reset_p();
}

// sf_attr_fn: the function's @cell and @unspecced.
@total fn sp_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if sp_pk != 0 {
        sp_cell[name] = sp_pk + 4;
        if sp_ph != 0 {
            sp_home[name] = sf_ts(sp_ph - 1) + 1;
        }
        sp_ncell = sf_add64(sp_ncell, 1);
    }
    if sp_pu != 0 {
        sp_esc[name] = 1;
        sp_nesc = sf_add64(sp_nesc, 1);
    }
    return sp_reset_p();
}

// ---- the check ----

@total fn sp_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 256 fuel 256 {
        if sp_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 256 && sp_txt[i] != 0 fuel 256 {
        err_put(sp_txt[i]);
        i = i + 1;
    }
    return 0;
}

// Kind k's word (1 nonce, 2 balance, 3 supply) to the error (o 0) or the
// report (o 1).
@total fn sp_putk(k: u64, o: u64) -> u64 {
    let i = 0;
    let n = 1;
    while n < k && i < 24 fuel 24 {
        if sp_kw[i] == 0 {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 24 && sp_kw[i] != 0 fuel 24 {
        if o == 0 {
            err_put(sp_kw[i]);
        } else {
            put(sp_kw[i]);
        }
        i = i + 1;
    }
    return 0;
}

// Cell (name h, kind k) written through symbol v by the walked function:
// kept once by its name, or by v when it has none.
@total fn sp_add(h: u64, v: u64, k: u64) -> u64 {
    let j = 0;
    while j < sp_hn && j < SP_HN fuel SP_HN {
        if (h != SF_NONE && sp_hs[j] == h) || (h == SF_NONE && sp_hs[j] == SF_NONE && sp_hv[j] == v) {
            return 0;
        }
        j = j + 1;
    }
    if sp_hn >= SP_HN {
        return 0;
    }
    sp_hs[sp_hn] = h;
    sp_hv[sp_hn] = v;
    sp_hk[sp_hn] = k;
    sp_hn = sp_hn + 1;
    return 0;
}

// The cell name of symbol g's @cell (SF_NONE when it has none).
@total fn sp_name(g: u64) -> u64 {
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    let h = sp_home[g];
    if h == 0 {
        return SF_NONE;
    }
    return h - 1;
}

// Whether function i (symbol s) has an @ensures whose clause names g.
@total fn sp_named(i: u64, s: u64, g: u64) -> u64 {
    if s >= SYM_CAP || g == SF_NONE {
        return 0;
    }
    let o = es_ens[s];
    if o < 3 {
        return 0;
    }
    let t = o - 3;
    let e = sf_ft(i);
    if e >= MAX_TOK - 3 {
        fail_at(1, 0);
    }
    let end = 0;
    while t < e fuel MAX_TOK {
        if t >= MAX_TOK - 3 {
            return 0;
        }
        if sf_isp(t, P_AT) && tok_kind[t + 1] == TK_IDENT && sf_word_of(sf_ts(t + 1)) == 27 && sf_isp(t + 2, P_LP) {
            end = sf_match(t + 2);
        } else if t < end && tok_kind[t] == TK_IDENT && tok_val[t] == g {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// Whether symbol s's name starts with "tlg_" (gen0's modules).
@total fn sp_gen(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let st = sym_start[s];
    if sym_len[s] < 5 || st + 4 >= POOL_CAP {
        return 0;
    }
    return sym_pool[st] == 't' && sym_pool[st + 1] == 'l' && sym_pool[st + 2] == 'g' && sym_pool[st + 3] == '_';
}

// 139 at line: function s writes cell j of sp_h* with no @ensures naming
// it and no @unspecced.
@total fn sp_fail(line: u64, s: u64, j: u64) -> u64 {
    if es_quiet(139, line) {
        return 0;
    }
    if j >= SP_HN {
        fail_at(1, 0);
    }
    es_head(139, line);
    es_putsym(s);
    sp_putw(0);
    sp_putk(sp_hk[j], 0);
    sp_putw(1);
    es_putsym(sp_hv[j]);
    sp_putw(2);
    if sp_hs[j] == SF_NONE {
        sp_putw(3);
    } else {
        es_putsym(sp_hs[j]);
    }
    sp_putw(4);
    return es_end();
}

// Function i: the cells it writes, its status, and 139 when it owes one.
@total fn sp_fn(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let s = sf_fs(i);
    sp_hn = 0;
    let cs = sp_cell[s];
    if cs > 4 {
        sp_add(sp_name(s), s, cs - 4);
    }
    let t = sf_bs[i];
    let e = sf_be[i];
    if e >= MAX_TOK - 2 {
        fail_at(1, 0);
    }
    let it = 0;
    while t < e && it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        if tok_kind[t] == TK_IDENT && t > 0 {
            let g = sf_ts(t);
            let c = sp_cell[g];
            if c > 4 && sf_isp(t + 1, P_LP) && !sf_isp(t - 1, P_DOT) {
                sp_add(sp_name(g), g, c - 4);
            } else if c != 0 && c < 4 && gv_def[g] && !sf_isp(t - 1, P_DOT) && tok_val[t - 1] != S_LET {
                if es_store_at(t, g) && es_local(i, g) == 0 {
                    sp_add(g, g, c);
                }
            }
        }
        t = t + 1;
    }
    let kinds = 0;
    let all = 1;
    let miss = SF_NONE;
    let j = 0;
    while j < sp_hn && j < SP_HN fuel SP_HN {
        let k = sp_hk[j];
        if k == 1 {
            kinds = kinds | 1;
        } else if k == 2 {
            kinds = kinds | 2;
        } else {
            kinds = kinds | 4;
        }
        if sp_named(i, s, sp_hs[j]) == 0 {
            all = 0;
            if miss == SF_NONE {
                miss = j;
            }
        }
        j = j + 1;
    }
    sp_wk[i] = kinds;
    let st = 0;
    if sp_hn != 0 {
        if all {
            st = 1;
        } else if sp_esc[s] {
            st = 2;
        } else if sp_gen(s) {
            st = 3;
        } else {
            st = 4;
        }
    }
    if sp_esc[s] && (sp_hn == 0 || all) {
        st = 5;
    }
    sp_ws[i] = st;
    sp_n[st] = sf_add64(sp_n[st], 1);
    if st == 4 {
        sp_fail(sf_fn_line(i), s, miss);
    }
    return 0;
}

// After es_check: every function of a program that declares cells.
@total fn sp_check() -> u64 {
    if sp_ncell == 0 && sp_nesc == 0 {
        return 0;
    }
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        sp_fn(i);
        i = i + 1;
    }
    return 0;
}

// ---- report ----

@total fn sp_rputw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 256 fuel 256 {
        if sp_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 256 && sp_txt[i] != 0 fuel 256 {
        put(sp_txt[i]);
        i = i + 1;
    }
    return 0;
}

@total fn sp_putst(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 48 fuel 48 {
        if sp_st[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 48 && sp_st[i] != 0 fuel 48 {
        put(sp_st[i]);
        i = i + 1;
    }
    return 0;
}

@total fn sp_putsym(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let st = sym_start[s];
    let j = 0;
    while j < n && j < 256 fuel 256 {
        let p = st + j;
        if p >= POOL_CAP {
            return 0;
        }
        put(sym_pool[p]);
        j = j + 1;
    }
    return 0;
}

// tlc check0: one line a writer (and a stale escape), then the sums.
@total fn sp_report() -> u64 {
    if sp_ncell == 0 && sp_nesc == 0 {
        return 0;
    }
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let st = sp_ws[i];
        if st != 0 {
            sp_rputw(12);
            sp_putsym(sf_fs(i));
            put(' ');
            let k = sp_wk[i];
            if k == 0 {
                put('-');
            }
            let sep = 0;
            let b = 1;
            while b <= 3 fuel 3 {
                if (k >> (b - 1)) & 1 {
                    if sep {
                        put(',');
                    }
                    sp_putk(b, 1);
                    sep = 1;
                }
                b = b + 1;
            }
            put(' ');
            sp_putst(st);
            put('\n');
        }
        i = i + 1;
    }
    sp_rputw(5);
    put_num(sp_ncell);
    sp_rputw(6);
    put_num(sf_add64(sf_add64(sp_n[1], sp_n[2]), sf_add64(sp_n[3], sp_n[4])));
    sp_rputw(7);
    put_num(sp_n[1]);
    sp_rputw(8);
    put_num(sp_n[2]);
    sp_rputw(9);
    put_num(sp_n[3]);
    sp_rputw(10);
    put_num(sp_n[4]);
    sp_rputw(11);
    put_num(sp_n[5]);
    put('\n');
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
