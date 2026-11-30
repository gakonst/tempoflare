// tl0c checks on by default (docs/ARCHITECTURE.md, "Checks on by
// default"): every function is checked unless it is @trusted("reason") or
// its file carries the transitional @legacy; marker. A checked function
// gets the @total checks of tl0c/safety.tl: every trap site in it proven
// unreachable (65; raw memory and syscall sites count), it calls only
// checked or @trusted functions (66) and it is not recursive without a
// proven @rec depth (67).
//
// Module attributes are attributes followed by ";" instead of an item, at
// item level anywhere in a file, and apply to the whole file:
//
//     @legacy;              transitional: the file's functions are not
//                           checked (only its @total ones are); counted as
//                           legacy-unchecked by scripts/meter.sh
//     @trusted("reason");   every function of the file is trusted (its
//                           @total ones are still checked)
//
// Any other module attribute, or @legacy before an item, is 60.
//
// More passes over checked functions (range, invariants, atomic reverts,
// cost bounds, information flow, ...) go in their own files and are run
// from sf_passes, each on the functions where sf_is_checked(i).
//
// tlc meter0 (tl0c_meter0) reads one file and prints its function lines by
// mode for scripts/meter.sh.

const SF_M_LEGACY = 1;
const SF_M_TRUSTED = 2;

// Per file (tl0c/scope.tl's file index): its module mode bits.
var sf_fmode: [u8; MAX_FILES1];
// Pending while pass 1 reads attributes: @legacy, @trusted's reason token
// + 1; per function symbol, its @trusted reason token + 1.
var sf_plg: u64;
var sf_ptr: u64;
var sf_trs: [u64; SYM_CAP];
// Per function (fl_*): checked because of the default, not an attribute.
var sf_dflt: [u8; SF_FN];

// The file token t is in: the number of file breaks at or before it.
@total fn sf_file_of(t: u64) -> u64 {
    let lo = 0;
    let hi = n_fs;
    let k = 0;
    while k < 64 && lo < hi fuel 64 {
        if lo > MAX_FILES || hi > MAX_FILES {
            fail_at(1, 0);
        }
        let m = (lo + hi) >> 1;
        if m >= MAX_FILES {
            fail_at(1, 0);
        }
        if fs_tok[m] <= t {
            lo = m + 1;
        } else {
            hi = m;
        }
        k = k + 1;
    }
    return lo;
}

// sf_attrs read attributes followed by ";": a module attribute. Only
// @legacy and @trusted("reason") are; the file gets their mode.
@total fn sf_module_attr() -> u64 {
    if (sf_pa & (255 - SF_A_TRUSTED)) != 0 || sf_pr != 0 {
        t0_fail(60);
    }
    let f = sf_file_of(tp);
    dt_module_attr(f);
    if sf_phalt {
        // @halts("reason");: the file's @total functions may halt.
        if f >= MAX_FILES1 {
            fail_at(1, 0);
        }
        sf_fileh[f] = 1;
        sf_phalt = 0;
    }
    if sf_plg {
        if f >= MAX_FILES1 {
            fail_at(1, 0);
        }
        sf_fmode[f] = sf_fmode[f] | SF_M_LEGACY;
    }
    if (sf_pa & SF_A_TRUSTED) != 0 {
        if f >= MAX_FILES1 {
            fail_at(1, 0);
        }
        sf_fmode[f] = sf_fmode[f] | SF_M_TRUSTED;
    }
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = t + 1;
    sf_pa = 0;
    sf_pb = 0;
    sf_prr = 0;
    sf_ppre = 0;
    sf_plg = 0;
    sf_ptr = 0;
    return 1;
}

// Before the walks: every function of a file without a module mode that is
// not @trusted is checked, as if @total.
@total fn sf_default_checks() -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        let s = fl_sym[i];
        let fi = sf_file_of(fl_tok[i]);
        if s >= SYM_CAP || fi >= MAX_FILES1 {
            fail_at(1, 0);
        }
        if sf_fmode[fi] == 0 && (sf_attr[s] & (SF_A_TRUSTED | SF_A_TOTAL)) == 0 {
            sf_attr[s] = sf_attr[s] | SF_A_TOTAL;
            sf_dflt[i] = 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether function i (fl_*) is checked: by default or by @total.
@total fn sf_is_checked(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return (sf_attr[s] & SF_A_TOTAL) != 0;
}

// The passes after safety.tl's (one call each). Most run over checked
// functions only; effects (tl0c/effects.tl, 90) runs over every function,
// @legacy and @trusted ones too: an effect is a call-graph rule, never
// trusted away, so an unchecked caller of an @effect function still needs
// the @effect or the @grant.
fn sf_passes() -> u64 {
    sf_roots();
    // units and sealed types (tl0c/units.tl): in every function, reported
    // through sf_viol in the checked ones
    un_check();
    // determinism (tl0c/det.tl): over every function, like effects
    dt_check();
    return 0;
}

// ---- tlc meter0 ----

// Per function of the file: its first and last line, symbol, whether it
// is @total (or @consensus), and whether @trusted (its reason token + 2,
// 1 without one).
var mt_l0: [u64; SF_FN];
var mt_l1: [u64; SF_FN];
var mt_sym: [u64; SF_FN];
var mt_tot: [u8; SF_FN];
var mt_tr: [u64; SF_FN];
// Whether it carries @halts("reason") (checked like @total, may halt).
var mt_h: [u8; SF_FN];
var mt_det: [u8; SF_FN];        // 1 @deterministic, 2 @nondeterministic (tl0c/det.tl)
// @refines(REF, ABS): REF's token + 1 and ABS's (0: none); @unrefined:
// its reason's token + 1 (scripts/meter.sh's refinement lines)
var mt_rf: [u64; SF_FN];
var mt_ra: [u64; SF_FN];
var mt_ru: [u64; SF_FN];
@capacity(SF_FN, fatal) var mt_n: u64;
var mt_w: [u8; 16] = "meter0";

// Whether the NUL-terminated argument at a is "meter0".
@span(a, 8) fn mt_is_meter0(a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        if load8(a + i) != mt_w[i] {
            return 0;
        }
        if mt_w[i] == 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// A string token's text (t1 = token + 1; 0 prints "-").
@total fn mt_str(t1: u64) -> u64 {
    if t1 == 0 {
        put('-');
        return 0;
    }
    let t = t1 - 1;
    let k = 0;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let n = tok_len[t];
    let b = tok_val[t];
    if n > STR_CAP || b > STR_CAP {
        fail_at(1, 0);
    }
    while k < n fuel STR_CAP {
        let p = b + k;
        if p >= STR_CAP {
            fail_at(1, 0);
        }
        let c = str_pool[p];
        if c == '|' || c == 10 {
            c = ' ';
        }
        put(c);
        k = k + 1;
    }
    return 0;
}

// An identifier token's name.
@total fn mt_tok_sym(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return mt_sym_put(un_tv(t));
}

@total fn mt_sym_put(s: u64) -> u64 {
    let k = 0;
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let b = sym_start[s];
    if n > POOL_CAP || b > POOL_CAP {
        fail_at(1, 0);
    }
    while k < n fuel POOL_CAP {
        let p = b + k;
        if p >= POOL_CAP {
            fail_at(1, 0);
        }
        put(sym_pool[p]);
        k = k + 1;
    }
    return 0;
}

// One file on stdin (lexed only: the builds check what it claims). Prints
//
//     C <checked lines> T <trusted lines> L <legacy lines>
//     t <function> <reason>      each @trusted function not @total
//     m <reason>                 a @trusted("reason"); module
//     r <function> <REF> <ABS>   each @refines(REF, ABS) ("-" without ABS)
//     u <function> <reason>      each @unrefined("reason")
//
// where a function's lines run from its first attribute (or fn) to its
// closing brace; lines outside functions are not counted.
fn tl0c_meter0() -> u64 {
    read_all();
    lx_init();
    t0_lex();
    let t = 0;
    let depth = 0;
    let mode = 0;
    let mrs = 0;
    let pl = 0;
    let ptot = 0;
    let ptr = 0;
    let prs = 0;
    let pdet = 0;
    let prf = 0;
    let pra = 0;
    let pru = 0;
    let ph = 0;
    let dmode = 0;
    mt_n = 0;
    // Each pass consumes a token and the EOF token is below MAX_TOK, so
    // k and t < MAX_TOK never end the loop (checked after it).
    let k = 0;
    while k < MAX_TOK && t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        k = k + 1;
        if depth == 0 && sf_isp(t, P_AT) {
            if pl == 0 {
                pl = tok_line[t];
            }
            // Each pass consumes two tokens or more.
            let a = 0;
            while a < MAX_TOK && sf_isp(t, P_AT) fuel MAX_TOK {
                a = a + 1;
                // sf_isp fails there first.
                if t >= MAX_TOK {
                    fail_at(1, 0);
                }
                let w = 0;
                if un_tk(t + 1) == TK_IDENT {
                    w = sf_word_of(un_tv(t + 1));
                }
                t = t + 2;
                if sf_isp(t, P_LP) {
                    if t >= MAX_TOK {
                        fail_at(1, 0);
                    }
                    if w == 10 && un_tk(t + 1) == TK_STR {
                        prs = t + 2;
                    }
                    // @refines(REF[, ABS]), @unrefined("reason"): the
                    // build (safety.tl) checks their shape
                    if w == 41 && un_tk(t + 1) == TK_IDENT {
                        prf = t + 2;
                        if t + 3 < MAX_TOK && sf_isp(t + 2, P_COMMA) && un_tk(t + 3) == TK_IDENT {
                            pra = t + 4;
                        }
                    }
                    if w == 42 && un_tk(t + 1) == TK_STR {
                        pru = t + 2;
                    }
                    t = sf_match(t) + 1;
                }
                if w == 4 || w == 6 {
                    ptot = 1;
                }
                if w == 46 {
                    ptot = 1;
                    ph = 1;
                }
                if w == 10 {
                    ptr = 1;
                }
                if w == 11 {
                    mode = mode | SF_M_LEGACY;
                }
                if w == 32 {
                    pdet = 1;
                }
                if w == 33 {
                    pdet = 2;
                }
            }
            if a >= MAX_TOK {
                fail_at(1, 0);
            }
            if sf_isp(t, P_SEMI) {
                if t >= MAX_TOK {
                    fail_at(1, 0);
                }
                if ptr {
                    mode = mode | SF_M_TRUSTED;
                    mrs = prs;
                }
                if pdet != 0 {
                    dmode = dmode | pdet;
                }
                pdet = 0;
                pl = 0;
                ptot = 0;
                ph = 0;
                ptr = 0;
                prs = 0;
                t = t + 1;
            }
        } else if depth == 0 && dt_item_at(t) != 0 {
            // a world item (tl0c/det.tl): its names are this file's seams
            // (the world's, not counted as deterministic)
            let len = dt_item_at(t);
            if len > MAX_TOK || t >= MAX_TOK - len {
                fail_at(1, 0);
            }
            let e = t + len;
            let j = t + 3;
            let it = 0;
            while it < MAX_TOK && j < e fuel MAX_TOK {
                it = it + 1;
                let y = dt_id(j);
                if y < SYM_CAP && (dt_isp(j + 1, P_COMMA) || dt_isp(j + 1, P_SEMI)) {
                    dt_seam[y] = 1;
                }
                j = j + 1;
            }
            pl = 0;
            pdet = 0;
            t = e;
        } else if depth == 0 && tok_kind[t] == TK_IDENT && tok_val[t] == S_FN && un_tk(t + 1) == TK_IDENT {
            if mt_n == SF_FN {
                t0_lim(7);
            }
            if pl == 0 {
                pl = tok_line[t];
            }
            mt_l0[mt_n] = pl;
            mt_sym[mt_n] = un_tv(t + 1);
            // ptot is 0 or 1.
            mt_tot[mt_n] = ptot != 0;
            mt_h[mt_n] = ph != 0;
            ph = 0;
            mt_det[mt_n] = pdet & 3;
            pdet = 0;
            mt_rf[mt_n] = prf;
            mt_ra[mt_n] = pra;
            mt_ru[mt_n] = pru;
            prf = 0;
            pra = 0;
            pru = 0;
            mt_tr[mt_n] = 0;
            if ptr {
                // prs is a token index.
                if prs >= MAX_TOK {
                    fail_at(1, 0);
                }
                mt_tr[mt_n] = prs + 1;
            }
            let b = t;
            while b < MAX_TOK && tok_kind[b] != TK_EOF && sf_isp(b, P_LB) == 0 fuel MAX_TOK {
                b = b + 1;
            }
            let e = sf_match(b);
            if mt_n >= SF_FN {
                t0_lim(7);
            }
            // sf_match returns a token index.
            if e >= MAX_TOK {
                fail_at(1, 0);
            }
            mt_l1[mt_n] = tok_line[e];
            mt_n = mt_n + 1;
            pl = 0;
            ptot = 0;
            ptr = 0;
            prs = 0;
            t = e + 1;
        } else {
            if sf_isp(t, P_LB) {
                // depth counts tokens.
                if depth >= MAX_TOK {
                    fail_at(1, 0);
                }
                depth = depth + 1;
            } else if sf_isp(t, P_RB) && depth > 0 {
                depth = depth - 1;
            } else if depth == 0 && tok_kind[t] == TK_IDENT && tok_val[t] < S_FN {
                // Another item (const, struct, var): attributes before it
                // were not a function's.
                pl = 0;
                pdet = 0;
                prf = 0;
                pra = 0;
                pru = 0;
            }
            t = t + 1;
        }
    }
    if k >= MAX_TOK || t >= MAX_TOK {
        fail_at(1, 0);
    }
    let nc = 0;
    let nt = 0;
    let nl = 0;
    let nd = 0;
    let ne = 0;
    let nef = 0;
    let ns = 0;
    let i = 0;
    while i < mt_n fuel SF_FN {
        let l0 = mt_l0[i];
        let l1 = mt_l1[i];
        // A function ends on or after its first line, and lines number
        // at most MAX_SRC. Functions share at most a line with each other,
        // so each sum stays at most MAX_SRC + SF_FN < 2^32.
        if l0 > l1 || l1 > MAX_SRC || nc >= 4294967296 || nt >= 4294967296 || nl >= 4294967296 || nd >= 4294967296 || ne >= 4294967296 || nef >= 4294967296 || ns >= 4294967296 {
            fail_at(1, 0);
        }
        let n = l1 - l0 + 1;
        let y = mt_sym[i];
        if y >= SYM_CAP {
            fail_at(1, 0);
        }
        if mt_det[i] == 2 {
            ne = ne + n;
            nef = nef + 1;
        } else if (dmode == 1 || mt_det[i] == 1) && (dmode & 2) == 0 {
            if dt_seam[y] != 0 {
                ns = ns + n;
            } else {
                nd = nd + n;
            }
        }
        if mt_tot[i] || (mode == 0 && mt_tr[i] == 0) {
            nc = nc + n;
        } else if mt_tr[i] != 0 || (mode & SF_M_LEGACY) == 0 {
            nt = nt + n;
        } else {
            nl = nl + n;
        }
        i = i + 1;
    }
    put('C');
    put(' ');
    put_num(nc);
    put(' ');
    put('T');
    put(' ');
    put_num(nt);
    put(' ');
    put('L');
    put(' ');
    put_num(nl);
    put(10);
    // D <deterministic lines> <1 if the file carries the escape>
    // <escaped functions> <their lines> <seam function lines> <the file's
    // mode: 0 none, 1 @deterministic;, 2 @nondeterministic(..);, 3 both>
    // (tl0c/det.tl; scripts/meter.sh)
    put('D');
    put(' ');
    put_num(nd);
    put(' ');
    put_num((dmode >> 1) & 1);
    put(' ');
    put_num(nef);
    put(' ');
    put_num(ne);
    put(' ');
    put_num(ns);
    put(' ');
    put_num(dmode);
    put(10);
    i = 0;
    while i < mt_n fuel SF_FN {
        let r = mt_tr[i];
        if r != 0 && mt_tot[i] == 0 {
            put('t');
            put(' ');
            mt_sym_put(mt_sym[i]);
            put(' ');
            mt_str(r - 1);
            put(10);
        }
        i = i + 1;
    }
    i = 0;
    while i < mt_n fuel SF_FN {
        let f = mt_rf[i];
        let u = mt_ru[i];
        if f != 0 {
            put('r');
            put(' ');
            mt_sym_put(mt_sym[i]);
            put(' ');
            mt_tok_sym(f - 1);
            put(' ');
            let a = mt_ra[i];
            if a == 0 {
                put('-');
            } else {
                mt_tok_sym(a - 1);
            }
            put(10);
        }
        if u != 0 {
            put('u');
            put(' ');
            mt_sym_put(mt_sym[i]);
            put(' ');
            mt_str(u);
            put(10);
        }
        i = i + 1;
    }
    // h <first line> <last line> <1 if @halts>: each checked function,
    // for scripts/meter.sh's halt count (calls of exit and of "-> !"
    // functions in its lines).
    i = 0;
    while i < mt_n fuel SF_FN {
        if mt_tot[i] || (mode == 0 && mt_tr[i] == 0) {
            put('h');
            put(' ');
            put_num(mt_l0[i]);
            put(' ');
            put_num(mt_l1[i]);
            put(' ');
            put_num(mt_h[i]);
            put(10);
        }
        i = i + 1;
    }
    if (mode & SF_M_TRUSTED) != 0 && (mode & SF_M_LEGACY) == 0 {
        put('m');
        put(' ');
        mt_str(mrs);
        put(10);
    }
    // U and V: the domain-name rule (tl0c/units.tl un_meter0)
    un_meter0();
    flush();
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
