// tl0c determinism (docs/HILLCLIMB.md, "Implemented: determinism"): code
// marked deterministic reaches no source of non-determinism except through
// a declared world seam, so a simulator that swaps the seam's functions
// replays a run byte for byte from its seed (TigerBeetle's VOPR, with the
// interface swap Zig does at comptime done here by the build list).
//
//     @deterministic;            every function of the file is a root
//     @deterministic fn f        f is a root
//     @nondeterministic("why");  the file's escape: never a root (the
//                                meter's ratchet counts it; a file may not
//                                carry both)
//     @nondeterministic("why") fn f
//                                f's escape, the narrowest one: never a
//                                root, and a call to it ends the reach as
//                                a seam's does (its body is not checked);
//                                the meter counts its lines as escaped
//     world W { clock: f, g; rand: h; net: ..; disk: ..; spawn: ..;
//               env: ..; host: ..; out: ..; jit: ..; }
//                                f, g, h, .. are the world's seam: calls
//                                to them end the reach (the simulation
//                                world defines the same functions)
//
// The rule: from every root, over the direct call graph (sf_edge), every
// function reached without passing a seam function (the reach) contains
// none of
//
//     200  a syscall6 (any number, or one that is not one value; exit and
//          exit_group are fine: nothing runs after them; so is madvise
//          with a literal hint that keeps memory's contents)
//     201  a syscall6 that reads or waits on time (clock_gettime,
//          gettimeofday, time, nanosleep, clock_nanosleep)
//     202  a syscall6 that reads randomness (getrandom)
//     203  argc / argv, or an open of a "/proc..." path (the environment)
//     204  an mmap or arena address in arithmetic that can reach output:
//          * / % | ^ << >> on it, or & with a mask of 4096 or more (the
//          base is the kernel's choice; offsets within a page are not)
//     205  fork, vfork, clone, clone3, futex, wait4, waitid, kill, or a
//          raw mmap (shared memory between processes)
//     206  a loop that touches a @keyed table outside the table's own
//          @keyed functions and outside a @commutative fold
//     207  in a @commutative fold's loop: an early exit (break, return),
//          output (put, put_num, flush, a seam call) or an append (X[n] =
//          with n stepped in the loop) unless the function also calls a
//          @sorts function
//     208  a read of a table key outside its @keyed functions; a malformed
//          world (unknown capability, a seam that names a var or const) or a
//          file both deterministic and nondeterministic
//     209  call2 (an indirect call) outside a @trusted function and
//          outside a jit seam function (generated code: a function of its
//          inputs that the call graph does not see)
//
// Keyed tables:
//
//     @keyed(K) var T: ..        T's layout depends on the key K (a global
//                                set once from the world's rand)
//     @keyed(K) fn h             h is the table's own code (hash, probe,
//                                insert, delete): it may read K and loop
//                                over T; its result must not depend on K
//     @commutative fn f          f's loops over keyed tables are folds
//     @sorts fn s                s sorts by a key-independent order
//
// Memory never written is never read differently across runs: a let has
// an initializer, globals are zero (bss), and arena_alloc and mmap return
// fresh zeroed pages (tl0c/gen.tl gen_runtime; the arena never frees), so
// reads of unwritten memory are 0 in every run and need no rule.
//
// tlc check0 prints "determinism roots R reach N seams S seam_calls C
// trusted_call2 K keyed_tables T keyed_fns F folds G" for a program with a
// root or a world, and one "det violation C line L fn F root R" line per
// violation.

const DT_NW = 13;               // dt_text's words
const DT_TXT = 72;
const DT_TL = 4096;             // tainted locals of one function
const DT_VMAX = 256;            // violations kept for the report
const DT_ROUNDS = 6;            // taint fixpoint rounds

var dt_text: [u8; DT_TXT] = "world clock rand net disk spawn env host out jit put put_num flush ";
var dt_ws: [u64; DT_NW];        // each word's symbol + 1, 0 when not spelled
var dt_wdone: u64;
var dt_seam: [u8; SYM_CAP];     // capability (1 clock .. 9 jit) per seam fn
var dt_fdet: [u8; SYM_CAP];     // @deterministic on the function
var dt_fesc: [u8; SYM_CAP];     // @nondeterministic("why") on the function
var dt_fold: [u8; SYM_CAP];     // @commutative
var dt_sorts: [u8; SYM_CAP];    // @sorts
var dt_key: [u64; SYM_CAP];     // @keyed(K): K's symbol + 1 (vars and fns)
var dt_isk: [u8; SYM_CAP];      // the symbol is some table's key
var dt_tg: [u8; SYM_CAP];       // a global that holds an mmap address
var dt_tr: [u8; SYM_CAP];       // a function that returns one
var dt_tl: [u8; SYM_CAP];       // a local of the walked function that does
var dt_tls: [u64; DT_TL];
@range(DT_TL) var dt_ntl: u64;
// The walked function's parameters and lets: a global of the same name
// is shadowed there, so its taint does not apply (and a store to the name
// taints the local, not the global).
var dt_lc: [u8; SYM_CAP];
var dt_lcs: [u64; DT_TL];
@range(DT_TL) var dt_nlc: u64;
var dt_fmode: [u8; MAX_FILES1]; // 1 deterministic, 2 the escape, 3 both
var dt_fln: [u64; MAX_FILES1];  // the module attribute's line
// Pending while pass 1 reads attributes.
var dt_pdet: u64;
var dt_pnd: u64;
var dt_pfold: u64;
var dt_psort: u64;
var dt_pkey: u64;
// The reach: per function (fl_*), in it, and the root it came from + 1.
var dt_in: [u8; SF_FN];
var dt_from: [u64; SF_FN];
var dt_q: [u64; SF_FN];
// Counters for the report.
var dt_nroot: u64;
var dt_nreach: u64;
var dt_nseam: u64;
var dt_nscall: u64;
var dt_ntc2: u64;
var dt_nkt: u64;
var dt_nkf: u64;
var dt_nfold: u64;
var dt_nworld: u64;
var dt_nesc: u64;               // escaped functions
var dt_necall: u64;             // calls from the reach to them
var dt_vc: [u64; DT_VMAX];
var dt_vl: [u64; DT_VMAX];
var dt_vf: [u64; DT_VMAX];
@range(DT_VMAX) var dt_nv: u64;
var dt_cur: u64;                // the walked function (fl_*)

// ---- tokens ----

@total fn dt_tk(t: u64) -> u64 {
    if t >= MAX_TOK {
        return TK_EOF;
    }
    return tok_kind[t];
}

@total fn dt_tv(t: u64) -> u64 {
    if t >= MAX_TOK {
        return 0;
    }
    return tok_val[t];
}

@total fn dt_ln(t: u64) -> u64 {
    if t >= MAX_TOK {
        return 0;
    }
    return tok_line[t];
}

@total fn dt_isp(t: u64, p: u64) -> u64 {
    return dt_tk(t) == TK_P && dt_tv(t) == p;
}

// The symbol of an identifier token, or SYM_CAP when t is not one.
@total fn dt_id(t: u64) -> u64 {
    if dt_tk(t) != TK_IDENT {
        return SYM_CAP;
    }
    let s = dt_tv(t);
    if s >= SYM_CAP {
        return SYM_CAP;
    }
    return s;
}

// Whether t is a call "name(".
@total fn dt_call(t: u64) -> u64 {
    if t >= MAX_TOK - 1 {
        return 0;
    }
    return dt_tk(t) == TK_IDENT && dt_isp(t + 1, P_LP);
}

// ---- words ----

@total fn dt_word(y: u64, off: u64, n: u64) -> u64 {
    if y >= SYM_CAP || n > 16 || off > DT_TXT - 16 {
        return 0;
    }
    if sym_len[y] != n {
        return 0;
    }
    let b = sym_start[y];
    if b > POOL_CAP - 16 {
        return 0;
    }
    let k = 0;
    while k < n fuel 16 {
        if sym_pool[b + k] != dt_text[off + k] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Each word's symbol (dt_ws), once.
@total fn dt_words() -> u64 {
    if dt_wdone != 0 {
        return 0;
    }
    dt_wdone = 1;
    let y = S_NW_LAST + 1;
    while y < n_sym && y < SYM_CAP fuel SYM_CAP {
        // the words of dt_text, by offset and length
        let off = 0;
        let w = 0;
        let i = 0;
        while i < DT_TXT && w < DT_NW fuel DT_TXT {
            if dt_text[i] == ' ' {
                if i >= off && dt_word(y, off, i - off) {
                    dt_ws[w] = y + 1;
                }
                w = w + 1;
                off = i + 1;
            } else if dt_text[i] == 0 {
                break;
            }
            i = i + 1;
        }
        y = y + 1;
    }
    return 0;
}

// Whether symbol s is word w.
@total fn dt_is(s: u64, w: u64) -> u64 {
    if w >= DT_NW {
        return 0;
    }
    let v = dt_ws[w];
    return v != 0 && v - 1 == s;
}

// ---- attributes (from sf_attrs) ----

@total fn dt_reset_p() -> u64 {
    dt_pdet = 0;
    dt_pnd = 0;
    dt_pfold = 0;
    dt_psort = 0;
    dt_pkey = 0;
    return 0;
}

// sf_attrs read word w (32 deterministic .. 36 sorts); tp is past it.
@total fn dt_attr(w: u64) -> u64 {
    if w == 32 {
        dt_pdet = 1;
    } else if w == 33 {
        // @nondeterministic("reason"): the reason is required.
        if eat_p(P_LP) == 0 {
            t0_fail(60);
        }
        let t = tp;
        if dt_tk(t) != TK_STR || t >= MAX_TOK - 1 {
            t0_fail(60);
        }
        dt_pnd = wadd(dt_ln(t), 1);
        tp = t + 1;
        want_p(P_RP);
    } else if w == 34 {
        dt_pfold = 1;
    } else if w == 35 {
        if eat_p(P_LP) == 0 {
            t0_fail(60);
        }
        let t = tp;
        let s = dt_id(t);
        if s >= SYM_CAP || t >= MAX_TOK - 1 {
            t0_fail(60);
        }
        dt_pkey = s + 1;
        dt_isk[s] = 1;
        tp = t + 1;
        want_p(P_RP);
    } else if w == 36 {
        dt_psort = 1;
    }
    return 0;
}

// Whether the pending attributes are only a @keyed (before a var).
@total fn dt_var_only() -> u64 {
    return dt_pkey != 0 && dt_pdet == 0 && dt_pnd == 0 && dt_pfold == 0 && dt_psort == 0;
}

// Whether any determinism attribute is pending (sf_attrs' item checks).
@total fn dt_any_p() -> u64 {
    return dt_pkey != 0 || dt_pdet != 0 || dt_pnd != 0 || dt_pfold != 0 || dt_psort != 0;
}

// sf_module_attr: file f's module attributes. Only @deterministic and
// @nondeterministic("reason") are module attributes here.
@total fn dt_module_attr(f: u64) -> u64 {
    if dt_pfold != 0 || dt_psort != 0 || dt_pkey != 0 {
        t0_fail(60);
    }
    if f >= MAX_FILES1 {
        return 0;
    }
    if dt_pdet != 0 {
        dt_fmode[f] = dt_fmode[f] | 1;
        dt_fln[f] = dt_ln(tp);
    }
    if dt_pnd != 0 {
        dt_fmode[f] = dt_fmode[f] | 2;
        dt_fln[f] = dt_pnd - 1;
    }
    dt_reset_p();
    return 0;
}

// An item's attributes: @nondeterministic("why") before an item is a
// function's escape (sf_attrs takes it only before a fn; dt_attr_var
// refuses it before a var).
@total fn dt_item_attr() -> u64 {
    if dt_pnd != 0 && dt_pdet != 0 {
        t0_fail(60);
    }
    return 0;
}

// decl_fn: function name's attributes.
@total fn dt_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        return 0;
    }
    if dt_pdet != 0 {
        dt_fdet[name] = 1;
    }
    if dt_pnd != 0 {
        if dt_fesc[name] == 0 {
            dt_nesc = wadd(dt_nesc, 1);
        }
        dt_fesc[name] = 1;
    }
    if dt_pfold != 0 {
        dt_fold[name] = 1;
        dt_nfold = wadd(dt_nfold, 1);
    }
    if dt_psort != 0 {
        dt_sorts[name] = 1;
    }
    if dt_pkey != 0 {
        dt_key[name] = dt_pkey;
        dt_nkf = wadd(dt_nkf, 1);
    }
    dt_reset_p();
    return 0;
}

// The var item name's @keyed.
@total fn dt_attr_var(name: u64) -> u64 {
    if name >= SYM_CAP {
        return 0;
    }
    if dt_pnd != 0 {
        t0_fail(60);
    }
    if dt_pkey != 0 {
        dt_key[name] = dt_pkey;
        dt_nkt = wadd(dt_nkt, 1);
    }
    dt_reset_p();
    return 0;
}

// ---- world items (from decls) ----

// The length in tokens of the item at t if it is "world NAME { ... }",
// else 0.
@total fn dt_item_at(t: u64) -> u64 {
    dt_words();
    if t >= MAX_TOK - 3 {
        return 0;
    }
    let t1 = wadd(t, 1);
    let t2 = wadd(t, 2);
    if dt_tk(t) != TK_IDENT || dt_is(dt_tv(t), 0) == 0 || dt_tk(t1) != TK_IDENT || dt_isp(t2, P_LB) == 0 {
        return 0;
    }
    let e = sf_match(t2);
    if e < t || e >= MAX_TOK {
        return 0;
    }
    return e - t + 1;
}

// Report mode keeps the violation for dt_report; sf_viol fails or counts.
@total fn dt_viol(code: u64, t: u64) -> u64 {
    let n = dt_nv;
    if n < DT_VMAX {
        dt_vc[n] = code;
        dt_vl[n] = dt_ln(t);
        dt_vf[n] = dt_cur;
        dt_nv = n + 1;
    }
    sf_viol(code, dt_ln(t));
    return 0;
}

// The world item at t (dt_item_at's length len): records its seam.
@total fn dt_world(t: u64, len: u64) -> u64 {
    if len < 4 || len > MAX_TOK || t >= MAX_TOK - len {
        return 0;
    }
    dt_nworld = wadd(dt_nworld, 1);
    let e = t + len - 1;
    let j = t + 3;
    let it = 0;
    while it < MAX_TOK && j < e fuel MAX_TOK {
        it = it + 1;
        // cap ":" name { "," name } ";"
        let c = dt_id(j);
        let cap = 0;
        let w = 1;
        while w < 10 fuel 10 {
            if c < SYM_CAP && dt_is(c, w) {
                cap = w;
            }
            w = w + 1;
        }
        if cap == 0 || !dt_isp(j + 1, P_COLON) {
            dt_viol(208, j);
            return 0;
        }
        j = j + 2;
        let more = 1;
        let it2 = 0;
        while it2 < MAX_TOK && more != 0 && j < e fuel MAX_TOK {
            it2 = it2 + 1;
            // a name the program does not define is skipped (one world
            // file serves every build); a var or const is 208
            let s = dt_id(j);
            if s >= SYM_CAP || gv_def[s] != 0 || cn_def[s] != 0 {
                dt_viol(208, j);
                return 0;
            }
            if fn_def[s] != 0 {
                if dt_seam[s] == 0 {
                    dt_nseam = wadd(dt_nseam, 1);
                }
                dt_seam[s] = cap;
            }
            j = j + 1;
            if dt_isp(j, P_COMMA) {
                j = j + 1;
            } else if dt_isp(j, P_SEMI) {
                j = j + 1;
                more = 0;
            } else {
                dt_viol(208, j);
                return 0;
            }
        }
    }
    return 0;
}

// Every world item of the program (at brace depth 0).
@total fn dt_worlds() -> u64 {
    dt_words();
    if dt_ws[0] == 0 {
        return 0;
    }
    let t = 0;
    let d = 0;
    let it = 0;
    while it < MAX_TOK && t < t0_n_tok && t < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        if dt_isp(t, P_LB) {
            d = wadd(d, 1);
        } else if dt_isp(t, P_RB) && d > 0 {
            d = d - 1;
        } else if d == 0 {
            let len = dt_item_at(t);
            if len != 0 {
                dt_world(t, len);
                t = wadd(t, len - 1);
            }
        }
        t = wadd(t, 1);
    }
    return 0;
}

// ---- address taint ----

// Whether the expression starting at t starts with an mmap or arena
// address: arena_alloc, mmap or arena_reserve, a call to a function that
// returns one, or a global or local that holds one.
@total fn dt_tstart(t: u64) -> u64 {
    let s = dt_id(t);
    if s >= SYM_CAP {
        return 0;
    }
    if dt_call(t) {
        if s == S_ARENA || s == S_MMAP || s == S_ARENA_RESERVE {
            return 1;
        }
        return dt_tr[s] != 0;
    }
    if dt_isp(t + 1, P_LS) {
        return 0;
    }
    return (dt_tg[s] != 0 && dt_lc[s] == 0) || dt_tl[s] != 0;
}

// Function i's parameters (an identifier before ":" between its name and
// its body) and lets, in dt_lc.
@total fn dt_locals(i: u64) -> u64 {
    let k = 0;
    while k < dt_nlc fuel DT_TL {
        let s = dt_lcs[k];
        if s < SYM_CAP {
            dt_lc[s] = 0;
        }
        k = k + 1;
    }
    dt_nlc = 0;
    if i >= SF_FN || i >= MAX_FN {
        return 0;
    }
    let e = sf_be[i];
    if e > MAX_TOK {
        return 0;
    }
    let t = fl_tok[i];
    let b = sf_bs[i];
    while t < e fuel MAX_TOK {
        let s = dt_id(t);
        let is = 0;
        if s < SYM_CAP {
            if t < b && dt_isp(t + 1, P_COLON) {
                is = 1;
            } else if t > b && dt_tv(t - 1) == S_LET && dt_tk(t - 1) == TK_IDENT {
                is = 1;
            }
        }
        if s < SYM_CAP && is != 0 && dt_lc[s] == 0 && dt_nlc < DT_TL {
            dt_lc[s] = 1;
            dt_lcs[dt_nlc] = s;
            dt_nlc = dt_nlc + 1;
        }
        t = t + 1;
    }
    return 0;
}

@total fn dt_tl_clear() -> u64 {
    let k = 0;
    while k < dt_ntl fuel DT_TL {
        let s = dt_tls[k];
        if s < SYM_CAP {
            dt_tl[s] = 0;
        }
        k = k + 1;
    }
    dt_ntl = 0;
    return 0;
}

@total fn dt_tl_add(s: u64) -> u64 {
    if s >= SYM_CAP || dt_tl[s] != 0 {
        return 0;
    }
    if dt_ntl < DT_TL {
        dt_tl[s] = 1;
        dt_tls[dt_ntl] = s;
        dt_ntl = dt_ntl + 1;
    }
    return 0;
}

// One taint pass over function i: its locals (let x = <address> or
// x = <address>), and with glob, the globals it stores addresses in and
// whether it returns one. 1 when something new was marked.
@total fn dt_taint_fn(i: u64, glob: u64) -> u64 {
    if i >= SF_FN || i >= MAX_FN {
        return 0;
    }
    let b = sf_bs[i];
    let e = sf_be[i];
    if e > MAX_TOK {
        return 0;
    }
    dt_tl_clear();
    dt_locals(i);
    let ch = 0;
    let rnd = 0;
    while rnd < 2 fuel 2 {
        let t = b;
        while t < e fuel MAX_TOK {
            let s = dt_id(t);
            if s < SYM_CAP && dt_isp(t + 1, P_EQ) && t < MAX_TOK - 2 && dt_tstart(t + 2) {
                if gv_def[s] != 0 && dt_lc[s] == 0 && !dt_isp(wsub(t, 1), P_DOT) {
                    if glob != 0 && dt_tg[s] == 0 && t > 0 && dt_tk(t - 1) != TK_IDENT {
                        dt_tg[s] = 1;
                        ch = 1;
                    }
                } else {
                    dt_tl_add(s);
                }
            }
            if glob != 0 && s == S_RETURN && t < MAX_TOK - 1 && dt_tstart(t + 1) {
                let me = fl_sym[i];
                if me < SYM_CAP && dt_tr[me] == 0 {
                    dt_tr[me] = 1;
                    ch = 1;
                }
            }
            t = t + 1;
        }
        rnd = rnd + 1;
    }
    return ch;
}

// Globals and functions that hold or return addresses, to a fixpoint (at
// most DT_ROUNDS passes over every function).
@total fn dt_taint_all() -> u64 {
    let r = 0;
    while r < DT_ROUNDS fuel DT_ROUNDS {
        let ch = 0;
        let i = 0;
        while i < n_fl && i < SF_FN fuel SF_FN {
            if dt_taint_fn(i, 1) != 0 {
                ch = 1;
            }
            i = i + 1;
        }
        if ch == 0 {
            break;
        }
        r = r + 1;
    }
    return 0;
}

// The token opening the group that closes at t (a ")" or "]"), or t.
@total fn dt_open_of(t: u64) -> u64 {
    if t >= MAX_TOK {
        return t;
    }
    let close = dt_tv(t);
    let open = P_LP;
    if close == P_RS {
        open = P_LS;
    }
    let d = 0;
    let j = t;
    while j > 0 fuel MAX_TOK {
        if dt_isp(j, close) {
            d = wadd(d, 1);
        } else if dt_isp(j, open) {
            if d <= 1 {
                return j;
            }
            d = d - 1;
        }
        j = j - 1;
    }
    return t;
}

// Whether the operand ending at t (left of an operator) is an address.
@total fn dt_tleft(t: u64) -> u64 {
    if dt_isp(t, P_RP) {
        let o = dt_open_of(t);
        if o == 0 || o == t {
            return 0;
        }
        return dt_call(o - 1) && dt_tstart(o - 1);
    }
    let s = dt_id(t);
    if s >= SYM_CAP {
        return 0;
    }
    return (dt_tg[s] != 0 && dt_lc[s] == 0) || dt_tl[s] != 0;
}

// The value of a literal or const token, or T0_U64_MAX.
@total fn dt_val(t: u64) -> u64 {
    if dt_tk(t) == TK_NUM {
        return dt_tv(t);
    }
    let s = dt_id(t);
    if s < SYM_CAP && cn_def[s] != 0 {
        return cn_val[s];
    }
    return T0_U64_MAX;
}

// An operator at t over an address: 204 unless it is "& small" or
// "small &" (an offset within the page).
@total fn dt_addr_op(t: u64) -> u64 {
    if t == 0 || t >= MAX_TOK - 2 || dt_tk(t) != TK_P {
        return 0;
    }
    let p = dt_tv(t);
    if p != P_STAR && p != P_SLASH && p != P_PCT && p != P_AMP && p != P_PIPE && p != P_CARET && p != P_SHL && p != P_SHR {
        return 0;
    }
    let l = dt_tleft(t - 1);
    let r = 0;
    if dt_tstart(t + 1) && !dt_call(t + 1) {
        r = 1;
    }
    if l == 0 && r == 0 {
        return 0;
    }
    if p == P_AMP {
        if l != 0 && dt_val(t + 1) < 4096 && !dt_call(t + 1) {
            return 0;
        }
        if r != 0 && dt_val(t - 1) < 4096 {
            return 0;
        }
    }
    dt_viol(204, t);
    return 0;
}

// ---- the reach ----

// Whether function i (fl_*) is a root, and file conflicts (208).
@total fn dt_roots() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let s = fl_sym[i];
        let f = sf_file_of(fl_tok[i]);
        // a seam function is the world, an escaped one its own: never roots
        if s < SYM_CAP && f < MAX_FILES1 && dt_seam[s] == 0 && dt_fesc[s] == 0 {
            let m = dt_fmode[f];
            if (m == 1 || dt_fdet[s] != 0) && (m & 2) == 0 {
                dt_in[i] = 1;
                dt_from[i] = i + 1;
                dt_nroot = wadd(dt_nroot, 1);
            }
        }
        i = i + 1;
    }
    let f = 0;
    while f < MAX_FILES1 fuel MAX_FILES1 {
        if dt_fmode[f] == 3 {
            dt_cur = 0;
            sf_viol(208, dt_fln[f]);
        }
        f = f + 1;
    }
    return 0;
}

// The reach from the roots over sf_edge, stopping at seam functions.
@total fn dt_reach() -> u64 {
    let qn = 0;
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        if dt_in[i] != 0 && qn < SF_FN {
            dt_q[qn] = i;
            qn = qn + 1;
        }
        i = i + 1;
    }
    let h = 0;
    while h < qn && h < SF_FN fuel SF_FN {
        let x = dt_q[h];
        h = h + 1;
        if x >= SF_FN {
            return 0;
        }
        let ef = sf_ef[x];
        let en = sf_en[x];
        let k = 0;
        while k < en fuel SF_MAXE {
            let ei = wadd(ef, k);
            if ei >= SF_MAXE {
                return 0;
            }
            let y = sf_edge[ei];
            if y < SF_FN && y < MAX_FN {
                let s = fl_sym[y];
                if s < SYM_CAP && dt_seam[s] != 0 {
                    dt_nscall = wadd(dt_nscall, 1);
                } else if s < SYM_CAP && dt_fesc[s] != 0 {
                    dt_necall = wadd(dt_necall, 1);
                } else if dt_in[y] == 0 && qn < SF_FN {
                    dt_in[y] = 1;
                    dt_from[y] = dt_from[x];
                    dt_q[qn] = y;
                    qn = qn + 1;
                }
            }
            k = k + 1;
        }
    }
    dt_nreach = qn;
    return 0;
}

// Whether global var s's initializer is a string that starts "/proc".
@total fn dt_proc_path(s: u64) -> u64 {
    if s >= SYM_CAP || gv_def[s] == 0 {
        return 0;
    }
    let t = 0;
    while t < t0_n_tok && t < MAX_TOK - 3 fuel MAX_TOK {
        if dt_tv(t) == S_VAR && dt_tk(t) == TK_IDENT && dt_id(t + 1) == s && dt_isp(t + 2, P_COLON) {
            // var s: [u8; N] = "..."; (the type's brackets skipped)
            let j = t + 4;
            if dt_isp(t + 3, P_LS) {
                j = wadd(sf_match(t + 3), 1);
            }
            if !dt_isp(j, P_EQ) || j >= MAX_TOK - 1 {
                return 0;
            }
            j = j + 1;
            if dt_tk(j) != TK_STR {
                return 0;
            }
            let b = tok_val[j];
            if tok_len[j] < 5 || b > STR_CAP - 5 {
                return 0;
            }
            return str_pool[b] == '/' && str_pool[b + 1] == 'p' && str_pool[b + 2] == 'r' && str_pool[b + 3] == 'o' && str_pool[b + 4] == 'c';
        }
        t = t + 1;
    }
    return 0;
}

// The value of argument k (0: the number) of the call at t when that
// argument is one literal or const token, else T0_U64_MAX.
@total fn dt_argv(t: u64, k: u64) -> u64 {
    if t >= MAX_TOK - 2 {
        return T0_U64_MAX;
    }
    let j = t + 2;
    let a = 0;
    let d = 0;
    let st = j;
    let it = 0;
    while it < 4096 && j < MAX_TOK && a <= k fuel 4096 {
        it = it + 1;
        if dt_isp(j, P_LP) || dt_isp(j, P_LS) {
            d = wadd(d, 1);
        } else if dt_isp(j, P_RP) || dt_isp(j, P_RS) {
            if d == 0 {
                if a == k && j == st + 1 {
                    return dt_val(st);
                }
                return T0_U64_MAX;
            }
            d = d - 1;
        } else if d == 0 && dt_isp(j, P_COMMA) {
            if a == k {
                if j == st + 1 {
                    return dt_val(st);
                }
                return T0_U64_MAX;
            }
            a = wadd(a, 1);
            st = j + 1;
        }
        j = j + 1;
    }
    return T0_U64_MAX;
}

// A syscall6 at t (its "syscall6" token): the code it breaks.
@total fn dt_sys(t: u64) -> u64 {
    if t >= MAX_TOK - 6 {
        return 200;
    }
    let v = dt_val(t + 2);
    if !dt_isp(t + 3, P_COMMA) {
        return 200;
    }
    // exit and exit_group end the run: no later step can differ
    if v == 60 || v == 231 {
        return 0;
    }
    // madvise with a hint that keeps every byte's value (normal, random,
    // sequential, willneed, hugepage, nohugepage, cold, pageout,
    // populate_read, populate_write): only speed changes
    if v == 28 {
        let a = dt_argv(t, 3);
        if a <= 3 || a == 14 || a == 15 || a == 20 || a == 21 || a == 22 || a == 23 {
            return 0;
        }
    }
    if v == 228 || v == 96 || v == 201 || v == 35 || v == 230 {
        return 201;
    }
    if v == 318 {
        return 202;
    }
    if v == 57 || v == 58 || v == 56 || v == 435 || v == 202 || v == 61 || v == 247 || v == 62 || v == 9 {
        return 205;
    }
    // open("/proc/...") through bufaddr of a global path
    if (v == 2 || v == 257) && dt_id(t + 4) == S_BUFADDR && dt_isp(t + 5, P_LP) && dt_proc_path(dt_id(t + 6)) {
        return 203;
    }
    return 200;
}

// The loop at w (its "while" token): its last token (the body's "}").
@total fn dt_loop_end(w: u64) -> u64 {
    let j = w;
    while j < MAX_TOK && !dt_isp(j, P_LB) && dt_tk(j) != TK_EOF fuel MAX_TOK {
        j = j + 1;
    }
    if j >= MAX_TOK {
        return w;
    }
    return sf_match(j);
}

// Whether tokens [b, e) call a @sorts function.
@total fn dt_has_sort(b: u64, e: u64) -> u64 {
    let t = b;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        let s = dt_id(t);
        if s < SYM_CAP && dt_call(t) && dt_sorts[s] != 0 {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// Whether "n = n + ..." steps local n in tokens [b, e).
@total fn dt_steps(n: u64, b: u64, e: u64) -> u64 {
    let t = b;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if dt_id(t) == n && dt_isp(t + 1, P_EQ) && dt_id(t + 2) == n && dt_isp(t + 3, P_PLUS) {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// A @commutative function's loop [w, le] over a keyed table: 207 at an
// order-observable step.
@total fn dt_fold_loop(w: u64, le: u64, sorted: u64) -> u64 {
    let t = w;
    while t < le && t < MAX_TOK fuel MAX_TOK {
        let s = dt_id(t);
        if s == S_BREAK || s == S_RETURN {
            dt_viol(207, t);
            return 0;
        }
        if s < SYM_CAP && dt_call(t) && (dt_seam[s] != 0 || dt_fesc[s] != 0 || dt_is(s, 10) || dt_is(s, 11) || dt_is(s, 12)) {
            dt_viol(207, t);
            return 0;
        }
        if sorted == 0 && s < SYM_CAP && gv_def[s] != 0 && dt_isp(t + 1, P_LS) && dt_isp(t + 3, P_RS) && dt_isp(t + 4, P_EQ) {
            let n = dt_id(t + 2);
            if n < SYM_CAP && dt_steps(n, w, le) {
                dt_viol(207, t);
                return 0;
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether tokens [b, e) name a @keyed table.
@total fn dt_touches(b: u64, e: u64) -> u64 {
    let t = b;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        let s = dt_id(t);
        if s < SYM_CAP && gv_def[s] != 0 && dt_key[s] != 0 && !dt_call(t) {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// Function i of the reach: its sources.
@total fn dt_body(i: u64) -> u64 {
    if i >= SF_FN || i >= MAX_FN {
        return 0;
    }
    dt_cur = i;
    let me = fl_sym[i];
    if me >= SYM_CAP {
        return 0;
    }
    let b = sf_bs[i];
    let e = sf_be[i];
    if e > MAX_TOK || b > e {
        return 0;
    }
    dt_taint_fn(i, 0);
    let mykey = dt_key[me];
    let trusted = (sf_attr[me] & SF_A_TRUSTED) != 0;
    let sorted = 0;
    if dt_fold[me] != 0 {
        sorted = dt_has_sort(b, e);
    }
    let t = b;
    while t < e fuel MAX_TOK {
        let s = dt_id(t);
        if s < SYM_CAP && dt_call(t) {
            if s == S_SYSCALL6 {
                let c = dt_sys(t);
                if c != 0 {
                    dt_viol(c, t);
                }
            } else if s == S_ARGC || s == S_ARGV {
                dt_viol(203, t);
            } else if s == S_CALL2 {
                if trusted {
                    dt_ntc2 = wadd(dt_ntc2, 1);
                } else {
                    dt_viol(209, t);
                }
            }
        } else if s < SYM_CAP && dt_isk[s] != 0 && gv_def[s] != 0 && mykey != s + 1 {
            // a key: a store ("K = ..." as a statement) is fine, a read is 208
            let st = 0;
            if t > 0 && dt_isp(t + 1, P_EQ) && (dt_isp(t - 1, P_SEMI) || dt_isp(t - 1, P_LB) || dt_isp(t - 1, P_RB)) {
                st = 1;
            }
            if st == 0 {
                dt_viol(208, t);
            }
        } else if s == S_WHILE && mykey == 0 {
            let le = dt_loop_end(t);
            if le > t && dt_touches(t, le) {
                if dt_fold[me] != 0 {
                    dt_fold_loop(t, le, sorted);
                } else {
                    dt_viol(206, t);
                }
            }
        } else if dt_tk(t) == TK_P {
            dt_addr_op(t);
        }
        t = t + 1;
    }
    return 0;
}

// From sf_passes: the rule over the program.
@total fn dt_check() -> u64 {
    dt_worlds();
    dt_roots();
    if dt_nroot == 0 {
        return 0;
    }
    dt_taint_all();
    dt_reach();
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        if dt_in[i] != 0 {
            dt_body(i);
        }
        i = i + 1;
    }
    return 0;
}

// ---- tlc check0 ----

var dt_rtxt: [u8; 192] = "determinism roots \0 reach \0 seams \0 seam_calls \0 trusted_call2 \0 keyed_tables \0 keyed_fns \0 folds \0det violation \0 line \0 fn \0 root \0 escapes \0 escape_calls \0";

@total fn dt_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 192 fuel 192 {
        if dt_rtxt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 192 && dt_rtxt[i] != 0 fuel 192 {
        put(dt_rtxt[i]);
        i = i + 1;
    }
    return 0;
}

@total fn dt_putn(w: u64, v: u64) -> u64 {
    dt_putw(w);
    put_num(v);
    return 0;
}

// Function i's name (fl_*).
@total fn dt_putf(i: u64) -> u64 {
    if i >= MAX_FN {
        return 0;
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        return 0;
    }
    let n = sym_len[s];
    let b = sym_start[s];
    if n > 256 || b > POOL_CAP - 256 {
        return 0;
    }
    let k = 0;
    while k < n fuel 256 {
        put(sym_pool[b + k]);
        k = k + 1;
    }
    return 0;
}

@total fn dt_report() -> u64 {
    // a program with no root and no escape prints nothing (rt.tl's and
    // sys.tl's worlds are in every program)
    if dt_nroot == 0 && dt_nesc == 0 && dt_nv == 0 {
        return 0;
    }
    dt_putn(0, dt_nroot);
    dt_putn(1, dt_nreach);
    dt_putn(2, dt_nseam);
    dt_putn(3, dt_nscall);
    dt_putn(4, dt_ntc2);
    dt_putn(5, dt_nkt);
    dt_putn(6, dt_nkf);
    dt_putn(7, dt_nfold);
    dt_putn(12, dt_nesc);
    dt_putn(13, dt_necall);
    put('\n');
    let v = 0;
    while v < dt_nv fuel DT_VMAX {
        dt_putn(8, dt_vc[v]);
        dt_putn(9, dt_vl[v]);
        dt_putw(10);
        let f = dt_vf[v];
        dt_putf(f);
        dt_putw(11);
        if f < SF_FN {
            let r = dt_from[f];
            if r != 0 {
                dt_putf(r - 1);
            }
        }
        put('\n');
        v = v + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
