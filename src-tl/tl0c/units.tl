// tl0c units and sealed types: nominal u64 types checked at compile time,
// with no effect on the code (docs/ARCHITECTURE.md, "Units and sealed
// types"). Two top-level items declare them:
//
//     unit Gas;          a quantity: a Gas value mixes freely with plain
//                        u64 (literals, unannotated code), but adding,
//                        subtracting, comparing or passing it where a
//                        different unit is expected is an error
//     unit Wei = Gas * GasPrice;
//                        a unit that is a product: Gas * GasPrice (either
//                        order) is Wei, Wei / Gas is GasPrice and
//                        Wei / GasPrice is Gas
//     sealed TxValid = tx_run;
//                        a type-state token: a plain u64 can become one
//                        only inside tx_run (its validator), so a function
//                        that takes a TxValid runs only on a path through
//                        tx_run's checks; "sealed T;" lets T's own file
//                        make them instead
//
// A unit's name is accepted wherever a type is (p_ty maps it to u64), so
// the ELF is byte for byte what the same program with u64 written in its
// place compiles to. The check is on by default; in a program that
// declares no units only 119 can fire (the pass runs in every program,
// since a test driver's trap-as-limit loop is the same trap). Each expression has a unit (0: plain):
// a local has its annotation's, else its initializer's; a param, a global
// var (or its array's elements) and a call's result have their declared
// one. Rules, with the error code:
//
//     110  storing into a local or global of unit A a value of unit B
//     111  A + B, A - B or A compared with B, for two different units
//     112  a call's argument of unit B for a parameter of unit A
//     113  return of unit B from a function that returns A
//     114  a unit declared twice
//     115  a plain u64 turned into a sealed type outside its validator
//     116  a sealed value passed as an argument before it is checked: it
//          must be a name X under "if X != 0 {", "if X == 1 {" or
//          "if X {", or after "if X == 0 { ... return/break/continue; }"
//          (also "X == 0" as one top-level "||" disjunct of the decision:
//          checked in its else and past a then block that leaves)
//          with no assignment to X since, in any block (the validator returns 0 for
//          invalid; inside the validator itself anything goes). A
//          parameter of a sealed type is checked on entry, since every
//          call had to pass a checked name.
//     118  a value of an until-fork unit read after a fork without a new
//          value since (see below)
//     119  a loop whose fuel is below the bound its condition declares:
//          "while i < G ... fuel F" with G a global whose @range(N) or
//          @capacity(N, ...) says it reaches N (i < G: N turns; i <= G:
//          N + 1), F a number or const, and no other conjunct "i < K"
//          or "i + J < K" (J, K numbers or consts) that ends it within F. Fuel that runs
//          out is a trap (in @legacy and @trusted code, where 65 does not
//          look), so a counter declared up to 64 walked with fuel 16 traps
//          at its 17th (48253325: imp_px_nk, TL_PARX's 64 workers, with
//          TL_PAR's PX_MAXW). In every function of every program, one
//          that declares no unit too (tests/units reject_fuel_nounit).
//
// Two more forms: "unit NAME = f;" is a unit only f makes (115 anywhere
// else), with no invalid value to rule out (no 116; arithmetic on it is
// plain): a value only a constructor gives, such as a fork-aware role.
// "unit NAME = f until fork;" is such a unit that is a fact of the process
// that made it, which a fork's child does not inherit (node/import.tl's
// PdArmed: PR_SET_PDEATHSIG, which fork(2) clears in the child). A local or
// parameter of it is stale after a fork on some path to the read, and
// reading a stale one (passing, returning or storing it) is 118 until it
// gets a new value. A fork is a call syscall6(N, ...) with N one of 56
// (clone), 57 (fork), 58 (vfork) or 435 (clone3), or a call to a function
// whose body returns one ("return syscall6(57, ...);": node/hex.tl
// nd_fork); a loop whose body has a fork makes its outer values stale on
// entry (its next turn runs past the fork). Freshness is by fork count
// (un_fg): a fork anywhere earlier in the function's text makes a value
// stale even in a branch the fork's path never reaches, and a value given
// in an inner block is stale again past the block if a fork came since it
// was given before.
// "sealed NAME = f == K;" (K a number or a const, such as an enum's Ok) is
// a sealed type made by f whose valid value is K rather than any non-zero
// one: a validator that returns an error code, 0 or Ok for success
// (node/sighash.tl recover_sender). A name X of it is checked under "if X
// == K {", in the else of "if X != K {" and past that if when its then
// block leaves, where a number or a const of K's value counts as K; the
// plain form's zero test is not its check (past "if X == 0 { return; }" an
// X of K = 0 is the failure: 116), and 115 is as for "sealed NAME = f;". The guard is the
// comparison the code already makes, so typing such a validator costs no
// byte (tests/units ok_sealed_okv, reject_sealed_okv_zero,
// reject_sealed_okv_unchecked, reject_sealed_okv_forged).
// "sealed NAME = p(x);" is a sealed type a predicate p proves of a value
// (p returns non-zero when x is valid): a plain name X is a NAME as an
// argument only under "if p(X) {", "if p(X) != 0 {" or "if p(X) == 1 {",
// or after "if p(X) == 0 { ... return/break/continue; }" with no
// assignment to X since, and else 116; a NAME value (a parameter of that
// type) passes on unchecked, as its caller proved it.
//
// Plain into a unit and a unit into plain are allowed (gradual adoption);
// arithmetic on a sealed value is plain (a handle plus an offset is an
// address). A unit times or divided by plain keeps the unit, shifts keep
// the left side's, a product or ratio of two units is their declared
// product unit (or quotient) if there is one and else plain, and & | ^
// && || ! and comparisons are plain. Struct fields are not tracked.

// Per symbol: 1 a unit, 2 a sealed type; the token of its declaration.
var un_kind: [u8; SYM_CAP];
// Product units: un_px[k] = un_py[k] * un_pz[k] (symbols + 1).
const UN_PR = 4096;
var un_px: [u64; UN_PR];
var un_py: [u64; UN_PR];
var un_pz: [u64; UN_PR];
@capacity(UN_PR, fatal) var un_npr: u64;
var un_dtok: [u64; SYM_CAP];
// A sealed type's validator, or a minted unit's maker: its function's
// symbol + 1 (0: its file).
var un_mint: [u64; SYM_CAP];
// Per symbol: a predicate-sealed type ("sealed NAME = p(x);"), and per
// function symbol, the predicate's type + 1.
var un_pred: [u8; SYM_CAP];
var un_predfn: [u64; SYM_CAP];
// Per symbol: a sealed type whose valid value is K ("sealed NAME = f ==
// K;"): K's token + 1 (0: its invalid value is 0, as for every other).
var un_okv: [u64; SYM_CAP];
var un_any: u64;
var un_text: [u8; 40] = "unitsealeduntilforkfieldunitless";
// Symbols of the words "unit", "sealed", "until" and "fork", + 1 (0: never
// spelled).
var un_wunit: u64;
var un_wseal: u64;
var un_wuntil: u64;
var un_wfork: u64;
// Symbols of the words "field" and "unitless", + 1 (0: never spelled).
var un_wfield: u64;
var un_wless: u64;
// Per const symbol: the unit symbol + 1 of the record field it is the
// offset of ("field K: U;"): load64(E + K) is a U, and store64(E + K, v)
// takes one (110).
var un_fld: [u64; SYM_CAP];
// Per unit symbol: a narrowed unit's full unit symbol + 1 ("unit W = U &
// K;": W is U narrowed by a mask, the value U & K).
var un_wal: [u64; SYM_CAP];
// Per unit symbol: an affine unit's difference unit symbol + 1 ("unit Off
// + Len;": Off + Len and Off - Len are Off, Off - Off is Len).
var un_aff: [u64; SYM_CAP];
// A narrowed value of unit U (a symbol + 1) has the unit UN_WRAP + U; an
// equality of two narrowed values (it says the low bits agree, not that
// the values do), or an order of two (views of different epochs), has
// UN_WEQ until a conjunct joins it (147).
const UN_WRAP = 1099511627776;
const UN_WEQ = 2199023255552;
// A disequality of two narrowed values: sound alone (values whose low
// bits differ differ), but its else, and the code past a then block that
// leaves, run on the equality (147).
const UN_WNE = 2199023255553;
// Per symbol: an until-fork unit ("unit NAME = f until fork;").
var un_fk: [u8; SYM_CAP];
// Per function symbol: a fork wrapper (its body returns a fork's result).
var un_forker: [u8; SYM_CAP];
// Forks so far in the function being checked (in its text, a loop that
// forks counting at its entry too), and per local the count when it last
// got a value: an until-fork value with un_fg[n] < un_nfork is stale (118).
var un_nfork: u64;
var un_fg: [u64; SYM_CAP];
// Per symbol: a function's params' units at un_pu[un_pb[s]..], its result
// unit; a global var's unit (scalar) and its array elements' unit.
var un_isfn: [u8; SYM_CAP];
var un_pb: [u64; SYM_CAP];
var un_ret: [u64; SYM_CAP];
var un_gv: [u64; SYM_CAP];
var un_gve: [u64; SYM_CAP];
const UN_PU = 1048576;
var un_pu: [u64; UN_PU];
@capacity(UN_PU, fatal) var un_npu: u64;
// Locals of the function being checked: their unit, whether a local, and
// the undo log that ends a block's lets.
var un_lu: [u64; SYM_CAP];
var un_isl: [u8; SYM_CAP];
const UN_LOG = 65536;
var un_ls: [u64; UN_LOG];
var un_lo: [u64; UN_LOG];
var un_li: [u64; UN_LOG];
var un_lc: [u8; UN_LOG];
// Per symbol: whether the sealed value it holds is known checked (116),
// and the predicate-sealed type + 1 a predicate proved of it.
var un_chk: [u8; SYM_CAP];
var un_ref: [u64; SYM_CAP];
var un_lr: [u64; UN_LOG];
var un_lg: [u64; UN_LOG];
var un_lgg: [u64; UN_LOG];   // gn_lgen (tl0c/gens.tl)
// Per log entry: un_bind made it (a new binding), else a fact or an
// assignment changed an existing name.
var un_lb: [u8; UN_LOG];
// The last expression's symbol + 1 when it was one name alone, else 0.
var un_rname: u64;
// Whether the last statement of the last block left it (return, break,
// continue).
var un_lastx: u64;
@capacity(UN_LOG, fatal) var un_nlog: u64;
// The function being checked: its symbol and file.
var un_cfn: u64;
var un_cf: u64;
// The symbol named by the last primary (for a[i]), or SYM_CAP.
var un_base: u64;
// For tlc check0: checked sites (stores, arguments, returns and
// operations with a unit or sealed value on either side), annotations
// (params, results, vars and lets with a unit type) and declared types.
var un_sites: u64;
var un_text2: [u8; 80] = " types (| sealed), | annotations, | checked sites (| in checked functions)|";
var un_nann: u64;
var un_ndecl: u64;
var un_nseal: u64;

fn un_word(y: u64, off: u64, n: u64) -> u64 {
    if sym_len[y] != n {
        return 0;
    }
    let b = sym_start[y];
    let k = 0;
    while k < n fuel 16 {
        if k >= 16 || off >= 40 || b >= POOL_CAP {
            fail_at(1, 0);
        }
        let p = b + k;
        let q = off + k;
        if p >= POOL_CAP || q >= 40 {
            fail_at(1, 0);
        }
        if sym_pool[p] != un_text[q] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// The length in tokens of the item at t if it is "unit NAME;",
// "unit NAME = A * B;", "unit NAME = f;", "unit NAME = f until fork;",
// "sealed NAME;", "sealed NAME = f;", "sealed NAME = f == K;" or
// "sealed NAME = p(x);" (at the top level), else 0.
@total fn un_item_at(t: u64) -> u64 {
    // session items (tl0c/session.tl)
    let sl = ses_item_at(t);
    if sl != 0 {
        return sl;
    }
    if un_wunit == 0 && un_wseal == 0 && un_wfield == 0 && un_wless == 0 {
        return 0;
    }
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    // The domain-name rule's escapes, read by tlc meter0 (un_meter0):
    // 'unitless "why";' (the file), 'unitless NAME "why";' (a global, or
    // a function's parameters and result) and 'unitless F.P "why";' (one
    // parameter).
    if un_isword(t, un_wless) {
        if un_tk(t + 1) == TK_STR && un_tp(t + 2, P_SEMI) {
            return 3;
        }
        if un_tk(t + 1) == TK_IDENT && un_tk(t + 2) == TK_STR && un_tp(t + 3, P_SEMI) {
            return 4;
        }
        if un_tk(t + 1) == TK_IDENT && un_tp(t + 2, P_DOT) && un_tk(t + 3) == TK_IDENT && un_tk(t + 4) == TK_STR && un_tp(t + 5, P_SEMI) {
            return 6;
        }
        return 0;
    }
    // "field K: U;": the record field at offset K holds a U
    if un_isword(t, un_wfield) {
        if un_tk(t + 1) == TK_IDENT && un_tp(t + 2, P_COLON) && un_tk(t + 3) == TK_IDENT && un_tp(t + 4, P_SEMI) {
            return 5;
        }
        return 0;
    }
    if un_tk(t) != TK_IDENT || un_tk(t + 1) != TK_IDENT {
        return 0;
    }
    let w = un_tv(t);
    let isu = un_wunit != 0 && w == un_wunit - 1;
    let iss = un_wseal != 0 && w == un_wseal - 1;
    if isu == 0 && iss == 0 {
        return 0;
    }
    if un_tp(t + 2, P_SEMI) {
        return 3;
    }
    // "unit U@G;": a value of generation G (tl0c/gens.tl)
    if isu && un_tp(t + 2, P_AT) && un_tk(t + 3) == TK_IDENT && un_tp(t + 4, P_SEMI) {
        return 5;
    }
    // "unit Off + Len;": a position and the unit of its differences
    if isu && un_tp(t + 2, P_PLUS) && un_tk(t + 3) == TK_IDENT && un_tp(t + 4, P_SEMI) {
        return 5;
    }
    if un_tp(t + 2, P_EQ) == 0 || un_tk(t + 3) != TK_IDENT {
        return 0;
    }
    if un_tp(t + 4, P_SEMI) {
        return 5;
    }
    if iss {
        if un_tp(t + 4, P_LP) && un_tk(t + 5) == TK_IDENT && un_tp(t + 6, P_RP) && un_tp(t + 7, P_SEMI) {
            return 8;
        }
        // "sealed NAME = f == K;": f's result is valid when it is K
        if un_tp(t + 4, P_EQEQ) && (un_tk(t + 5) == TK_NUM || un_tk(t + 5) == TK_IDENT) && un_tp(t + 6, P_SEMI) {
            return 7;
        }
        return 0;
    }
    // "unit NAME = f until fork;", or "until G;" for a generation G (an
    // authorization that G's ender revokes: tl0c/taint.tl)
    if un_isword(t + 4, un_wuntil) && un_tk(t + 5) == TK_IDENT && un_tp(t + 6, P_SEMI) {
        return 7;
    }
    // "unit W = U & K;": U narrowed by the mask K (a number or const)
    if un_tp(t + 4, P_AMP) && (un_tk(t + 5) == TK_NUM || un_tk(t + 5) == TK_IDENT) && un_tp(t + 6, P_SEMI) {
        return 7;
    }
    if un_tp(t + 4, P_STAR) == 0 {
        return 0;
    }
    if un_tk(t + 5) != TK_IDENT || un_tp(t + 6, P_SEMI) == 0 {
        return 0;
    }
    return 7;
}

// Token t's kind, value, and whether it is punctuation p (past the
// tokens: EOF; the scans stop at EOF, so they never look there).
@total fn un_tk(t: u64) -> u64 {
    if t >= MAX_TOK {
        return TK_EOF;
    }
    return tok_kind[t];
}

@total fn un_tv(t: u64) -> u64 {
    if t >= MAX_TOK {
        return 0;
    }
    return tok_val[t];
}

@total fn un_tp(t: u64, p: u64) -> u64 {
    return un_tk(t) == TK_P && un_tv(t) == p;
}

// Whether token t is the word whose symbol + 1 is w (0: never spelled).
@total fn un_isword(t: u64, w: u64) -> u64 {
    return w != 0 && un_tk(t) == TK_IDENT && un_tv(t) == w - 1;
}

// Before pass 1: find the unit and sealed items so p_ty knows their names
// wherever they are used.
@total fn un_scan() -> u64 {
    let y = S_NW_LAST + 1;
    while y < n_sym fuel SYM_CAP {
        if un_word(y, 0, 4) {
            un_wunit = y + 1;
        } else if un_word(y, 4, 6) {
            un_wseal = y + 1;
        } else if un_word(y, 10, 5) {
            un_wuntil = y + 1;
        } else if un_word(y, 15, 4) {
            un_wfork = y + 1;
        } else if un_word(y, 19, 5) {
            un_wfield = y + 1;
        } else if un_word(y, 24, 8) {
            un_wless = y + 1;
        }
        y = y + 1;
    }
    ses_words();
    if un_wunit == 0 && un_wseal == 0 && ses_wsess == 0 && un_wfield == 0 && un_wless == 0 {
        return 0;
    }
    let d = 0;
    let t = 0;
    let skip = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if skip != 0 {
            skip = skip - 1;
        } else if un_tp(t, P_LB) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if un_tp(t, P_RB) && d > 0 {
            d = d - 1;
        } else if d == 0 {
            let len = un_item_at(t);
            if len > 0 && ses_item_at(t) != 0 {
                ses_decl(t, len);
                skip = len - 1;
            } else if len == 5 && un_tp(t + 2, P_AT) {
                // "unit U@G;": a value of generation G (tl0c/gens.tl)
                let n = un_tv(t + 1);
                let gs = un_tv(t + 3);
                if n >= SYM_CAP || gs >= SYM_CAP {
                    fail_at(1, 0);
                }
                if n <= S_NW_LAST || un_kind[n] != 0 {
                    fail_at(114, tok_line[t]);
                }
                un_kind[n] = 1;
                un_dtok[n] = t;
                gn_ug[n] = gs + 1;
                un_any = 1;
                let nd = un_ndecl;
                if nd >= SYM_CAP {
                    fail_at(1, 0);
                }
                un_ndecl = nd + 1;
                skip = len - 1;
            } else if len > 0 && un_isword(t, un_wless) {
                skip = len - 1;
            } else if len > 0 && un_isword(t, un_wfield) {
                let k = un_tv(t + 1);
                let fu = un_tv(t + 3);
                if k >= SYM_CAP || fu >= SYM_CAP {
                    fail_at(1, 0);
                }
                if un_fld[k] != 0 {
                    fail_at(114, tok_line[t]);
                }
                un_fld[k] = fu + 1;
                un_dtok[k] = t;
                un_any = 1;
                skip = len - 1;
            } else if len > 0 {
                let n = un_tv(t + 1);
                if n >= SYM_CAP {
                    fail_at(1, 0);
                }
                if n <= S_NW_LAST || un_kind[n] != 0 {
                    fail_at(114, tok_line[t]);
                }
                un_kind[n] = 1;
                let ws = un_wseal;
                if ws != 0 && un_tv(t) == ws - 1 {
                    un_kind[n] = 2;
                }
                let uf = len == 7 && un_isword(t + 4, un_wuntil);
                if uf && un_isword(t + 5, un_wfork) {
                    un_fk[n] = 1;
                } else if uf {
                    // "until G": sealed by f, a value of generation G
                    // (tl0c/taint.tl's revocable authorizations)
                    let gs = un_tv(t + 5);
                    if gs >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    gn_ug[n] = gs + 1;
                    tn_until_gen(n);
                }
                let wa = len == 7 && un_tp(t + 4, P_AMP);
                // "sealed NAME = f == K;": valid when it is K (un_okv)
                let vk = len == 7 && un_tp(t + 4, P_EQEQ);
                if vk {
                    un_okv[n] = t + 6;
                }
                let af = len == 5 && un_tp(t + 2, P_PLUS);
                if wa || af {
                    let b = un_tv(t + 3);
                    if b >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    if wa {
                        un_wal[n] = b + 1;
                    } else {
                        un_aff[n] = b + 1;
                    }
                }
                if (len == 5 && af == 0) || len == 8 || uf || vk {
                    let m = un_tv(t + 3);
                    if m >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    un_mint[n] = m + 1;
                    if len == 8 {
                        // one predicate per type, one type per predicate
                        if un_predfn[m] != 0 {
                            fail_at(114, tok_line[t]);
                        }
                        un_pred[n] = 1;
                        un_predfn[m] = n + 1;
                    }
                }
                un_dtok[n] = t;
                un_any = 1;
                // Each declares a new symbol (else 114 above).
                let nd = un_ndecl;
                let ns = un_nseal;
                if nd >= SYM_CAP || ns >= SYM_CAP {
                    fail_at(1, 0);
                }
                un_ndecl = nd + 1;
                if un_kind[n] == 2 {
                    un_nseal = ns + 1;
                }
                if len == 7 && uf == 0 && wa == 0 && vk == 0 {
                    let k = un_npr;
                    if k >= UN_PR {
                        t0_lim(19);
                    }
                    let a = un_tv(t + 3);
                    let b = un_tv(t + 5);
                    if a >= SYM_CAP || b >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    un_px[k] = n + 1;
                    un_py[k] = a + 1;
                    un_pz[k] = b + 1;
                    un_npr = k + 1;
                }
                skip = len - 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// The file (index) of token t.
@total fn un_file_of(t: u64) -> u64 {
    let f = 0;
    while f < n_fs && fs_tok[f] <= t fuel MAX_FILES {
        f = f + 1;
    }
    return f;
}

// The unit a type at tp names (a scalar one), skipping the type: 0 for
// u64, u8, arrays and structs.
@total fn un_ty() -> u64 {
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if un_tp(t, P_LS) {
        let d = 0;
        while t < MAX_TOK fuel MAX_TOK {
            if un_tp(t, P_LS) {
                if d >= MAX_TOK {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if un_tp(t, P_RS) {
                if d == 0 {
                    fail_at(1, 0);
                }
                d = d - 1;
                if d == 0 {
                    tp = t + 1;
                    return 0;
                }
            }
            t = t + 1;
        }
        fail_at(1, 0);
        return 0;
    }
    let n = tok_val[t];
    tp = t + 1;
    if tok_kind[t] == TK_IDENT && n < SYM_CAP && un_kind[n] != 0 {
        return n + 1;
    }
    return 0;
}

// The unit of the elements of an array type at token t ("[" Unit ";" ...).
@total fn un_elem_at(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let n = un_tv(t + 1);
    if un_tp(t, P_LS) && un_tk(t + 1) == TK_IDENT && n < SYM_CAP && un_kind[n] != 0 {
        return n + 1;
    }
    return 0;
}

// Count one more annotation.
@total fn un_ann(c: u64) -> u64 {
    let n = un_nann;
    if n >= T0_U64_MAX {
        fail_at(1, 0);
    }
    un_nann = n + (c != 0);
    return 0;
}

// Signatures' and global vars' units.
@total fn un_sigs() -> u64 {
    let i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        tp = fl_tok[i];
        want_p(P_LP);
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        un_isfn[s] = 1;
        un_pb[s] = un_npu;
        // Each parameter takes a token, so the tokens bound the loop.
        let k = 0;
        while k < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
            k = k + 1;
            p_ident();
            want_p(P_COLON);
            let u = un_ty();
            let np = un_npu;
            if np >= UN_PU {
                t0_lim(20);
            }
            un_pu[np] = u;
            un_ann(u);
            un_npu = np + 1;
            if eat_p(P_COMMA) == 0 {
                want_p(P_RP);
                break;
            }
        }
        if k >= MAX_TOK {
            fail_at(1, 0);
        }
        un_ret[s] = 0;
        if eat_p(P_ARROW) {
            let u = un_ty();
            un_ret[s] = u;
            un_ann(u);
        }
        i = i + 1;
    }
    let d = 0;
    let t = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if un_tp(t, P_LB) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if un_tp(t, P_RB) && d > 0 {
            d = d - 1;
        } else if d == 0 && tok_kind[t] == TK_IDENT && tok_val[t] == S_VAR {
            let n = un_tv(t + 1);
            tp = t + 3;
            if n >= SYM_CAP {
                fail_at(1, 0);
            }
            let e = un_elem_at(tp);
            let g = un_ty();
            un_gve[n] = e;
            un_gv[n] = g;
            un_ann(g != 0 || e != 0);
            ses_gvar(g, e, tok_line[t]);
        }
        t = t + 1;
    }
    return 0;
}

// A value of unit src goes where unit dst is expected (else error code).
@total fn un_into(dst: u64, src: u64, code: u64, line: u64) -> u64 {
    if dst == 0 && src == 0 {
        return 0;
    }
    let ns = un_sites;
    let nc = un_csites;
    if ns >= T0_U64_MAX || nc >= T0_U64_MAX {
        fail_at(1, 0);
    }
    un_sites = ns + 1;
    if un_inck {
        un_csites = nc + 1;
    }
    // an equality of narrowed values passed on, stored or returned (147)
    if src >= UN_WEQ || dst >= UN_WEQ {
        un_fail(147, line);
        return 0;
    }
    let d = un_cn(dst);
    let s = un_cn(src);
    if d == s || d == 0 {
        return 0;
    }
    if s == 0 {
        // plain into a narrowed unit
        if d > SYM_CAP {
            return 0;
        }
        let u = d - 1;
        if un_kind[u] == 1 && un_mint[u] == 0 {
            return 0;
        }
        // a session state (tl0c/session.tl): made by its transitions only
        if un_kind[u] == 3 {
            if ses_makes(un_cfn, d) || ses_zero {
                return 0;
            }
            un_fail(121, line);
            return 0;
        }
        let m = un_mint[u];
        let f = un_cfn;
        if f >= SYM_CAP {
            fail_at(1, 0);
        }
        if m != 0 && m == f + 1 {
            return 0;
        }
        if m == 0 && un_file_of(un_dtok[u]) == un_cf {
            return 0;
        }
        un_fail(115, line);
        return 0;
    }
    // a narrowed value where its full unit (or another) goes, or the
    // reverse
    if s > SYM_CAP || d > SYM_CAP {
        un_fail(code, line);
        return 0;
    }
    // a transition turns its own source token into its target
    if ses_turns(un_cfn, s, d) {
        return 0;
    }
    un_fail(code, line);
    return 0;
}

// Whether token t is the function or global an escape item names
// ("unitless NAME ..."): a name there is no use of it as a value.
@total fn un_esc_name(t: u64) -> u64 {
    return t >= 1 && un_isword(t - 1, un_wless);
}

// A unit as the checks compare it: a narrowed unit's name ("unit W = U &
// K;") is U narrowed, UN_WRAP + U.
@total fn un_cn(u: u64) -> u64 {
    if u == 0 || u > SYM_CAP {
        return u;
    }
    let w = un_wal[u - 1];
    if w != 0 && w <= SYM_CAP {
        return UN_WRAP + w;
    }
    return u;
}

// A unit as the session and generation passes see it: a narrowed value
// and a narrowed equality are plain there.
@total fn un_b(u: u64) -> u64 {
    if u > SYM_CAP {
        return 0;
    }
    return u;
}

// Whether c (canonical, un_cn) is a narrowed unit.
@total fn un_isw(c: u64) -> u64 {
    return c > UN_WRAP && c <= UN_WRAP + SYM_CAP;
}

// Whether a value of unit c (canonical) narrows to a narrowed unit: a
// quantity (unit NAME; not sealed, minted, until fork, a generation's or
// a refinement), or one already narrowed.
@total fn un_nrw(c: u64) -> u64 {
    if un_isw(c) {
        return 1;
    }
    if c == 0 || c > SYM_CAP {
        return 0;
    }
    let s = c - 1;
    return un_kind[s] == 1 && un_mint[s] == 0 && un_fk[s] == 0 && gn_ug[s] == 0 && md_tyof[s] == 0;
}

@total fn un_wrap(c: u64) -> u64 {
    if un_isw(c) {
        return c;
    }
    if c == 0 || c > SYM_CAP {
        return 0;
    }
    return UN_WRAP + c;
}

// Whether k is a mask of the low bits, 2^j - 1 for 0 < j < 64.
@total fn un_lowmask(k: u64) -> u64 {
    if k == 0 || k >= T0_U64_MAX {
        return 0;
    }
    return (k & (k + 1)) == 0;
}

// x & M or M & x (M a number or const of the low bits, 2^j - 1) and x % N,
// with x of a quantity unit U: the value is U narrowed (UN_WRAP + U), which
// is not U (110 to 113 where U goes, 111 beside a U), and whose equality
// with another narrowed U says only that the low bits agree (147). Any
// other operation is un_binop's. l0: the left operand's one token (else
// MAX_TOK); r0..r1: the right operand's tokens.
@total fn un_mask(op: u64, a: u64, b: u64, l0: u64, r0: u64, r1: u64, line: u64) -> u64 {
    if op == P_AMP || op == P_PCT {
        let ca = un_cn(a);
        let cb = un_cn(b);
        if op == P_PCT && cb == 0 && un_nrw(ca) {
            return un_wrap(ca);
        }
        if op == P_AMP && cb == 0 && un_nrw(ca) && r1 == r0 + 1 && un_kval(r0) && un_lowmask(un_kv) {
            return un_wrap(ca);
        }
        if op == P_AMP && ca == 0 && un_nrw(cb) && l0 < MAX_TOK && un_kval(l0) && un_lowmask(un_kv) {
            return un_wrap(cb);
        }
    }
    return un_binop(op, a, b, line);
}

@total fn un_sealed(u: u64) -> u64 {
    if u > SYM_CAP {
        return 0;
    }
    return u != 0 && un_kind[u - 1] == 2;
}

// A sealed type, a session state (tl0c/session.tl) or a minted unit
// ("unit NAME = f;"): arithmetic on it is plain.
@total fn un_opaque(u: u64) -> u64 {
    if u > SYM_CAP {
        return 0;
    }
    return u != 0 && (un_kind[u - 1] >= 2 || un_mint[u - 1] != 0);
}

// A predicate-sealed type ("sealed NAME = p(x);").
@total fn un_ispred(u: u64) -> u64 {
    if u > SYM_CAP {
        return 0;
    }
    return u != 0 && un_pred[u - 1] != 0;
}

// A sealed type or a session state (tl0c/session.tl): arithmetic on one
// is plain.
@total fn un_tagged(u: u64) -> u64 {
    if u > SYM_CAP {
        return 0;
    }
    return u != 0 && un_kind[u - 1] >= 2;
}

// The product unit of a * b, or 0.
@total fn un_prod(a: u64, b: u64) -> u64 {
    let k = 0;
    while k < un_npr fuel UN_PR {
        if (un_py[k] == a && un_pz[k] == b) || (un_py[k] == b && un_pz[k] == a) {
            return un_px[k];
        }
        k = k + 1;
    }
    return 0;
}

// The quotient unit of a / b, or 0.
@total fn un_quot(a: u64, b: u64) -> u64 {
    let k = 0;
    while k < un_npr fuel UN_PR {
        if un_px[k] == a && un_py[k] == b {
            return un_pz[k];
        }
        if un_px[k] == a && un_pz[k] == b {
            return un_py[k];
        }
        k = k + 1;
    }
    return 0;
}

@total fn un_binop(op: u64, a0: u64, b0: u64, line: u64) -> u64 {
    let a = un_cn(a0);
    let b = un_cn(b0);
    // An equality of two narrowed values decides nothing alone: joined by
    // && with another test it is one filter among several; || keeps a path
    // on which it decides alone.
    if op == P_ANDAND {
        if a == UN_WEQ && b == UN_WEQ {
            return UN_WEQ;
        }
        return 0;
    }
    if op == P_OROR {
        if a == UN_WEQ || b == UN_WEQ {
            return UN_WEQ;
        }
        return 0;
    }
    if a >= UN_WEQ || b >= UN_WEQ {
        un_fail(147, line);
        return 0;
    }
    let cmp = op == P_EQEQ || op == P_NE || op == P_LT || op == P_LE || op == P_GT || op == P_GE;
    if cmp || op == P_PLUS || op == P_MINUS {
        if a != 0 || b != 0 {
            let ns = un_sites;
            if ns >= T0_U64_MAX {
                fail_at(1, 0);
            }
            un_sites = ns + 1;
        }
        // an affine pair ("unit Off + Len;"): Off + Len, Len + Off and
        // Off - Len are Off, Len - Off is Len (what is left of a length
        // past an offset), and Off compares with Len (a bound)
        if a != 0 && b != 0 && a != b && a <= SYM_CAP && b <= SYM_CAP {
            let da = un_aff[a - 1];
            let db = un_aff[b - 1];
            if da == b || db == a {
                if cmp {
                    return 0;
                }
                if op == P_PLUS && db == a {
                    return b;
                }
                return a;
            }
        }
        // x - (x & M), x - x % N: a quantity rounded down to a multiple
        // is the same quantity
        if op == P_MINUS && un_isw(b) && b == un_wrap(a) {
            return a;
        }
        if a != 0 && b != 0 && a != b && un_tagged(a) == 0 && un_tagged(b) == 0 {
            un_fail(111, line);
        }
        // equal or ordered low bits say nothing of the full values
        if op != P_NE && cmp && a == b && un_isw(a) {
            return UN_WEQ;
        }
        if op == P_NE && a == b && un_isw(a) {
            return UN_WNE;
        }
        if cmp || un_opaque(a) || un_opaque(b) {
            return 0;
        }
        // Off - Off is Len
        if op == P_MINUS && a == b && a != 0 && a <= SYM_CAP {
            let d = un_aff[a - 1];
            if d != 0 {
                return d;
            }
        }
        if a != 0 {
            return a;
        }
        return b;
    }
    if un_opaque(a) || un_opaque(b) {
        return 0;
    }
    if op == P_STAR {
        if a == 0 {
            return b;
        }
        if b == 0 {
            return a;
        }
        return un_prod(a, b);
    }
    if op == P_SLASH || op == P_PCT {
        if b == 0 {
            return a;
        }
        if op == P_PCT && a == b {
            return a;
        }
        if op == P_SLASH && a != 0 {
            return un_quot(a, b);
        }
        return 0;
    }
    if op == P_SHL || op == P_SHR {
        return a;
    }
    return 0;
}

fn un_expr(min: u64) -> u64 {
    return un_expr_d(ASM_MAX_DEPTH, min);
}

// un_expr with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn un_expr_d(dep: u64, min: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    let s0 = tp;
    if s0 >= MAX_TOK {
        fail_at(1, 0);
    }
    let u = un_unary_d(dep - 1);
    // the left operand's one token, for un_mask's "M & x"
    let l0 = MAX_TOK;
    if tp == s0 + 1 {
        l0 = s0;
    }
    // A fresh session token (tl0c/session.tl) as an operand is dropped.
    let tm = ses_tmp;
    // Each operator takes a token, so the tokens bound the loop.
    let it = 0;
    while it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        let lv = gen_binop();
        if lv == 0 || lv < min {
            break;
        }
        let t = tp;
        if t >= MAX_TOK {
            fail_at(1, 0);
        }
        let op = tok_val[t];
        let line = tok_line[t];
        tp = t + 1;
        ses_barg(tm, line);
        tm = 0;
        let r0 = tp;
        let v = un_expr_d(dep - 1, lv + 1);
        ses_barg(ses_tmp, line);
        u = un_mask(op, u, v, l0, r0, tp, line);
        l0 = MAX_TOK;
    }
    ses_tmp = tm;
    if it >= MAX_TOK {
        fail_at(1, 0);
    }
    un_rname = 0;
    ses_zero = tp == s0 + 1 && tok_kind[s0] == TK_NUM && tok_val[s0] == 0;
    if tp == s0 + 1 && tok_kind[s0] == TK_IDENT {
        let n = tok_val[s0];
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        un_rname = n + 1;
    }
    return u;
}

fn un_unary() -> u64 {
    return un_unary_d(ASM_MAX_DEPTH);
}

// un_unary with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn un_unary_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    if eat_p(P_BANG) {
        un_unary_d(dep - 1);
        ses_barg(ses_tmp, ses_line(tp));
        ses_tmp = 0;
        return 0;
    }
    let u = 0;
    let b = SYM_CAP;
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    ses_tmp = 0;
    if tok_kind[t] == TK_NUM || tok_kind[t] == TK_STR {
        tp = t + 1;
    } else if eat_p(P_LP) {
        u = un_expr_d(dep - 1, 1);
        want_p(P_RP);
    } else {
        let n = p_ident();
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        if eat_p(P_LP) {
            u = un_call_d(dep - 1, n);
            ses_tmp = ses_lin(u);
            ses_tmpf = n;
        } else if un_isl[n] {
            u = un_lu[n];
            un_stale(n, tok_line[t]);
            ses_read(n, tok_line[t]);
        } else {
            u = un_gv[n];
            b = n;
        }
    }
    // Each suffix takes a token, so the tokens bound the loop.
    let it = 0;
    while it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        if un_tp(tp, P_LS) || un_tp(tp, P_DOT) {
            ses_barg(ses_tmp, tok_line[t]);
            ses_tmp = 0;
        }
        if eat_p(P_LS) {
            un_expr_d(dep - 1, 1);
            ses_barg(ses_tmp, tok_line[t]);
            ses_tmp = 0;
            want_p(P_RS);
            u = 0;
            if b != SYM_CAP {
                u = un_gve[b];
            }
            b = SYM_CAP;
        } else if eat_p(P_DOT) {
            p_ident();
            u = 0;
            b = SYM_CAP;
        } else {
            return u;
        }
    }
    fail_at(1, 0);
    return u;
}

// A call after "(": each argument against its parameter's unit.
fn un_call(n: u64) -> u64 {
    return un_call_d(ASM_MAX_DEPTH, n);
}

// un_call with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn un_call_d(dep: u64, n: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let t = tp;
    if t == 0 || t > MAX_TOK {
        fail_at(1, 0);
    }
    let line = tok_line[t - 1];
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    let user = un_isfn[n] != 0 && (n < S_EXIT || n > S_NW_LAST);
    // a record field's unit: load64's result, store64's value (un_fld)
    let fu = 0;
    let sf = 0;
    let fk = 0;
    if t >= 2 {
        fk = un_fork_at(t - 2);
    }
    // Each argument takes a token, so the tokens bound the loop.
    let k = 0;
    while k < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        let a0 = tp;
        let a = un_expr_d(dep - 1, 1);
        let a1 = tp;
        let ar = un_rname;
        let atm = ses_tmp;
        if user && k < fn_np[n] {
            let q = un_pb[n] + k;
            if q >= UN_PU {
                fail_at(1, 0);
            }
            let d = un_pu[q];
            if un_ispred(d) && a == 0 {
                // A plain argument for a predicate-sealed parameter: a
                // name its predicate was proved of (116). A checked site
                // like un_into's.
                let ns = un_sites;
                let nc = un_csites;
                if ns >= T0_U64_MAX || nc >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                un_sites = ns + 1;
                if un_inck {
                    un_csites = nc + 1;
                }
                let r = un_rname;
                if r > SYM_CAP {
                    fail_at(1, 0);
                }
                if r == 0 || un_ref[r - 1] != d {
                    un_fail(116, line);
                }
            } else {
                un_into(d, a, 112, line);
            }
            ses_arg(n, d, un_b(a), ar, atm, line);
            if un_sealed(d) && un_ispred(d) == 0 {
                let f = un_cfn;
                let r = un_rname;
                if d == 0 || d > SYM_CAP || f >= SYM_CAP || r > SYM_CAP {
                    fail_at(1, 0);
                }
                if un_mint[d - 1] != f + 1 && (r == 0 || un_chk[r - 1] == 0) {
                    un_fail(116, line);
                }
            }
        } else {
            ses_barg(atm, line);
            if k == 1 && (n == S_STORE64 || n == S_STORE8 || n == S_STORE32 || n == S_STORE64_NT) {
                gn_store(0, a, line);
            }
            if k == 0 && (n == S_LOAD64 || n == S_STORE64) {
                let f = un_fld_at(a0, a1);
                if n == S_LOAD64 {
                    fu = f;
                } else {
                    sf = f;
                }
            }
            if k == 1 && n == S_STORE64 && sf != 0 {
                un_into(sf, a, 110, line);
            }
        }
        k = k + 1;
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
    }
    if k >= MAX_TOK {
        fail_at(1, 0);
    }
    if fk {
        un_forked();
    }
    gn_call_ends(n);
    if user {
        return un_ret[n];
    }
    return fu;
}

// The unit of the record field an address from token a to b (exclusive)
// names: "E + K" or "K + E", K a const declared "field K: U;" (no local of
// that name); else 0.
@total fn un_fld_at(a: u64, b: u64) -> u64 {
    if b >= MAX_TOK || a >= MAX_TOK {
        return 0;
    }
    if b < a + 3 {
        return 0;
    }
    let k = b - 1;
    if un_tk(k) == TK_IDENT && un_tp(k - 1, P_PLUS) {
        let s = un_tv(k);
        if s < SYM_CAP && un_isl[s] == 0 && un_fld[s] != 0 {
            return un_fld[s];
        }
    }
    if un_tk(a) == TK_IDENT && un_tp(a + 1, P_PLUS) {
        let s = un_tv(a);
        if s < SYM_CAP && un_isl[s] == 0 && un_fld[s] != 0 {
            return un_fld[s];
        }
    }
    return 0;
}

// The field, narrowed and affine declarations name quantity units ("unit
// NAME;"), and a narrowed or affine unit's is not itself narrowed (114).
fn un_decls_ok() -> u64 {
    let y = 0;
    while y < n_sym && y < SYM_CAP fuel SYM_CAP {
        let f = un_fld[y];
        let w = un_wal[y];
        let x = un_aff[y];
        if w != 0 {
            x = w;
        }
        if f != 0 {
            x = f;
        }
        if x != 0 {
            if x > SYM_CAP {
                fail_at(1, 0);
            }
            let k = x - 1;
            let ok = un_kind[k] == 1 && un_mint[k] == 0 && un_fk[k] == 0 && (f != 0 || un_wal[k] == 0);
            if ok == 0 {
                let t = un_dtok[y];
                if t >= MAX_TOK {
                    fail_at(1, 0);
                }
                fail_at(114, tok_line[t]);
            }
        }
        y = y + 1;
    }
    return 0;
}

// Log symbol n's local state so the enclosing block's end restores it.
@total fn un_log(n: u64) -> u64 {
    if un_nlog == UN_LOG {
        t0_lim(21);
    }
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    ses_logged(un_nlog, n);
    un_ls[un_nlog] = n;
    un_lo[un_nlog] = un_lu[n];
    un_li[un_nlog] = un_isl[n];
    un_lc[un_nlog] = un_chk[n];
    un_lr[un_nlog] = un_ref[n];
    un_lg[un_nlog] = un_fg[n];
    un_lgg[un_nlog] = gn_lgen[n];
    un_lb[un_nlog] = 0;
    un_nlog = un_nlog + 1;
    return 0;
}

@total fn un_bind(n: u64, u: u64) -> u64 {
    un_log(n);
    if n >= SYM_CAP || un_nlog == 0 {
        fail_at(1, 0);
    }
    un_lb[un_nlog - 1] = 1;
    un_lu[n] = u;
    un_isl[n] = 1;
    un_chk[n] = 0;
    un_ref[n] = 0;
    un_fg[n] = un_nfork;
    gn_bind(n, u);
    return 0;
}

// Local n got a new value: fresh past the forks so far (118).
@total fn un_fresh(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if un_isl[n] == 0 {
        return 0;
    }
    if gn_ugen(un_lu[n]) != 0 {
        un_log(n);
        gn_bind(n, un_lu[n]);
    }
    if un_fg[n] == un_nfork {
        return 0;
    }
    un_log(n);
    un_fg[n] = un_nfork;
    return 0;
}

// A read of local n: 118 if it holds an until-fork value a fork made stale
// (the left side of "n = ..." is no read).
@total fn un_stale(n: u64, line: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    let u = un_lu[n];
    if ses_lhs != 0 || u == 0 || u > SYM_CAP {
        return 0;
    }
    gn_stale(n, u, line);
    if un_fk[u - 1] != 0 && un_fg[n] < un_nfork {
        un_fail(118, line);
    }
    return 0;
}

// One more fork on the path being checked.
@total fn un_forked() -> u64 {
    let k = un_nfork;
    if k >= MAX_TOK {
        fail_at(1, 0);
    }
    un_nfork = k + 1;
    return 0;
}

// Whether the call at t (its name) forks: syscall6(N, ...) with N 56, 57,
// 58 or 435, or a fork wrapper's.
@total fn un_fork_at(t: u64) -> u64 {
    if t >= MAX_TOK || t + 4 >= MAX_TOK || un_tk(t) != TK_IDENT || un_tp(t + 1, P_LP) == 0 {
        return 0;
    }
    let n = un_tv(t);
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if n != S_SYSCALL6 {
        return un_forker[n] != 0;
    }
    if un_tk(t + 2) != TK_NUM || un_tp(t + 3, P_COMMA) == 0 {
        return 0;
    }
    let v = un_tv(t + 2);
    return v == 56 || v == 57 || v == 58 || v == 435;
}

// Whether the loop whose condition starts at t has a fork in its body.
@total fn un_loop_forks(t: u64) -> u64 {
    let b = t;
    while b < MAX_TOK && un_tk(b) != TK_EOF && un_tp(b, P_LB) == 0 fuel MAX_TOK {
        b = b + 1;
    }
    if b >= MAX_TOK || un_tp(b, P_LB) == 0 {
        return 0;
    }
    let e = ses_body_end(b);
    let k = b;
    while k < e && k < MAX_TOK fuel MAX_TOK {
        if un_fork_at(k) {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// A loop at t (its condition): a name its body assigns is not checked at
// its condition or body's start (the next turn starts after the
// assignment), nor after the loop.
fn un_loop_kill(t: u64) -> u64 {
    let b = t;
    while b < MAX_TOK && un_tk(b) != TK_EOF && un_tp(b, P_LB) == 0 fuel MAX_TOK {
        b = b + 1;
    }
    if b >= MAX_TOK || un_tp(b, P_LB) == 0 {
        return 0;
    }
    let e = ses_body_end(b);
    let k = b + 1;
    while k < e && k < MAX_TOK fuel MAX_TOK {
        if un_tk(k) == TK_IDENT && un_tp(k + 1, P_EQ) && un_tp(k - 1, P_DOT) == 0 && (un_tk(k - 1) == TK_IDENT && un_tv(k - 1) == S_LET) == 0 {
            let n = un_tv(k);
            if n < SYM_CAP && un_isl[n] != 0 {
                if un_chk[n] != 0 {
                    un_set_chk(n, 0);
                }
                if un_ref[n] != 0 {
                    un_set_ref(n, 0);
                }
            }
        }
        k = k + 1;
    }
    return 0;
}

// Token t's value when it is a number or a declared const: un_kv, and 1;
// else 0.
var un_kv: u64;
@total fn un_kval(t: u64) -> u64 {
    if t >= MAX_TOK {
        return 0;
    }
    if un_tk(t) == TK_NUM {
        un_kv = un_tv(t);
        return 1;
    }
    let n = un_tv(t);
    if un_tk(t) != TK_IDENT || n >= SYM_CAP || n <= S_NW_LAST {
        return 0;
    }
    if un_isl[n] || cn_def[n] == 0 {
        return 0;
    }
    un_kv = cn_val[n];
    return 1;
}

// The bound global n declares (@range(N) or @capacity(N, ...)) + 1, the
// most it holds being N; else 0.
@total fn un_gbound(n: u64) -> u64 {
    if n >= SYM_CAP || n <= S_NW_LAST || un_isl[n] {
        return 0;
    }
    // a declared @range, not one tl0c inferred from an index (sf_cands)
    let r = 0;
    if sf_vinf[n] == 0 {
        r = sf_vrng[n];
    }
    let c = cy_n[n];
    if c != 0 && (r == 0 || c < r) {
        r = c;
    }
    return r;
}

// The turns a conjunct "i < y" (le: "i <= y") allows, y at token t: a
// declared global's N (un_kdecl 1), a number's or const's value, else
// T0_U64_MAX (unbounded); i <= y one more.
var un_kdecl: u64;
@total fn un_cbound(t: u64, le: u64) -> u64 {
    un_kdecl = 0;
    let n = T0_U64_MAX;
    let g = un_gbound(un_tv(t));
    if un_tk(t) == TK_IDENT && g != 0 {
        n = g - 1;
        un_kdecl = 1;
    } else if un_kval(t) {
        n = un_kv;
    } else {
        return n;
    }
    if le && n < T0_U64_MAX {
        n = n + 1;
    }
    return n;
}

// 119 at a loop whose condition starts at token c (above).
@total fn un_fuel_cover(c: u64, line: u64) -> u64 {
    // the fuel token, past the condition at paren depth 0
    let d = 0;
    let t = c;
    while t < MAX_TOK && un_tk(t) != TK_EOF fuel MAX_TOK {
        if d == 0 && un_tk(t) == TK_IDENT && un_tv(t) == S_FUEL {
            break;
        }
        if un_tp(t, P_LP) && d < MAX_TOK {
            d = d + 1;
        } else if un_tp(t, P_RP) && d > 0 {
            d = d - 1;
        }
        t = t + 1;
    }
    if t >= MAX_TOK || un_tk(t) != TK_IDENT || un_tv(t) != S_FUEL {
        return 0;
    }
    let fe = t;
    if un_kval(fe + 1) == 0 {
        return 0;
    }
    let f = un_kv;
    // each conjunct "x < y" or "x <= y" of three tokens, from a to b
    let most = T0_U64_MAX;
    let decl = 0;
    let a = c;
    let pd = 0;
    let b = c;
    while b <= fe && b < MAX_TOK fuel MAX_TOK {
        if b == fe || (pd == 0 && un_tp(b, P_ANDAND)) {
            if a < MAX_TOK && b == a + 3 && un_tk(a) == TK_IDENT && (un_tp(a + 1, P_LT) || un_tp(a + 1, P_LE)) {
                let n = un_cbound(a + 2, un_tp(a + 1, P_LE));
                if un_kdecl {
                    decl = 1;
                }
                if n < most {
                    most = n;
                }
            }
            // "i + K < y": K turns fewer
            if a < MAX_TOK && b == a + 5 && un_tk(a) == TK_IDENT && un_tp(a + 1, P_PLUS) && un_kval(a + 2) && (un_tp(a + 3, P_LT) || un_tp(a + 3, P_LE)) {
                let k = un_kv;
                let n = un_cbound(a + 4, un_tp(a + 3, P_LE));
                if un_kdecl {
                    decl = 1;
                }
                if n >= k {
                    n = n - k;
                } else {
                    n = 0;
                }
                if n < most {
                    most = n;
                }
            }
            a = b + 1;
        } else if un_tp(b, P_LP) && pd < MAX_TOK {
            pd = pd + 1;
        } else if un_tp(b, P_RP) && pd > 0 {
            pd = pd - 1;
        }
        b = b + 1;
    }
    if decl && f < most {
        un_fail(119, line);
    }
    return 0;
}

// Before the walk: the fork wrappers, functions whose body has
// "return syscall6(N, ...)" with N a fork's number.
@total fn un_forkers() -> u64 {
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let b = ses_body_of(i);
        if b < MAX_TOK {
            let e = ses_body_end(b);
            let k = b;
            while k < e && k < MAX_TOK fuel MAX_TOK {
                if un_tk(k) == TK_IDENT && un_tv(k) == S_RETURN && un_tk(k + 1) == TK_IDENT && un_tv(k + 1) == S_SYSCALL6 && un_fork_at(k + 1) {
                    un_forker[s] = 1;
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

fn un_set_chk(n: u64, c: u64) -> u64 {
    un_log(n);
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    un_chk[n] = c;
    return 0;
}

// Name n is proved a value of predicate-sealed type r - 1 (0: not).
fn un_set_ref(n: u64, r: u64) -> u64 {
    un_log(n);
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    un_ref[n] = r;
    return 0;
}

@total fn un_undo(m: u64) -> u64 {
    let k = 0;
    while k < UN_LOG && un_nlog > m fuel UN_LOG {
        k = k + 1;
        un_nlog = un_nlog - 1;
        let n = un_ls[un_nlog];
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        un_lu[n] = un_lo[un_nlog];
        un_isl[n] = un_li[un_nlog];
        // A binding's end restores what it hid. Any other entry restores
        // a checked fact only while the name is still checked: an
        // assignment inside the block (which clears it) holds past the
        // block's end, on every path that went through it.
        let bd = un_lb[un_nlog];
        if bd || un_chk[n] != 0 {
            un_chk[n] = un_lc[un_nlog];
        }
        if bd || un_ref[n] != 0 {
            un_ref[n] = un_lr[un_nlog];
        }
        un_fg[n] = un_lg[un_nlog];
        gn_lgen[n] = un_lgg[un_nlog];
        ses_undo(un_nlog, n);
    }
    return 0;
}

fn un_stmt() -> u64 {
    return un_stmt_d(ASM_MAX_DEPTH);
}

// un_stmt with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn un_stmt_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let line = tok_line[t];
    un_lastx = 0;
    if eat_kw(S_LET) {
        let n = p_ident();
        let has = 0;
        let d = 0;
        if eat_p(P_COLON) {
            has = 1;
            d = un_ty();
        }
        want_p(P_EQ);
        let u = un_expr(1);
        let r = un_rname;
        let tm = ses_tmp;
        want_p(P_SEMI);
        if has {
            un_ann(d);
            un_into(d, u, 110, line);
            u = d;
        }
        ses_let(n, un_b(u), r, tm, line);
        un_bind(n, u);
        ses_bind(n, un_b(u), line);
        // a start that cannot fail (tl0c/session.tl ses_one_ret) made a
        // checked token
        if tm && ses_always[ses_tmpf] {
            un_set_chk(n, 1);
        }
        return 0;
    }
    if eat_kw(S_IF) {
        // un_if_d leaves un_lastx set when both its branches leave.
        un_if_d(dep - 1);
        return 0;
    }
    if eat_kw(S_WHILE) {
        un_loop_kill(tp);
        un_fuel_cover(tp, line);
        if un_loop_forks(tp) {
            un_forked();
        }
        gn_loop_ends(tp);
        if un_expr(1) == UN_WEQ {
            un_fail(147, line);
        }
        ses_barg(ses_tmp, line);
        want_kw(S_FUEL);
        let f = tp;
        if f >= MAX_TOK {
            fail_at(1, 0);
        }
        tp = f + 1;
        ses_loop_begin();
        un_block_d(dep - 1);
        ses_loop_end(un_lastx, line);
        un_lastx = 0;
        return 0;
    }
    if eat_kw(S_RETURN) {
        let f = un_cfn;
        if f >= SYM_CAP {
            fail_at(1, 0);
        }
        if eat_p(P_SEMI) == 0 {
            // "return F(...);" with F a call that never returns
            if ses_noret_at(tp) {
                ses_exit_park(line);
            }
            let u = un_expr(1);
            let r = un_rname;
            let tm = ses_tmp;
            want_p(P_SEMI);
            un_into(un_ret[f], u, 113, line);
            ses_ret(r, tm, un_ret[f], line);
        } else {
            ses_ret(0, 0, un_ret[f], line);
        }
        un_lastx = 1;
        return 0;
    }
    if eat_kw(S_BREAK) || eat_kw(S_CONTINUE) {
        want_p(P_SEMI);
        ses_jump(line);
        un_lastx = 1;
        return 0;
    }
    // a call that never returns (exit, or a function whose body starts
    // with it) ends the path, as a return does
    let nr = ses_noret_at(tp);
    ses_at_assign();
    let l = un_expr(1);
    ses_lhs = 0;
    if eat_p(P_EQ) {
        let x = un_rname;
        if x > SYM_CAP {
            fail_at(1, 0);
        }
        let u = un_expr(1);
        let r = un_rname;
        let tm = ses_tmp;
        un_into(l, u, 110, line);
        // a generation's value into a global (tl0c/gens.tl, 155)
        let tg = tok_val[t];
        if tok_kind[t] == TK_IDENT && tg < SYM_CAP && un_isl[tg] == 0 && gv_def[tg] {
            gn_store(tg + 1, u, line);
        }
        ses_assign(x, un_b(l), r, tm, line);
        if x != 0 && un_chk[x - 1] != 0 {
            un_set_chk(x - 1, 0);
        }
        if x != 0 && un_ref[x - 1] != 0 {
            un_set_ref(x - 1, 0);
        }
        if x != 0 {
            un_fresh(x - 1);
        }
    } else {
        ses_expr_stmt(ses_tmp, line);
    }
    want_p(P_SEMI);
    if nr {
        ses_exit_park(line);
        ses_exit_live(line);
        ses_dead = 1;
        un_lastx = 1;
    }
    return 0;
}

fn un_block() -> u64 {
    return un_block_d(ASM_MAX_DEPTH);
}

// un_block with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn un_block_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    let m = un_nlog;
    let d0 = ses_dead;
    want_p(P_LB);
    let lx = 0;
    // Each statement takes a token, so the tokens bound the loop.
    let k = 0;
    while k < MAX_TOK && eat_p(P_RB) == 0 fuel MAX_TOK {
        k = k + 1;
        un_stmt_d(dep - 1);
        lx = un_lastx;
    }
    if k >= MAX_TOK {
        fail_at(1, 0);
    }
    if ses_dead {
        lx = 1;
    }
    ses_block_end(m, lx);
    ses_dead = d0;
    un_undo(m);
    un_lastx = lx;
    return 0;
}

@total fn un_isp(t: u64, p: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[t] == TK_P && tok_val[t] == p;
}

@total fn un_isnum(t: u64, v: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[t] == TK_NUM && tok_val[t] == v;
}

// The name at token c holds a sealed type whose valid value is K ("sealed
// NAME = f == K;"): K's token + 1, else 0.
@total fn un_okv_at(c: u64) -> u64 {
    let n = un_tv(c);
    if un_tk(c) != TK_IDENT || n >= SYM_CAP || un_isl[n] == 0 {
        return 0;
    }
    let u = un_lu[n];
    if u == 0 || u > SYM_CAP {
        return 0;
    }
    return un_okv[u - 1];
}

// Whether token k is the valid value of the name at token c's type (a
// number or a const of the same value).
@total fn un_okv_is(c: u64, k: u64) -> u64 {
    let w = un_okv_at(c);
    if w == 0 || un_kval(k) == 0 {
        return 0;
    }
    let v = un_kv;
    if un_kval(w - 1) == 0 {
        return 0;
    }
    return un_kv == v;
}

// "p(X)" at token c, p the predicate of a predicate-sealed type: 1 if it
// proves X in the then block ("p(X) {", "p(X) != 0 {", "p(X) == 1 {"),
// 2 after a then block that leaves ("p(X) == 0 {"), 3 for "p(X) == 0 ||"
// (the next guard at c + 7); X in un_pgx, its type + 1 in un_pgt; else 0.
var un_pgx: u64;
var un_pgt: u64;
@total fn un_pg(c: u64) -> u64 {
    if c >= MAX_TOK - 8 {
        return 0;
    }
    if un_tk(c) != TK_IDENT || un_tk(c + 2) != TK_IDENT || un_isp(c + 1, P_LP) == 0 || un_isp(c + 3, P_RP) == 0 {
        return 0;
    }
    let f = un_tv(c);
    if f >= SYM_CAP {
        return 0;
    }
    let t = un_predfn[f];
    if t == 0 {
        return 0;
    }
    un_pgt = t;
    un_pgx = un_tv(c + 2);
    let g = c + 4;
    if un_isp(g, P_LB) {
        return 1;
    }
    if un_isp(g + 2, P_LB) && ((un_isp(g, P_NE) && un_isnum(g + 1, 0)) || (un_isp(g, P_EQEQ) && un_isnum(g + 1, 1))) {
        return 1;
    }
    if un_isp(g, P_EQEQ) && un_isnum(g + 1, 0) {
        if un_isp(g + 2, P_LB) {
            return 2;
        }
        if un_isp(g + 2, P_OROR) {
            return 3;
        }
    }
    return 0;
}

// The disjuncts "X == 0" of the if's decision at token c that a top-level
// "||" or the decision's end bounds on both sides (X a name; c up to the
// "{" at paren depth 0): how many; with set, each X is marked checked (the
// decision was false, so X != 0).
fn un_orz(c: u64, set: u64) -> u64 {
    let n = 0;
    let d = 0;
    let s = c;
    let t = c;
    let k = 0;
    while k < MAX_TOK && t < MAX_TOK - 4 fuel MAX_TOK {
        k = k + 1;
        if d == 0 && t == s && un_tk(t) == TK_IDENT && un_okv_at(t) == 0 && un_isp(t + 1, P_EQEQ) && un_isnum(t + 2, 0) && (un_isp(t + 3, P_OROR) || un_isp(t + 3, P_LB)) {
            if n < MAX_TOK {
                n = n + 1;
            }
            if set {
                un_set_chk(tok_val[t], 1);
            }
        }
        if un_isp(t, P_LP) {
            if d < MAX_TOK {
                d = d + 1;
            }
        } else if un_isp(t, P_RP) {
            if d == 0 {
                return n;
            }
            d = d - 1;
        } else if d == 0 && un_isp(t, P_LB) {
            return n;
        } else if d == 0 && un_isp(t, P_OROR) {
            s = t + 1;
        }
        t = t + 1;
    }
    return n;
}

// After "if": a guard on a name X (116) is "X != 0", "X == 1" or "X"
// (X is checked in the then block) or "X == 0" (X is checked in its else,
// and after an if whose then block leaves); so is "p(X)" in place of X for a
// predicate p of a predicate-sealed type, which proves X one.
fn un_if() -> u64 {
    return un_if_d(ASM_MAX_DEPTH);
}

// un_if with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn un_if_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    let c = tp;
    let pos = 0;
    let neg = 0;
    let nego = 0;
    if c >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[c] == TK_IDENT {
        if un_isp(c + 1, P_LB) {
            pos = 1;
        } else if un_isp(c + 3, P_LB) && ((un_isp(c + 1, P_NE) && un_isnum(c + 2, 0)) || (un_isp(c + 1, P_EQEQ) && un_isnum(c + 2, 1))) {
            pos = 1;
        } else if un_isp(c + 3, P_LB) && un_isp(c + 1, P_EQEQ) && un_isnum(c + 2, 0) {
            neg = 1;
        }
    }
    // "... || X == 0 || ...": every such X is non-zero in the else and past
    // a then block that leaves (where the whole decision was false), but
    // the then block says nothing of it
    if neg == 0 && un_orz(c, 0) != 0 {
        nego = 1;
    }
    // A name of a sealed type whose valid value is K ("sealed NAME = f ==
    // K;"): "X == K" checks it in the then block, "X != K" in its else and
    // past a then block that leaves; a test against 0 says nothing of it.
    let vp = 0;
    let vn = 0;
    if tok_kind[c] == TK_IDENT && un_okv_at(c) {
        pos = 0;
        neg = 0;
        nego = 0;
        if un_isp(c + 3, P_LB) && un_okv_is(c, c + 2) {
            if un_isp(c + 1, P_EQEQ) {
                vp = 1;
            } else if un_isp(c + 1, P_NE) {
                vn = 1;
            }
        }
    }
    // "p(X)" guards (un_pg): one, or two joined by "||" that both leave
    let k = un_pg(c);
    let rn = un_pgx;
    let rt = un_pgt;
    let k2 = 0;
    let rn2 = 0;
    let rt2 = 0;
    if k == 3 {
        k2 = un_pg(c + 7);
        rn2 = un_pgx;
        rt2 = un_pgt;
        if k2 == 2 {
            k = 2;
        } else {
            k = 0;
            k2 = 0;
        }
    }
    let line = tok_line[c];
    // a narrowed equality as the whole decision (147); a narrowed
    // disequality's else and the code past its leaving then block run on
    // the equality (below)
    let cu = un_expr(1);
    if cu == UN_WEQ {
        un_fail(147, line);
    }
    ses_barg(ses_tmp, line);
    let m = un_nlog;
    // Session tokens (tl0c/session.tl): the branches' statuses joined; the
    // guarded name is known 0 in the then block of "X == 0" and past the
    // then block of "X != 0".
    // ("X == 1" says nothing on the else path.)
    let g = 0;
    let gv = tok_val[c];
    if (pos || neg) && (un_isp(c + 1, P_EQEQ) && un_isnum(c + 2, 1)) == 0 {
        if gv >= SYM_CAP {
            fail_at(1, 0);
        }
        g = gv + 1;
    }
    let sb = ses_if_begin(m);
    if neg {
        ses_null(g);
    }
    if pos || vp {
        un_set_chk(tok_val[c], 1);
    }
    if k == 1 {
        un_set_ref(rn, rt);
    }
    un_block_d(dep - 1);
    let lx = un_lastx;
    un_undo(m);
    ses_if_mid(sb, m);
    if cu == UN_WNE && (lx || tk_is_kw(S_ELSE)) {
        un_fail(147, line);
    }
    if pos {
        ses_null(g);
    }
    if (neg || nego || vn || k == 2) && lx && tk_is_kw(S_ELSE) == 0 {
        if neg || vn {
            un_set_chk(tok_val[c], 1);
        }
        if nego {
            un_orz(c, 1);
        }
        if k == 2 {
            un_set_ref(rn, rt);
        }
        if k2 == 2 {
            un_set_ref(rn2, rt2);
        }
        ses_if_end(sb, m, lx, 0, line);
        un_lastx = 0;
        return 0;
    }
    let ex = 0;
    if eat_kw(S_ELSE) {
        // The else of "X == 0": X is non-zero there, so checked, as in the
        // then block of "X != 0". Past the if only when the then block
        // leaves (the else is then the only path on).
        if neg || vn {
            un_set_chk(tok_val[c], 1);
        }
        if nego {
            un_orz(c, 1);
        }
        if eat_kw(S_IF) {
            un_if_d(dep - 1);
        } else {
            un_block_d(dep - 1);
        }
        ex = un_lastx;
        if (neg || nego || vn) && lx == 0 {
            un_undo(m);
        }
    }
    ses_if_end(sb, m, lx, ex, line);
    un_lastx = lx && ex;
    return 0;
}

fn un_func(i: u64) -> u64 {
    let s = fl_sym[i];
    un_cfn = s;
    un_inck = sf_is_checked(i);
    un_cf = un_file_of(fl_tok[i]);
    tp = fl_tok[i];
    un_nfork = 0;
    gn_fstart();
    ses_fstart();
    want_p(P_LP);
    let k = 0;
    while k < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        let p = p_ident();
        want_p(P_COLON);
        un_ty();
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let q = un_pb[s] + k;
        if q >= UN_PU {
            fail_at(1, 0);
        }
        un_bind(p, un_pu[q]);
        ses_bind(p, 0, 0);
        ses_param(p, un_pu[q], s);
        // A sealed parameter is checked on entry: every call passes a
        // name already ruled non-zero (116 at the call), so the callee
        // need not test it again.
        if un_sealed(un_pu[q]) {
            if p >= SYM_CAP {
                fail_at(1, 0);
            }
            un_chk[p] = 1;
        }
        k = k + 1;
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
    }
    if k >= MAX_TOK {
        fail_at(1, 0);
    }
    if eat_p(P_ARROW) {
        un_ty();
    }
    un_block();
    un_undo(0);
    return 0;
}

// The function being checked is a checked one (tl0c/checked.tl), and the
// sites counted in checked functions.
var un_inck: u64;
var un_csites: u64;

// A units error: through sf_viol in a checked function (tlc check0 lists it
// with the other checks' violations), else at once. Units are enforced in
// every function, checked, @trusted or @legacy alike.
@total fn un_fail(code: u64, line: u64) -> u64 {
    if un_inck {
        return sf_viol(code, line);
    }
    return fail_at(code, line);
}

// From sf_passes (tl0c/checked.tl), after the attribute checks: every
// function's units, in every program (119 needs no unit declared).
fn un_check() -> u64 {
    un_sigs();
    un_decls_ok();
    un_forkers();
    ses_noret_all();
    ses_park_all();
    ses_sigs();
    let i = 0;
    while i < n_fl fuel MAX_FN {
        un_func(i);
        i = i + 1;
    }
    return 0;
}

// tlc check0's line for units: "units: D types (S sealed), A annotations,
// C checked sites" (nothing for a program that declares none).
@total fn un_report() -> u64 {
    if un_any == 0 {
        return 0;
    }
    put('u');
    put('n');
    put('i');
    put('t');
    put('s');
    put(':');
    put(' ');
    put_num(un_ndecl);
    un_say(un_text2, 0);
    put_num(un_nseal);
    un_say(un_text2, 1);
    put_num(un_nann);
    un_say(un_text2, 2);
    put_num(un_sites);
    un_say(un_text2, 3);
    put_num(un_csites);
    un_say(un_text2, 4);
    put(10);
    flush();
    return 0;
}

// Piece k of a "|"-separated text.
@total fn un_say(t: u64, k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 80 fuel 80 {
        if load8(t + i) == '|' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 80 && load8(t + i) != '|' fuel 80 {
        put(load8(t + i));
        i = i + 1;
    }
    return 0;
}

// ---- tlc meter0: the domain-name rule (148) ----
//
// In node/, exec/, store/, xe/, consensus/ and net/ (scripts/meter.sh picks
// the files by path; tl0c reads programs without their files' names), a
// global, a parameter or a function's result whose name says it holds a
// domain quantity has a unit (any type but u64: a unit, a sealed type, a
// session state, a refinement), or a counted escape with its reason, else
// it is error 148. The names, split into words at "_":
//
//     gas, nonce, root, hash, time,    anywhere in the name
//     chainid, chain_id
//     height, number, bn, epoch, view  a whole word
//     ts, ms, off, len                 the last word
//
// A result counts when its function's last word is one of gas, nonce,
// chainid, height, number, bn, epoch, view, time, ts, ms, off or len (a
// function named for a hash or a root writes it through a pointer and
// returns a status). Only u64 values are quantities: a u8 buffer is
// bytes. The escapes: 'unitless "why";' (the whole file), 'unitless NAME
// "why";' (a global, or every parameter and the result of the function
// NAME) and 'unitless F.P "why";' (one parameter). meter0 prints
// "U <typed> <escaped> <untyped>" and, per declaration without either,
// "V <line> <name>" (F.P for a parameter, F() for a result).
var un_pat: [u8; 72] = "gasnonceroothashchainidheightnumberbnepochviewtimetsmsofflenchain_id";
var un_esc: [u8; SYM_CAP];
const UN_EP = 65536;
var un_escf: [u64; UN_EP];
var un_escp: [u64; UN_EP];
@capacity(UN_EP, fatal) var un_nesc: u64;
var un_mod: u64;
var un_mty: u64;
var un_mes: u64;
var un_mun: u64;

// Byte i of symbol s's name (0 past it).
@total fn un_nb(s: u64, i: u64) -> u64 {
    if s >= SYM_CAP || i >= sym_len[s] {
        return 0;
    }
    let p = sym_start[s] + i;
    if p >= POOL_CAP {
        return 0;
    }
    return sym_pool[p];
}

// Whether un_pat[o..o + n] is at byte i of symbol s's name.
@total fn un_pat_at(s: u64, i: u64, o: u64, n: u64) -> u64 {
    let k = 0;
    while k < n && k < 16 fuel 16 {
        let q = o + k;
        if q >= 72 || i >= POOL_CAP {
            return 0;
        }
        if un_nb(s, i + k) != un_pat[q] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Whether symbol s's name holds un_pat[o..o + n]: anywhere (w 0), as a
// whole word (w 1) or as its last word (w 2).
@total fn un_has(s: u64, o: u64, n: u64, w: u64) -> u64 {
    if s >= SYM_CAP {
        return 0;
    }
    let l = sym_len[s];
    if l < n || l > 4096 {
        return 0;
    }
    let i = 0;
    while i + n <= l && i < 4096 fuel 4096 {
        let st = i == 0 || un_nb(s, i - 1) == '_';
        let en = i + n == l || un_nb(s, i + n) == '_';
        let ok = w == 0 || (w == 1 && st && en) || (w == 2 && st && i + n == l);
        if ok && un_pat_at(s, i, o, n) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether symbol s names a domain quantity: as a global or parameter (r
// 0), or as a function whose result is one (r 1).
@total fn un_dom(s: u64, r: u64) -> u64 {
    let w = 0;
    if r {
        w = 2;
    }
    if un_has(s, 0, 3, w) || un_has(s, 3, 5, w) || un_has(s, 16, 7, w) || un_has(s, 60, 8, w) || un_has(s, 46, 4, w) {
        return 1;
    }
    if r == 0 && (un_has(s, 8, 4, 0) || un_has(s, 12, 4, 0)) {
        return 1;
    }
    let ww = 1;
    if r {
        ww = 2;
    }
    if un_has(s, 23, 6, ww) || un_has(s, 29, 6, ww) || un_has(s, 35, 2, ww) || un_has(s, 37, 5, ww) || un_has(s, 42, 4, ww) {
        return 1;
    }
    return un_has(s, 50, 2, 2) || un_has(s, 52, 2, 2) || un_has(s, 54, 3, 2) || un_has(s, 57, 3, 2);
}

// Whether the declaration (function f's parameter p, or global or result
// f with p SYM_CAP) is escaped.
@total fn un_escaped(f: u64, p: u64) -> u64 {
    if un_mod != 0 {
        return 1;
    }
    if f < SYM_CAP && un_esc[f] != 0 {
        return 1;
    }
    let k = 0;
    while k < un_nesc fuel UN_EP {
        if un_escf[k] == f && un_escp[k] == p {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// One declaration of a domain name: its type at token ty (the elements'
// type for an array), named f (and p for a parameter, else SYM_CAP; r for
// a result) at line.
@total fn un_mdecl(f: u64, p: u64, r: u64, ty: u64, line: u64) -> u64 {
    let n = f;
    if p < SYM_CAP {
        n = p;
    }
    if un_tk(ty) != TK_IDENT || un_dom(n, r) == 0 {
        return 0;
    }
    let v = un_tv(ty);
    if v == S_U8 {
        return 0;
    }
    if v != S_U64 {
        un_mty = wadd(un_mty, 1);
        return 0;
    }
    if un_escaped(f, p) {
        un_mes = wadd(un_mes, 1);
        return 0;
    }
    un_mun = wadd(un_mun, 1);
    put('V');
    put(' ');
    put_num(line);
    put(' ');
    mt_sym_put(f);
    if p < SYM_CAP {
        put('.');
        mt_sym_put(p);
    }
    if r {
        put('(');
        put(')');
    }
    put(10);
    return 0;
}

// From tl0c_meter0 (tl0c/checked.tl), on the file's tokens: the rule's
// lines (above).
fn un_meter0() -> u64 {
    let y = S_NW_LAST + 1;
    while y < n_sym && y < SYM_CAP fuel SYM_CAP {
        if un_word(y, 24, 8) {
            un_wless = y + 1;
        }
        y = y + 1;
    }
    // the escapes
    let t = 0;
    let d = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if un_tp(t, P_LB) && d < MAX_TOK {
            d = d + 1;
        } else if un_tp(t, P_RB) && d > 0 {
            d = d - 1;
        } else if d == 0 && un_isword(t, un_wless) {
            let len = un_item_at(t);
            let a = un_tv(t + 1);
            if len == 3 {
                un_mod = 1;
            } else if len == 4 && a < SYM_CAP {
                un_esc[a] = 1;
            } else if len == 6 {
                let k = un_nesc;
                if k >= UN_EP {
                    t0_lim(22);
                }
                un_escf[k] = a;
                un_escp[k] = un_tv(t + 3);
                un_nesc = k + 1;
            }
        }
        t = t + 1;
    }
    // the declarations
    t = 0;
    d = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if un_tp(t, P_LB) && d < MAX_TOK {
            d = d + 1;
        } else if un_tp(t, P_RB) && d > 0 {
            d = d - 1;
        } else if d == 0 && un_tk(t) == TK_IDENT && un_tv(t) == S_VAR && un_tk(t + 1) == TK_IDENT && un_tp(t + 2, P_COLON) {
            let ty = t + 3;
            if un_tp(ty, P_LS) {
                ty = t + 4;
            }
            un_mdecl(un_tv(t + 1), SYM_CAP, 0, ty, tok_line[t]);
        } else if d == 0 && un_tk(t) == TK_IDENT && un_tv(t) == S_FN && un_tk(t + 1) == TK_IDENT && un_tp(t + 2, P_LP) {
            let f = un_tv(t + 1);
            let line = tok_line[t];
            let q = t + 3;
            let pk = 0;
            while pk < MAX_TOK && q < MAX_TOK && un_tk(q) == TK_IDENT && un_tp(q + 1, P_COLON) fuel MAX_TOK {
                pk = pk + 1;
                un_mdecl(f, un_tv(q), 0, q + 2, line);
                q = q + 3;
                if un_tp(q, P_COMMA) {
                    q = q + 1;
                }
            }
            if q < MAX_TOK && un_tp(q, P_RP) && un_tp(q + 1, P_ARROW) {
                un_mdecl(f, SYM_CAP, 1, q + 2, line);
            }
        }
        t = t + 1;
    }
    put('U');
    put(' ');
    put_num(un_mty);
    put(' ');
    put_num(un_mes);
    put(' ');
    put_num(un_mun);
    put(10);
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
