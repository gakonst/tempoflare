// tl0c session types: protocols as typestate, checked at compile time with
// no effect on the code (docs/TYPESTATE.md). A top-level item declares a
// protocol's states and the functions that move between them:
//
//     session Tx {
//         -> Pending by tx_open;              a start: tx_open makes a Pending
//         Pending -> Validated by tx_validate;
//         Validated -> Executed by tx_exec;
//         Executed -> by tx_commit;           an end: tx_commit takes the last
//         Validated: tx_gas, tx_sender;       uses: they read a Validated
//     }
//
// Each state is a type (a u64 to the code generator, as a unit is), whose
// value is a token: a handle or a flag whose 0 means a transition failed.
// A state with a transition out is linear: a token of it is consumed
// exactly once, by a transition or by returning it, on every path. A state
// with none (a final state) is a plain sealed value. The rules, with the
// error code (tl0c/units.tl's 110-116 hold too: a Validated goes only where
// a Validated is expected):
//
//     120  a malformed session: a line that is neither "[A] -> [B] by f;"
//          nor "A: f, g;", a transition with neither side, or a name after
//          "by" or ":" that is no function
//     121  a token made outside its transitions: a plain u64 becomes state
//          B only inside a function declared "-> B by f" (the literal 0, a
//          token that holds nothing, may be any state anywhere)
//     122  an operation the protocol does not declare: a function taking a
//          state A that is neither a transition from A nor a use of A, a
//          transition whose
//          signature does not match its line, a global of a state type, or
//          a linear token passed, returned or stored as a plain u64 (or
//          other than by its name; a use may return its own token's
//          value, a read like f + 0)
//     123  a token used after a transition consumed it (or after it was
//          moved into another local or returned)
//     124  a token dropped: a live token at a return, break, continue or
//          the end of its block (or at a call that never returns, for a
//          session with an "outlives;" line), a transition's result left unbound (an
//          expression statement, an operand, a use's argument), or a live
//          token overwritten or shadowed
//     125  a token consumed on some paths only: the branches of an if
//          disagree, or a loop body consumes a token from outside it on a
//          path that does not return
//     126  a use consumes its state: a function declared "A: f" passes its
//          A parameter to a transition, returns it, or overwrites it
//     127  a token passed to a transition or a use before it is checked
//          non-zero: a step that failed (returned 0) cannot be advanced,
//          so the result of each step is checked ("if X == 0 { return
//          ...; }", inside "if X != 0 { ... }" or in the else of
//          "if X == 0 { ... } else { ... }") before the next; a
//          function's own token parameters were checked by its caller,
//          and a token a start that cannot fail made (its body's one
//          return is its last statement, a non-zero literal) is checked
//
// Parking: "parks T;" (T a global u64 array) holds the session's tokens
// between steps and "drain D;" names the function that empties T before
// the process exits ("outlives;" needs both, and D never returns: 120).
// Without "outlives;" the tokens end with the process: no drain (a drain,
// "callers;" or "callees;" line is 120) and no exit check, only 122 for a
// store into T outside the transitions (node/rpc_ws.tl's WsSub).
// Only the session's transitions store into T (122; a token stored there
// is parked: moved); a call that never returns in a function reaching T
// (naming T, or, with "callers;", naming a function that reaches it:
// ses_touch_up) is
// 124 unless it calls D, and D's own is 124 unless D takes out every slot
// first (ses_drains: "I = 0; while I < N ..." over T's length calling an
// unpark, a start of the session whose body names T, on I). With
// "callers;", a function that ends every token it parked before each
// return (always-ends, ses_aend: an emptier with the drain's loop, or one
// whose returns an emptier's call dominates past every call that parks)
// does not make its callers reach T; with "callees;" too, the functions of
// T's file called while tokens may be parked reach T (ses_touch_down).
//
// A token known to be 0 (in "if X == 0 { ... }", or on the path past
// "if X != 0 { ... }" or "if X { ... }") holds nothing and may be dropped:
// a failed transition returns 0. Arithmetic on a token is plain (a handle
// plus an offset is an address), and reading it does not consume it.

// Transitions: function symbol, source and target (state symbol + 1; 0 for
// a start's source or an end's target) and the declaration's line.
const SES_E = 4096;
var ses_ef: [u64; SES_E];
var ses_ea: [u64; SES_E];
var ses_eb: [u64; SES_E];
var ses_el: [u64; SES_E];
@capacity(SES_E, fatal) var ses_ne: u64;
// Uses: function symbol, state symbol + 1, line.
var ses_uf: [u64; SES_E];
var ses_us: [u64; SES_E];
var ses_ul: [u64; SES_E];
@capacity(SES_E, fatal) var ses_nu: u64;
// Symbols of the words "session" and "by", + 1 (0: never spelled).
var ses_wsess: u64;
var ses_wby: u64;
// "outlives": a session line "outlives;" marks a protocol whose token stands
// for something the process's exit does not end (a child process): a call
// that never returns with such a token live drops it (124). ses_sout per
// session.
var ses_wout: u64;
var ses_sout: [u8; SYM_CAP];
var ses_text: [u8; 48] = "sessionbyoutlivesparksdraincallerscallees";
// Parking (docs/TYPESTATE.md): "parks T;" names the global array T that
// holds the session's tokens between its transitions (a child process's
// slot in a job table), and "drain D;" the function that empties it before
// the process exits. Per session: T's and D's symbols + 1, the drain line's
// line, and whether D's body empties T (ses_park_all). Per global symbol:
// the session + 1 whose table it is. Per function symbol: the session + 1
// whose table its body names (it runs while tokens may be parked there).
var ses_wpark: u64;
var ses_wdrain: u64;
// "callers;": the table's callers exit through the drain too (ses_touch_up).
var ses_wcall: u64;
var ses_scall: [u8; SYM_CAP];
// "callees;" (with "callers;"): the functions of the table's own file that a
// function running while tokens are parked names run while they are parked
// too (ses_touch_down). Per session: the table's file + 1.
var ses_wcallee: u64;
var ses_scallee: [u8; SYM_CAP];
var ses_pfile: [u64; SYM_CAP];
// Per function symbol: its body names a park table (ses_base); it empties
// that table, by the drain's loop, before any of its returns (ses_empt); it
// runs while tokens may be parked and may return with tokens parked, so its
// callers run while they are parked (ses_leak: not always-ends, ses_aend);
// its file + 1 (ses_ffile).
var ses_base: [u8; SYM_CAP];
var ses_empt: [u8; SYM_CAP];
var ses_leak: [u64; SYM_CAP];
var ses_ffile: [u64; SYM_CAP];
// Per function symbol: it may start while tokens are parked (it names the
// table, empties it, or ses_touch_down reached it), so all of its body runs
// while they may be; a function marked only for naming one that parks
// (ses_touch_up) runs while they are parked only past such a call.
var ses_epark: [u8; SYM_CAP];
// Per function symbol: ses_touch_down alone marked it (its exits are
// checked when they are exit itself or a function of the table's file).
var ses_down: [u8; SYM_CAP];
// ses_drains: the while token of the loop it found.
var ses_dpos: u64;
var ses_park: [u64; SYM_CAP];
var ses_drain: [u64; SYM_CAP];
var ses_dline: [u64; SYM_CAP];
var ses_dok: [u8; SYM_CAP];
var ses_ptab: [u64; SYM_CAP];
var ses_touch: [u64; SYM_CAP];
// The callee of the last call ses_noret_at found never returns.
var ses_nrf: u64;
// Per state symbol: its session + 1, and 1 when a transition leaves it.
var ses_sid: [u64; SYM_CAP];
var ses_out: [u8; SYM_CAP];
var ses_nsess: u64;
// Per session name symbol: its session + 1 (a session may be declared in
// pieces: a later "session NAME { ... }" adds to the first, so a file adds
// the steps it defines, and a program without that file keeps the rest).
var ses_sname: [u64; SYM_CAP];
var ses_nstate: u64;
// Per local of the function being checked, a token's status: 0 not a
// linear token, 1 live, 2 consumed, 3 known 0, 4 a transition's own
// parameter (it may consume it, once), 5 a use's parameter (borrowed).
const SES_LIVE = 1;
const SES_GONE = 2;
const SES_NULL = 3;
const SES_OWN = 4;
const SES_BORROW = 5;
var ses_ls: [u8; SYM_CAP];
// The undo log's (tl0c/units.tl un_log) status before each entry, whether
// the entry binds its name (a let or a parameter) and the bind's line.
var ses_lo: [u8; UN_LOG];
var ses_lk: [u8; UN_LOG];
var ses_ln: [u64; UN_LOG];
// The function has a token (else the branch and loop snapshots are
// skipped: a function with no token costs nothing).
var ses_fany: u64;
// Snapshots of the statuses of the names in scope, at an if or a loop.
const SES_SNAP = 1048576;
const SES_NONE = 18446744073709551615;
var ses_snap: [u8; SES_SNAP];
var ses_nsnap: u64;
// The loops around the statement: the log length at each body's start and
// its snapshot's base (SES_NONE when none was taken).
const SES_LD = 4096;
var ses_lm: [u64; SES_LD];
var ses_lb: [u64; SES_LD];
var ses_ld: u64;
// The last expression is a fresh linear token (a transition's result).
var ses_tmp: u64;
// The last expression is the literal 0: a token that holds nothing, which
// any function may make (a failed step returns it).
var ses_zero: u64;
// Per function symbol: it never returns (its body starts with exit), it
// cannot fail (its one return, its last statement, gives a non-zero
// literal).
var ses_noret: [u8; SYM_CAP];
var ses_always: [u8; SYM_CAP];
// Per function symbol: G + 1 when its only call that never returns is
// its last statement, "return G(...);" (its only return): a call to it is
// a call to G for a park table's drain (the follower's ys_exit drains its
// Y workers and ends in px_exit, the parallel workers' drain).
var ses_tail: [u64; SYM_CAP];
// The function whose call made the fresh token ses_tmp.
var ses_tmpf: u64;
// The path ended at such a call: what follows in its block is not reached.
var ses_dead: u64;
// The next name read is an assignment's target, not a read.
var ses_lhs: u64;
var ses_ntok: u64;
var ses_text2: [u8; 80] = " sessions, | states, | transitions, | uses, | tokens followed|";

// Whether symbol y spells ses_text[off .. off + n].
@total fn ses_word(y: u64, off: u64, n: u64) -> u64 {
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    if sym_len[y] != n || n > 16 || off + n > 48 {
        return 0;
    }
    let b = sym_start[y];
    let k = 0;
    while k < n fuel 16 {
        let p = b + k;
        let q = off + k;
        if p >= POOL_CAP || q >= 48 {
            fail_at(1, 0);
        }
        if sym_pool[p] != ses_text[q] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// tl0c/units.tl un_scan: the words' symbols.
@total fn ses_words() -> u64 {
    let y = S_NW_LAST + 1;
    while y < n_sym && y < SYM_CAP fuel SYM_CAP {
        if ses_word(y, 0, 7) {
            ses_wsess = y + 1;
        } else if ses_word(y, 7, 2) {
            ses_wby = y + 1;
        } else if ses_word(y, 9, 8) {
            ses_wout = y + 1;
        } else if ses_word(y, 17, 5) {
            ses_wpark = y + 1;
        } else if ses_word(y, 22, 5) {
            ses_wdrain = y + 1;
        } else if ses_word(y, 27, 7) {
            ses_wcall = y + 1;
        } else if ses_word(y, 34, 7) {
            ses_wcallee = y + 1;
        }
        y = y + 1;
    }
    return 0;
}

// The length in tokens of the item at t if it is "session NAME { ... }"
// at the top level, else 0.
@total fn ses_item_at(t: u64) -> u64 {
    if ses_wsess == 0 || t >= MAX_TOK {
        return 0;
    }
    if un_tk(t) != TK_IDENT || un_tv(t) != ses_wsess - 1 || un_tk(t + 1) != TK_IDENT || un_tp(t + 2, P_LB) == 0 {
        return 0;
    }
    let e = t + 3;
    while e < MAX_TOK && un_tk(e) != TK_EOF fuel MAX_TOK {
        if un_tp(e, P_RB) {
            if e < t {
                fail_at(1, 0);
            }
            return e - t + 1;
        }
        if un_tp(e, P_LB) {
            return 0;
        }
        e = e + 1;
    }
    return 0;
}

// State n of session sid (declared twice, or a name taken: 114).
@total fn ses_state(n: u64, sid: u64, line: u64) -> u64 {
    if n >= SYM_CAP || sid >= SYM_CAP {
        fail_at(1, 0);
    }
    if n <= S_NW_LAST || (ses_wby != 0 && n == ses_wby - 1) || (ses_wout != 0 && n == ses_wout - 1) || (ses_wpark != 0 && n == ses_wpark - 1) || (ses_wdrain != 0 && n == ses_wdrain - 1) || (ses_wcall != 0 && n == ses_wcall - 1) || (ses_wcallee != 0 && n == ses_wcallee - 1) {
        fail_at(114, line);
    }
    if un_kind[n] == 0 {
        un_kind[n] = 3;
        ses_sid[n] = sid + 1;
        let c = ses_nstate;
        if c >= SYM_CAP {
            fail_at(1, 0);
        }
        ses_nstate = c + 1;
        return 0;
    }
    if un_kind[n] != 3 || ses_sid[n] != sid + 1 {
        fail_at(114, line);
    }
    return 0;
}

@total fn ses_line(t: u64) -> u64 {
    if t >= MAX_TOK {
        return 0;
    }
    return tok_line[t];
}

// From un_scan: the session item at t, len tokens long (ses_item_at).
@total fn ses_decl(t: u64, len: u64) -> u64 {
    if t >= MAX_TOK || len >= MAX_TOK || len < 4 {
        fail_at(1, 0);
    }
    let nm = un_tv(t + 1);
    if nm >= SYM_CAP {
        fail_at(1, 0);
    }
    let sid = ses_nsess;
    let known = ses_sname[nm];
    if known != 0 {
        sid = known - 1;
    } else {
        if sid >= SYM_CAP {
            fail_at(1, 0);
        }
        ses_nsess = sid + 1;
        ses_sname[nm] = sid + 1;
    }
    if sid >= SYM_CAP {
        fail_at(1, 0);
    }
    un_any = 1;
    let end = t + len - 1;
    let i = t + 3;
    // Each line takes at least two tokens, so the tokens bound the loop.
    let it = 0;
    while i < end && it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        let line = ses_line(i);
        if ses_wout != 0 && un_tk(i) == TK_IDENT && un_tv(i) == ses_wout - 1 && un_tp(i + 1, P_SEMI) {
            ses_sout[sid] = 1;
            i = i + 2;
        } else if ses_wcall != 0 && un_tk(i) == TK_IDENT && un_tv(i) == ses_wcall - 1 && un_tp(i + 1, P_SEMI) {
            ses_scall[sid] = 1;
            i = i + 2;
        } else if ses_wcallee != 0 && un_tk(i) == TK_IDENT && un_tv(i) == ses_wcallee - 1 && un_tp(i + 1, P_SEMI) {
            ses_scallee[sid] = 1;
            i = i + 2;
        } else if ses_wpark != 0 && un_tk(i) == TK_IDENT && un_tv(i) == ses_wpark - 1 && un_tk(i + 1) == TK_IDENT && un_tp(i + 2, P_SEMI) {
            let g = un_tv(i + 1);
            if g >= SYM_CAP || ses_park[sid] != 0 || ses_ptab[g] != 0 {
                fail_at(120, line);
            }
            ses_park[sid] = g + 1;
            ses_ptab[g] = sid + 1;
            i = i + 3;
        } else if ses_wdrain != 0 && un_tk(i) == TK_IDENT && un_tv(i) == ses_wdrain - 1 && un_tk(i + 1) == TK_IDENT && un_tp(i + 2, P_SEMI) {
            let d = un_tv(i + 1);
            if d >= SYM_CAP || ses_drain[sid] != 0 {
                fail_at(120, line);
            }
            ses_drain[sid] = d + 1;
            ses_dline[sid] = line;
            i = i + 3;
        } else if un_tk(i) == TK_IDENT && un_tp(i + 1, P_COLON) {
            let a = un_tv(i);
            if a >= SYM_CAP {
                fail_at(1, 0);
            }
            ses_state(a, sid, line);
            i = i + 2;
            let k = 0;
            while k < MAX_TOK fuel MAX_TOK {
                k = k + 1;
                if un_tk(i) != TK_IDENT || i >= end {
                    fail_at(120, line);
                }
                if i >= MAX_TOK {
                    fail_at(1, 0);
                }
                let n = ses_nu;
                if n >= SES_E {
                    t0_lim(22);
                }
                ses_uf[n] = un_tv(i);
                ses_us[n] = a + 1;
                ses_ul[n] = line;
                ses_nu = n + 1;
                i = i + 1;
                if un_tp(i, P_SEMI) {
                    i = i + 1;
                    break;
                }
                if un_tp(i, P_COMMA) == 0 {
                    fail_at(120, line);
                }
                i = i + 1;
            }
        } else {
            let a = 0;
            if i >= end {
                fail_at(1, 0);
            }
            if un_tk(i) == TK_IDENT && un_tp(i + 1, P_ARROW) {
                let s = un_tv(i);
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                ses_state(s, sid, line);
                a = s + 1;
                i = i + 1;
            }
            if un_tp(i, P_ARROW) == 0 || i >= end {
                fail_at(120, line);
            }
            i = i + 1;
            let b = 0;
            if un_tk(i) == TK_IDENT && (ses_wby == 0 || un_tv(i) != ses_wby - 1) {
                let s = un_tv(i);
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                ses_state(s, sid, line);
                b = s + 1;
                i = i + 1;
            }
            if i >= end {
                fail_at(120, line);
            }
            if ses_wby == 0 || un_tk(i) != TK_IDENT || un_tv(i) != ses_wby - 1 || un_tk(i + 1) != TK_IDENT || un_tp(i + 2, P_SEMI) == 0 || (a == 0 && b == 0) {
                fail_at(120, line);
            }
            if a != 0 {
                if a > SYM_CAP {
                    fail_at(1, 0);
                }
                ses_out[a - 1] = 1;
            }
            let n = ses_ne;
            if n >= SES_E {
                t0_lim(22);
            }
            ses_ef[n] = un_tv(i + 1);
            ses_ea[n] = a;
            ses_eb[n] = b;
            ses_el[n] = line;
            ses_ne = n + 1;
            i = i + 3;
        }
    }
    return 0;
}

// Whether unit u (a symbol + 1) is a state, and a linear one.
@total fn ses_st(u: u64) -> u64 {
    if u > SYM_CAP {
        fail_at(1, 0);
    }
    return u != 0 && un_kind[u - 1] == 3;
}

@total fn ses_lin(u: u64) -> u64 {
    if ses_st(u) == 0 || u == 0 || u > SYM_CAP {
        return 0;
    }
    return ses_out[u - 1] != 0;
}

// Whether f is a transition from state a (a symbol + 1), one to b, a use
// of a.
@total fn ses_consumes(f: u64, a: u64) -> u64 {
    let k = 0;
    while k < ses_ne && k < SES_E fuel SES_E {
        if ses_ef[k] == f && ses_ea[k] == a && a != 0 {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

@total fn ses_makes(f: u64, b: u64) -> u64 {
    let k = 0;
    while k < ses_ne && k < SES_E fuel SES_E {
        if ses_ef[k] == f && ses_eb[k] == b && b != 0 {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// Whether f is a transition from state a to state b (a token of a it
// owns becomes its b).
@total fn ses_turns(f: u64, a: u64, b: u64) -> u64 {
    let k = 0;
    while k < ses_ne && k < SES_E fuel SES_E {
        if ses_ef[k] == f && ses_ea[k] == a && ses_eb[k] == b && a != 0 && b != 0 {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

@total fn ses_uses(f: u64, a: u64) -> u64 {
    let k = 0;
    while k < ses_nu && k < SES_E fuel SES_E {
        if ses_uf[k] == f && ses_us[k] == a {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// From un_sigs, a global var's units (scalar g, element e): no state.
@total fn ses_gvar(g: u64, e: u64, line: u64) -> u64 {
    if ses_st(g) || ses_st(e) {
        un_fail(122, line);
    }
    return 0;
}

// Whether function s has a parameter of unit a.
@total fn ses_hasp(s: u64, a: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let np = fn_np[s];
    let k = 0;
    while k < np && k < MAX_TOK fuel MAX_TOK {
        let q = un_pb[s] + k;
        if q >= UN_PU {
            fail_at(1, 0);
        }
        if un_pu[q] == a {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// From un_check after un_sigs: each declaration names functions, and each
// function's signature matches its declarations (120, 122).
@total fn ses_sigs() -> u64 {
    if ses_nsess == 0 {
        return 0;
    }
    let k = 0;
    while k < ses_ne && k < SES_E fuel SES_E {
        let f = ses_ef[k];
        if f >= SYM_CAP {
            fail_at(1, 0);
        }
        if un_isfn[f] == 0 {
            fail_at(120, ses_el[k]);
        }
        k = k + 1;
    }
    k = 0;
    while k < ses_nu && k < SES_E fuel SES_E {
        let f = ses_uf[k];
        if f >= SYM_CAP {
            fail_at(1, 0);
        }
        if un_isfn[f] == 0 {
            fail_at(120, ses_ul[k]);
        }
        k = k + 1;
    }
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        ses_sig(i);
        i = i + 1;
    }
    return 0;
}

@total fn ses_sig(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    let t = fl_tok[i];
    if s >= SYM_CAP || t >= MAX_TOK {
        fail_at(1, 0);
    }
    un_inck = sf_is_checked(i);
    let line = tok_line[t];
    let np = fn_np[s];
    let k = 0;
    while k < np && k < MAX_TOK fuel MAX_TOK {
        let q = un_pb[s] + k;
        if q >= UN_PU {
            fail_at(1, 0);
        }
        let u = un_pu[q];
        if ses_st(u) && ses_consumes(s, u) == 0 && ses_uses(s, u) == 0 {
            un_fail(122, line);
        }
        k = k + 1;
    }
    let r = un_ret[s];
    k = 0;
    while k < ses_ne && k < SES_E fuel SES_E {
        if ses_ef[k] == s {
            if ses_eb[k] != 0 && r != ses_eb[k] {
                un_fail(122, line);
            }
            if ses_ea[k] != 0 && ses_hasp(s, ses_ea[k]) == 0 {
                un_fail(122, line);
            }
        }
        k = k + 1;
    }
    un_inck = 0;
    return 0;
}

// From un_check: the functions whose body starts with exit(...) (rt.tl
// rt_fatal), which end the path at a call statement.
@total fn ses_noret_all() -> u64 {
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let s = fl_sym[i];
        let t = fl_tok[i];
        if s >= SYM_CAP || t >= MAX_TOK {
            fail_at(1, 0);
        }
        let k = 0;
        while k < 64 && t + k < MAX_TOK && un_tk(t + k) != TK_EOF && un_tp(t + k, P_LB) == 0 fuel 64 {
            k = k + 1;
        }
        let b = t + k;
        if un_tp(b, P_LB) && un_tk(b + 1) == TK_IDENT && un_tv(b + 1) == S_EXIT && un_tp(b + 2, P_LP) {
            ses_noret[s] = 1;
        }
        if un_tp(b, P_LB) {
            ses_always[s] = ses_one_ret(b);
        }
        i = i + 1;
    }
    // Also a function whose only return is its last statement and calls one
    // that never returns ("return rt_fatal(code);" after a message, as
    // witness_fix's wf_die): a few rounds reach wrappers of wrappers.
    let r = 0;
    while r < 4 fuel 4 {
        let j = 0;
        while j < n_fl && j < MAX_FN fuel MAX_FN {
            let s = fl_sym[j];
            let t = fl_tok[j];
            if s >= SYM_CAP || t >= MAX_TOK {
                fail_at(1, 0);
            }
            if ses_noret[s] == 0 {
                let k = 0;
                while k < 64 && t + k < MAX_TOK && un_tk(t + k) != TK_EOF && un_tp(t + k, P_LB) == 0 fuel 64 {
                    k = k + 1;
                }
                if un_tp(t + k, P_LB) {
                    let f = ses_ret_call(t + k);
                    if f != 0 && f <= SYM_CAP && ses_noret[f - 1] != 0 {
                        ses_noret[s] = 1;
                    }
                }
            }
            j = j + 1;
        }
        r = r + 1;
    }
    let j = 0;
    while j < n_fl && j < MAX_FN fuel MAX_FN {
        let s = fl_sym[j];
        let t = fl_tok[j];
        if s >= SYM_CAP || t >= MAX_TOK {
            fail_at(1, 0);
        }
        let k = 0;
        while k < 64 && t + k < MAX_TOK && un_tk(t + k) != TK_EOF && un_tp(t + k, P_LB) == 0 fuel 64 {
            k = k + 1;
        }
        if un_tp(t + k, P_LB) {
            let f = ses_ret_call(t + k);
            if f != 0 && f <= SYM_CAP && ses_noret[f - 1] != 0 && ses_nr_calls(t + k) == 1 {
                ses_tail[s] = f;
            }
        }
        j = j + 1;
    }
    return 0;
}

// The body whose { is at b: how many calls in it never return.
@total fn ses_nr_calls(b: u64) -> u64 {
    let d = 0;
    let n = 0;
    let t = b;
    while t < MAX_TOK && un_tk(t) != TK_EOF fuel MAX_TOK {
        if d >= MAX_TOK || n >= MAX_TOK {
            return MAX_TOK;
        }
        if un_tp(t, P_LB) {
            d = d + 1;
        } else if un_tp(t, P_RB) {
            if d <= 1 {
                return n;
            }
            d = d - 1;
        } else if un_tk(t) == TK_IDENT && un_tp(t + 1, P_LP) {
            let v = un_tv(t);
            if v == S_EXIT || (v < SYM_CAP && ses_noret[v] != 0) {
                n = n + 1;
            }
        }
        t = t + 1;
    }
    return n;
}

// The body whose { is at b: when its only return is its last statement and
// reads "return F(...);" (no ";" inside), F's symbol + 1, else 0. F runs
// first in that expression, so the function returns only if F does.
@total fn ses_ret_call(b: u64) -> u64 {
    let d = 0;
    let n = 0;
    let last = 0;
    let semi = 0;               // a ";" after the last return, before the body's end
    let t = b;
    while t < MAX_TOK && un_tk(t) != TK_EOF fuel MAX_TOK {
        if d >= MAX_TOK || n >= MAX_TOK {
            return 0;
        }
        if un_tp(t, P_LB) {
            d = d + 1;
        } else if un_tp(t, P_RB) {
            if d <= 1 {
                if n == 1 && last != 0 && last < MAX_TOK && semi == 1 && t >= 2 && un_tp(t - 1, P_SEMI) && un_tp(t - 2, P_RP) && un_tk(last + 1) == TK_IDENT && un_tp(last + 2, P_LP) {
                    let v = un_tv(last + 1);
                    if v < SYM_CAP {
                        return v + 1;
                    }
                }
                return 0;
            }
            d = d - 1;
        } else if un_tk(t) == TK_IDENT && un_tv(t) == S_RETURN {
            n = n + 1;
            last = t;
            semi = 0;
        } else if un_tp(t, P_SEMI) && last != 0 && semi < 2 {
            semi = semi + 1;
        }
        t = t + 1;
    }
    return 0;
}

// The body whose { is at b: whether its only return is its last statement
// and gives a non-zero literal ("return 1;" then "}").
@total fn ses_one_ret(b: u64) -> u64 {
    let d = 0;
    let n = 0;
    let last = 0;
    let t = b;
    while t < MAX_TOK && un_tk(t) != TK_EOF fuel MAX_TOK {
        if d >= MAX_TOK || n >= MAX_TOK {
            return 0;
        }
        if un_tp(t, P_LB) {
            d = d + 1;
        } else if un_tp(t, P_RB) {
            if d <= 1 {
                return n == 1 && last != 0 && last + 3 == t && un_tk(last + 1) == TK_NUM && un_tv(last + 1) != 0 && un_tp(last + 2, P_SEMI);
            }
            d = d - 1;
        } else if un_tk(t) == TK_IDENT && un_tv(t) == S_RETURN {
            n = n + 1;
            last = t;
        }
        t = t + 1;
    }
    return 0;
}

// The statement at t is a call that never returns.
@total fn ses_noret_at(t: u64) -> u64 {
    if t >= MAX_TOK || un_tk(t) != TK_IDENT || un_tp(t + 1, P_LP) == 0 {
        return 0;
    }
    let n = un_tv(t);
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    ses_nrf = n;
    return n == S_EXIT || ses_noret[n] != 0;
}

// ---- parking (docs/TYPESTATE.md): "parks T;" and "drain D;" ----

// The token at t after the body whose { is at b: its matching }.
@total fn ses_body_end(b: u64) -> u64 {
    let d = 0;
    let t = b;
    while t < MAX_TOK && un_tk(t) != TK_EOF fuel MAX_TOK {
        if d >= MAX_TOK {
            return t;
        }
        if un_tp(t, P_LB) {
            d = d + 1;
        } else if un_tp(t, P_RB) {
            if d <= 1 {
                return t;
            }
            d = d - 1;
        }
        t = t + 1;
    }
    return t;
}

// The { of the body of function i (fl_tok, as ses_noret_all finds it), or
// MAX_TOK.
@total fn ses_body_of(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let t = fl_tok[i];
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let k = 0;
    while k < 64 && t + k < MAX_TOK && un_tk(t + k) != TK_EOF && un_tp(t + k, P_LB) == 0 fuel 64 {
        k = k + 1;
    }
    if t + k < MAX_TOK && un_tp(t + k, P_LB) {
        return t + k;
    }
    return MAX_TOK;
}

// Whether tokens a and b are the same word or number.
@total fn ses_same_tok(a: u64, b: u64) -> u64 {
    if a >= MAX_TOK || b >= MAX_TOK {
        return 0;
    }
    return un_tk(a) == un_tk(b) && un_tv(a) == un_tv(b) && (un_tk(a) == TK_IDENT || un_tk(a) == TK_NUM);
}

// Whether function f is a transition of session sid (either side).
@total fn ses_trans_of(f: u64, sid: u64) -> u64 {
    let e = 0;
    while e < ses_ne && e < SES_E fuel SES_E {
        if ses_ef[e] == f {
            let a = ses_ea[e];
            let b = ses_eb[e];
            if a != 0 && a <= SYM_CAP && ses_sid[a - 1] == sid + 1 {
                return 1;
            }
            if b != 0 && b <= SYM_CAP && ses_sid[b - 1] == sid + 1 {
                return 1;
            }
        }
        e = e + 1;
    }
    return 0;
}

// Whether function f is a start of session sid ("-> A by f": it takes a
// token out of the table).
@total fn ses_unpark_of(f: u64, sid: u64) -> u64 {
    let e = 0;
    while e < ses_ne && e < SES_E fuel SES_E {
        let b = ses_eb[e];
        if ses_ef[e] == f && ses_ea[e] == 0 && b != 0 && b <= SYM_CAP && ses_sid[b - 1] == sid + 1 {
            return 1;
        }
        e = e + 1;
    }
    return 0;
}

// The length token of global array g's declaration ("var g: [TY; N];"),
// or MAX_TOK.
// ses_len_tok's test at token t: 0 when "var g: [" does not start at t,
// else its result + 1.
@total fn ses_len_at(t: u64, g: u64) -> u64 {
    if t >= MAX_TOK - 16 {
        fail_at(1, 0);
    }
    if un_tk(t) == TK_IDENT && un_tv(t) == S_VAR && un_tk(t + 1) == TK_IDENT && un_tv(t + 1) == g && un_tp(t + 2, P_COLON) && un_tp(t + 3, P_LS) {
        let k = t + 4;
        let j = 0;
        while j < 4 && un_tp(k, P_SEMI) == 0 fuel 4 {
            k = k + 1;
            j = j + 1;
        }
        if un_tp(k, P_SEMI) && un_tp(k + 2, P_RS) {
            return k + 2;
        }
        return MAX_TOK + 1;
    }
    return 0;
}

@total fn ses_len_tok(g: u64) -> u64 {
    // Only the tokens before g's positions (tl0c/safety.tl SF_IX_ALL), up
    // to the first TK_EOF (sf_tt_eof): the same first match, without a
    // scan of every token per table.
    if sf_tt_ok != 0 && g < SYM_CAP && sf_tt_eof < t0_n_tok && sf_tt_eof < MAX_TOK - 16 {
        let k = sf_ix_lb(SF_IX_ALL, g, 1);
        let ke = sf_ix_end(SF_IX_ALL, g);
        let q = 0;
        while k < ke && q < MAX_TOK fuel MAX_TOK {
            q = q + 1;
            let p = sf_ix_at(SF_IX_ALL, k);
            if p == 0 || p > sf_tt_eof {
                return MAX_TOK;
            }
            let r = ses_len_at(p - 1, g);
            if r != 0 {
                return r - 1;
            }
            k = k + 1;
        }
        return MAX_TOK;
    }
    let t = 0;
    while t < MAX_TOK && un_tk(t) != TK_EOF fuel MAX_TOK {
        if t >= MAX_TOK - 16 {
            return MAX_TOK;
        }
        if un_tk(t) == TK_IDENT && un_tv(t) == S_VAR && un_tk(t + 1) == TK_IDENT && un_tv(t + 1) == g && un_tp(t + 2, P_COLON) && un_tp(t + 3, P_LS) {
            let k = t + 4;
            let j = 0;
            while j < 4 && un_tp(k, P_SEMI) == 0 fuel 4 {
                k = k + 1;
                j = j + 1;
            }
            if un_tp(k, P_SEMI) && un_tp(k + 2, P_RS) {
                return k + 1;
            }
            return MAX_TOK;
        }
        t = t + 1;
    }
    return MAX_TOK;
}

// Whether start f takes its token out of the table: its body names it (a
// start that forks names none).
@total fn ses_unpark_named(f: u64) -> u64 {
    if f >= SYM_CAP {
        return 0;
    }
    return ses_base[f] != 0;
}

// Whether the drain's body (its { at b) empties table g of session sid:
// a loop "I = 0; while I < N ... { ... }" over the table's declared length
// N whose body, outside any inner block, takes slot I out ("U(I" with U a
// start of the session) and ends with "I = I + 1;". Every slot is then
// taken out and its token ended (the token rules see to the end) before
// the drain's exit.
@total fn ses_drains(b: u64, g: u64, sid: u64) -> u64 {
    let n = ses_len_tok(g);
    if n >= MAX_TOK || b >= MAX_TOK {
        return 0;
    }
    let e = ses_body_end(b);
    let t = b + 4;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if t >= MAX_TOK - 8 {
            return 0;
        }
        if t >= 4 && un_tk(t) == TK_IDENT && un_tv(t) == S_WHILE && un_tk(t + 1) == TK_IDENT && un_tp(t + 2, P_LT) && ses_same_tok(t + 3, n) {
            let iv = un_tv(t + 1);
            // "I = 0;" just before the loop (or "let I = 0;").
            let init = un_tk(t - 4) == TK_IDENT && un_tv(t - 4) == iv && un_tp(t - 3, P_EQ) && un_tk(t - 2) == TK_NUM && un_tv(t - 2) == 0 && un_tp(t - 1, P_SEMI);
            let lb = t + 4;
            while lb < e && lb < MAX_TOK && un_tp(lb, P_LB) == 0 fuel MAX_TOK {
                lb = lb + 1;
            }
            let le = ses_body_end(lb);
            let step = le >= 6 && le < MAX_TOK && un_tk(le - 6) == TK_IDENT && un_tv(le - 6) == iv && un_tp(le - 5, P_EQ) && un_tk(le - 4) == TK_IDENT && un_tv(le - 4) == iv && un_tp(le - 3, P_PLUS) && un_tk(le - 2) == TK_NUM && un_tv(le - 2) == 1 && un_tp(le - 1, P_SEMI);
            if init && step {
                let d = 0;
                let k = lb + 1;
                while k < le && k < MAX_TOK fuel MAX_TOK {
                    if d >= MAX_TOK || k >= MAX_TOK - 2 {
                        return 0;
                    }
                    if un_tp(k, P_LB) {
                        d = d + 1;
                    } else if un_tp(k, P_RB) && d > 0 {
                        d = d - 1;
                    } else if d == 0 && un_tk(k) == TK_IDENT && un_tp(k + 1, P_LP) && un_tk(k + 2) == TK_IDENT && un_tv(k + 2) == iv && ses_unpark_of(un_tv(k), sid) && ses_unpark_named(un_tv(k)) {
                        ses_dpos = t;
                        return 1;
                    }
                    k = k + 1;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// From un_check after ses_noret_all: each park table's session is
// "outlives;" with a drain that never returns (120); which functions name a
// table (ses_touch); and whether each drain empties its table (ses_dok).
@total fn ses_park_all() -> u64 {
    let any = 0;
    let sid = 0;
    while sid < ses_nsess && sid < SYM_CAP fuel SYM_CAP {
        let g = ses_park[sid];
        if g != 0 {
            any = 1;
            let d = ses_drain[sid];
            if ses_sout[sid] == 0 {
                // Parked tokens that end with the process (no "outlives;"):
                // only the stores into the table are checked (122), so no
                // drain, and no callers or callees to send through one.
                if d != 0 || ses_scall[sid] != 0 || ses_scallee[sid] != 0 {
                    un_fail(120, ses_dline[sid]);
                    return 0;
                }
            } else {
                if d == 0 || d > SYM_CAP {
                    un_fail(120, ses_dline[sid]);
                    return 0;
                }
                if ses_noret[d - 1] == 0 {
                    un_fail(120, ses_dline[sid]);
                    return 0;
                }
                // The drain runs while tokens are parked, naming the table or not.
                ses_touch[d - 1] = sid + 1;
            }
        } else if ses_drain[sid] != 0 || ses_scall[sid] != 0 || ses_scallee[sid] != 0 {
            un_fail(120, ses_dline[sid]);
            return 0;
        }
        if ses_scallee[sid] != 0 && ses_scall[sid] == 0 {
            un_fail(120, ses_dline[sid]);
            return 0;
        }
        if g != 0 && g <= SYM_CAP {
            let gt = ses_len_tok(g - 1);
            if gt < MAX_TOK {
                ses_pfile[sid] = un_file_of(gt) + 1;
            }
        }
        sid = sid + 1;
    }
    if any == 0 {
        return 0;
    }
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let b = ses_body_of(i);
        if i < MAX_FN && fl_tok[i] < MAX_TOK {
            ses_ffile[s] = un_file_of(fl_tok[i]) + 1;
        }
        if b < MAX_TOK {
            let e = ses_body_end(b);
            let t = b;
            while t < e && t < MAX_TOK fuel MAX_TOK {
                if un_tk(t) == TK_IDENT {
                    let v = un_tv(t);
                    if v < SYM_CAP && ses_ptab[v] != 0 {
                        // the last table the function names, but an
                        // outlives one is not replaced by one whose tokens
                        // end with the process: its exits stay that table's
                        // drain's (pr_fx_take names pr_fx_pid, then vt_st)
                        let q0 = ses_touch[s];
                        let q1 = ses_ptab[v];
                        let keep = 0;
                        if q0 != 0 && q0 <= SYM_CAP && q1 != 0 && q1 <= SYM_CAP {
                            if ses_sout[q0 - 1] != 0 && ses_sout[q1 - 1] == 0 {
                                keep = 1;
                            }
                        }
                        if keep == 0 {
                            ses_touch[s] = q1;
                        }
                        ses_base[s] = 1;
                        ses_epark[s] = 1;
                    }
                }
                t = t + 1;
            }
        }
        i = i + 1;
    }
    // The drain's loop (ses_drains), in the drain or in any other function:
    // one with no return before it empties the table whenever it returns
    // (an emptier, such as a worker stop). Its unpark names the table, so
    // the base marks above come first.
    i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let b = ses_body_of(i);
        if b < MAX_TOK {
            let q2 = 0;
            while q2 < ses_nsess && q2 < SYM_CAP fuel SYM_CAP {
                let g2 = ses_park[q2];
                if g2 != 0 && g2 <= SYM_CAP {
                    ses_dpos = MAX_TOK;
                    let dr = ses_drains(b, g2 - 1, q2);
                    if ses_drain[q2] == s + 1 {
                        ses_dok[q2] = dr;
                    }
                    if dr != 0 && ses_dpos < MAX_TOK && ses_ret_in(b, ses_dpos) == 0 {
                        ses_empt[s] = 1;
                        ses_epark[s] = 1;
                        if ses_touch[s] == 0 {
                            ses_touch[s] = q2 + 1;
                        }
                    }
                }
                q2 = q2 + 1;
            }
        }
        i = i + 1;
    }
    ses_touch_up();
    return 0;
}

// In a session with a "callers;" line, a function that names a function
// running while tokens are parked (one that names the table, or names such
// a function) runs while they are parked too: its caller's exit leaves them running as the callee's would
// (#651: a follower's block check exited past the worker teardown, in a
// function that reaches the worker table only through its callees). The
// drain and the session's own transitions are not followed: naming the
// drain is how such a function ends, and a transition's caller holds the
// token it moves, which the token rules follow (a fork's child branch,
// which exits holding none, is not a caller of the table). Rounds
// until nothing changes; a call chain past SES_UPR rounds is 120 at the
// first drain's line, so no caller is left unmarked.
const SES_UPR = 64;
@total fn ses_touch_up() -> u64 {
    let ch = 1;
    let r = 0;
    while ch == 1 && r < SES_UPR fuel SES_UPR {
        ch = 0;
        let i = 0;
        while i < n_fl && i < MAX_FN fuel MAX_FN {
            let s = fl_sym[i];
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            let b = ses_body_of(i);
            if ses_touch[s] == 0 && b < MAX_TOK {
                let e = ses_body_end(b);
                let t = b;
                while t < e && t < MAX_TOK && ses_touch[s] == 0 fuel MAX_TOK {
                    if un_tk(t) == TK_IDENT {
                        let v = un_tv(t);
                        if v < SYM_CAP && v != s && ses_leak[v] != 0 {
                            let q = ses_leak[v];
                            if q != 0 && q <= SYM_CAP && ses_scall[q - 1] != 0 && ses_leaker(t, s, q) && ses_trans_of(v, q - 1) == 0 {
                                ses_touch[s] = q;
                                ch = 1;
                            }
                        }
                    }
                    t = t + 1;
                }
            }
            // A function that may return with tokens parked: its callers
            // run while they are parked. One that parks tokens (calls a
            // transition that stores into the table) but reaches the table
            // no other way is not itself marked: a fork's child branch
            // (fw_spawn) exits holding none.
            let q = ses_touch[s];
            if q == 0 && b < MAX_TOK && ses_leak[s] == 0 {
                q = ses_parks_in(b, s);
            }
            if q != 0 && q <= SYM_CAP && b < MAX_TOK && ses_scall[q - 1] != 0 && ses_leak[s] == 0 && ses_drain[q - 1] != s + 1 && ses_trans_of(s, q - 1) == 0 {
                if ses_aend(b, s, q) == 0 {
                    ses_leak[s] = q;
                    ch = 1;
                }
            }
            i = i + 1;
        }
        r = r + 1;
    }
    if ch == 1 {
        return ses_park_fail();
    }
    return ses_touch_down();
}

// 120 at the first park session's drain line: a call chain too long to
// follow, so no function is left unmarked.
@total fn ses_park_fail() -> u64 {
    let sid = 0;
    while sid < ses_nsess && sid < SYM_CAP fuel SYM_CAP {
        if ses_park[sid] != 0 {
            un_fail(120, ses_dline[sid]);
            return 0;
        }
        sid = sid + 1;
    }
    return 0;
}

// In a session with a "callees;" line, a function of the table's own file
// named by a function that runs while tokens may be parked runs while they
// are parked too (#651: the follower's block import do_block exited past
// the Y workers' teardown; it names no table and no function that parks,
// but yf_import, which runs the workers, calls it for each block). Its
// exits are then the drain's. The drain and the session's transitions are
// not followed (the token rules follow a transition's caller), and other
// files' functions are not either: a shared library's fatal paths (a
// failed flush) know nothing of the table.
@total fn ses_touch_down() -> u64 {
    let ch = 1;
    let r = 0;
    while ch == 1 && r < SES_UPR fuel SES_UPR {
        ch = 0;
        let i = 0;
        while i < n_fl && i < MAX_FN fuel MAX_FN {
            let s = fl_sym[i];
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            let q = ses_touch[s];
            let b = ses_body_of(i);
            if q != 0 && q <= SYM_CAP && b < MAX_TOK && ses_scallee[q - 1] != 0 && ses_drain[q - 1] != s + 1 && ses_trans_of(s, q - 1) == 0 {
                let e = ses_body_end(b);
                let t = b;
                while t < e && t < MAX_TOK fuel MAX_TOK {
                    if un_tk(t) == TK_IDENT && un_tp(t + 1, P_LP) {
                        let v = un_tv(t);
                        if v < SYM_CAP && v != s && ses_epark[v] == 0 && ses_ffile[v] != 0 && ses_ffile[v] == ses_pfile[q - 1] && ses_drain[q - 1] != v + 1 && ses_trans_of(v, q - 1) == 0 && (ses_touch[v] == 0 || ses_touch[v] == q) {
                            if ses_epark[s] != 0 || ses_clean_at(b, e, t, s, q) == 0 {
                                if ses_touch[v] == 0 {
                                    ses_down[v] = 1;
                                }
                                ses_touch[v] = q;
                                ses_epark[v] = 1;
                                ch = 1;
                            }
                        }
                    }
                    t = t + 1;
                }
            }
            i = i + 1;
        }
        r = r + 1;
    }
    if ch == 1 {
        return ses_park_fail();
    }
    return 0;
}

// The session + 1 of a transition that stores into its table named in the
// body of function s (its { at b), or 0.
@total fn ses_parks_in(b: u64, s: u64) -> u64 {
    let e = ses_body_end(b);
    let t = b;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if un_tk(t) == TK_IDENT {
            let v = un_tv(t);
            if v < SYM_CAP && v != s && ses_base[v] != 0 {
                let q = ses_touch[v];
                if q != 0 && q <= SYM_CAP && ses_trans_of(v, q - 1) && ses_unpark_of(v, q - 1) == 0 {
                    return q;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether the body whose { is at b has a return before token x.
@total fn ses_ret_in(b: u64, x: u64) -> u64 {
    let t = b;
    while t < x && t < MAX_TOK fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && un_tv(t) == S_RETURN {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// The name at t, in function s's body, parks tokens of session q (its
// index + 1) or may return with them parked: a function that leaks
// (ses_leak), or a transition of the session whose body names the table
// other than a start (fw_park, ys_park: a store into the table).
@total fn ses_leaker(t: u64, s: u64, q: u64) -> u64 {
    if t >= MAX_TOK || un_tk(t) != TK_IDENT || q == 0 || q > SYM_CAP {
        return 0;
    }
    let v = un_tv(t);
    if v >= SYM_CAP || v == s || ses_drain[q - 1] == v + 1 {
        return 0;
    }
    if ses_trans_of(v, q - 1) {
        return ses_touch[v] == q && ses_base[v] != 0 && ses_unpark_of(v, q - 1) == 0;
    }
    return ses_leak[v] == q;
}

// The name at x is a call, as a statement of its own, of a function that
// empties session q's table (ses_empt).
@total fn ses_empt_call(x: u64, q: u64) -> u64 {
    if x < 1 || x >= MAX_TOK || un_tk(x) != TK_IDENT || un_tp(x + 1, P_LP) == 0 {
        return 0;
    }
    let v = un_tv(x);
    if v >= SYM_CAP || ses_empt[v] == 0 || ses_touch[v] != q {
        return 0;
    }
    return un_tp(x - 1, P_SEMI) || un_tp(x - 1, P_LB) || un_tp(x - 1, P_RB);
}

// The { of the innermost block around token x, in the body whose { is b.
@total fn ses_block_of(b: u64, x: u64) -> u64 {
    let d = 0;
    let k = 1;
    while k <= x && k < MAX_TOK fuel MAX_TOK {
        let t = x - k;
        if t <= b || d >= MAX_TOK {
            return b;
        }
        if un_tp(t, P_RB) {
            d = d + 1;
        } else if un_tp(t, P_LB) {
            if d == 0 {
                return t;
            }
            d = d - 1;
        }
        k = k + 1;
    }
    return b;
}

// Whether the statement at x runs on every path to token r: x is before r
// in a block that holds r (structured code: no jump into a block).
@total fn ses_dominates(b: u64, x: u64, r: u64) -> u64 {
    if x >= r {
        return 0;
    }
    let ob = ses_block_of(b, x);
    return ob < r && r <= ses_body_end(ob);
}

// Whether tokens x and y (and z, unless it is MAX_TOK) are in the body of
// one loop of the body b .. e.
@total fn ses_one_loop(b: u64, e: u64, x: u64, y: u64, z: u64) -> u64 {
    let t = b;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && un_tv(t) == S_WHILE {
            let lb = t + 1;
            while lb < e && lb < MAX_TOK && un_tp(lb, P_LB) == 0 fuel MAX_TOK {
                lb = lb + 1;
            }
            let le = ses_body_end(lb);
            if lb < x && x < le && lb < y && y < le && (z == MAX_TOK || (lb < z && z < le)) {
                return 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether session q's table holds none of the tokens function s parked at
// token r (a return, or its body's closing brace; the body b .. e): every
// call that may park (ses_leaker) and can run before r (earlier, or later
// in a loop around r) is followed, on every path to r, by a call to an
// emptier that runs on every path to r (ses_dominates).
@total fn ses_clean_at(b: u64, e: u64, r: u64, s: u64, q: u64) -> u64 {
    let p = b;
    while p < e && p < MAX_TOK fuel MAX_TOK {
        if ses_leaker(p, s, q) && (p < r || ses_one_loop(b, e, p, r, MAX_TOK)) {
            let ok = 0;
            let x = b;
            while x < r && x < MAX_TOK && ok == 0 fuel MAX_TOK {
                if ses_empt_call(x, q) && ses_dominates(b, x, r) && (p < x || (p > r && ses_one_loop(b, e, p, r, x))) {
                    ok = 1;
                }
                x = x + 1;
            }
            if ok == 0 {
                return 0;
            }
        }
        p = p + 1;
    }
    return 1;
}

// Always-ends: function s (its body's { at b, session q) leaves no token of
// its own parked when it returns. An emptier does (ses_empt); a function
// that names the table otherwise does not; any other does when each of its
// returns, and its end, is clean (ses_clean_at): yf_import starts the Y
// workers and stops them before each return, so its callers (the
// follower's main) do not run while they are parked.
@total fn ses_aend(b: u64, s: u64, q: u64) -> u64 {
    if s >= SYM_CAP || b >= MAX_TOK {
        return 0;
    }
    if ses_empt[s] != 0 {
        return 1;
    }
    if ses_base[s] != 0 {
        return 0;
    }
    let e = ses_body_end(b);
    let t = b;
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if un_tk(t) == TK_IDENT && un_tv(t) == S_RETURN && ses_clean_at(b, e, t, s, q) == 0 {
            return 0;
        }
        t = t + 1;
    }
    return ses_clean_at(b, e, e, s, q);
}

// A call that never returns at line (ses_nrf its callee), in a function
// that names a park table: the tokens parked there outlive the process
// (124), unless the call is the table's drain, or this function is the
// drain and empties the table first (#669: a cancellation left a child
// running after its parent exited).
@total fn ses_exit_park(line: u64) -> u64 {
    let f = un_cfn;
    if f >= SYM_CAP || ses_dead {
        return 0;
    }
    let q = ses_touch[f];
    if q == 0 || q > SYM_CAP {
        return 0;
    }
    // tokens that end with the process may be parked at an exit
    if ses_sout[q - 1] == 0 {
        return 0;
    }
    let d = ses_drain[q - 1];
    if d != 0 && ses_nrf + 1 == d {
        return 0;
    }
    // a function whose one call that never returns is its tail, the drain
    if d != 0 && ses_nrf < SYM_CAP && ses_tail[ses_nrf] == d {
        return 0;
    }
    // A function only ses_touch_down marked: another file's fatal path (a
    // stub's exit, a failed flush) is that file's, as its callees are.
    if ses_down[f] != 0 && ses_nrf != S_EXIT && (ses_nrf >= SYM_CAP || ses_ffile[ses_nrf] != ses_pfile[q - 1]) {
        return 0;
    }
    if d == f + 1 && ses_dok[q - 1] != 0 {
        return 0;
    }
    un_fail(124, line);
    return 1;
}

// The statement at tp starts "T[" with T a park table: its store is
// checked by ses_assign (ses_pstore, the table's session + 1).
var ses_pstore: u64;

// ---- tokens in a function's body (from tl0c/units.tl's statements) ----

// un_func's start, and its parameter p of unit u.
@total fn ses_fstart() -> u64 {
    ses_fany = 0;
    ses_dead = 0;
    ses_nsnap = 0;
    ses_ld = 0;
    ses_tmp = 0;
    ses_lhs = 0;
    return 0;
}

@total fn ses_param(p: u64, u: u64, f: u64) -> u64 {
    if p >= SYM_CAP {
        fail_at(1, 0);
    }
    if ses_lin(u) == 0 {
        return 0;
    }
    ses_fany = 1;
    if ses_consumes(f, u) {
        ses_ls[p] = SES_OWN;
    } else {
        ses_ls[p] = SES_BORROW;
    }
    return 0;
}

// un_log's entry k for symbol n, and un_bind's mark on it.
@total fn ses_logged(k: u64, n: u64) -> u64 {
    if k >= UN_LOG || n >= SYM_CAP {
        fail_at(1, 0);
    }
    ses_lo[k] = ses_ls[n];
    ses_lk[k] = 0;
    return 0;
}

// After un_bind(n, u): n is a new binding, a live token when u is linear.
@total fn ses_bind(n: u64, u: u64, line: u64) -> u64 {
    let k = un_nlog;
    if k == 0 || k > UN_LOG || n >= SYM_CAP {
        fail_at(1, 0);
    }
    ses_lk[k - 1] = 1;
    ses_ln[k - 1] = line;
    ses_ls[n] = 0;
    if ses_lin(u) {
        ses_ls[n] = SES_LIVE;
        ses_fany = 1;
        let c = ses_ntok;
        if c < T0_U64_MAX {
            ses_ntok = c + 1;
        }
    }
    return 0;
}

// un_undo's entry k for symbol n: a binding's end restores what it hid.
@total fn ses_undo(k: u64, n: u64) -> u64 {
    if k >= UN_LOG || n >= SYM_CAP {
        fail_at(1, 0);
    }
    if ses_lk[k] != 0 {
        ses_ls[n] = ses_lo[k];
    }
    return 0;
}

// The status of local n (0 when n is no local).
@total fn ses_of(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if un_isl[n] == 0 {
        return 0;
    }
    return ses_ls[n];
}

@total fn ses_set(n: u64, s: u64) -> u64 {
    if n >= SYM_CAP || s > SES_BORROW {
        fail_at(1, 0);
    }
    ses_ls[n] = s;
    return 0;
}

// A read of local n (123 after it was consumed).
@total fn ses_read(n: u64, line: u64) -> u64 {
    if ses_lhs {
        ses_lhs = 0;
        return 0;
    }
    if ses_of(n) == SES_GONE {
        un_fail(123, line);
    }
    return 0;
}

// Statement at tp: whether it starts "NAME =" (an assignment to a name).
@total fn ses_at_assign() -> u64 {
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if un_tk(t) == TK_IDENT && un_tp(t + 1, P_EQ) {
        ses_lhs = 1;
    }
    ses_pstore = 0;
    if un_tk(t) == TK_IDENT && un_tp(t + 1, P_LS) {
        let g = un_tv(t);
        if g < SYM_CAP {
            ses_pstore = ses_ptab[g];
        }
    }
    return 0;
}

// An argument to user function f's parameter of unit d: the argument's
// unit a, its name r (symbol + 1, 0 when not a name alone), whether it is
// a fresh token.
@total fn ses_arg(f: u64, d: u64, a: u64, r: u64, tm: u64, line: u64) -> u64 {
    if r > SYM_CAP {
        fail_at(1, 0);
    }
    let s = 0;
    if r != 0 {
        s = ses_of(r - 1);
    }
    if ses_lin(d) {
        let c = ses_consumes(f, d);
        if tm {
            if c == 0 {
                un_fail(124, line);
            }
            un_fail(127, line);
            return 0;
        }
        if r != 0 && s != 0 {
            if s == SES_BORROW && c {
                un_fail(126, line);
            } else if s == SES_NULL || (s == SES_LIVE && un_chk[r - 1] == 0) {
                un_fail(127, line);
            } else if c {
                ses_set(r - 1, SES_GONE);
            }
            return 0;
        }
        if a == d {
            un_fail(122, line);
        }
        return 0;
    }
    if ses_st(d) {
        return 0;
    }
    if tm {
        un_fail(124, line);
    }
    if r != 0 && s != 0 && s != SES_GONE {
        un_fail(122, line);
    }
    return 0;
}

// An argument to a builtin: a fresh token there is dropped.
@total fn ses_barg(tm: u64, line: u64) -> u64 {
    if tm {
        un_fail(124, line);
    }
    return 0;
}

// let n (its unit u) = an expression with name r (symbol + 1 or 0), fresh
// token tm; before un_bind.
@total fn ses_let(n: u64, u: u64, r: u64, tm: u64, line: u64) -> u64 {
    if ses_of(n) == SES_LIVE {
        un_fail(124, line);
    }
    ses_take(u, r, tm, line);
    return 0;
}

// A value with name r / fresh tm goes into a local of unit u: a move when
// u is linear, else a drop (tm) or a plain copy of a token (122).
@total fn ses_take(u: u64, r: u64, tm: u64, line: u64) -> u64 {
    if r > SYM_CAP {
        fail_at(1, 0);
    }
    let s = 0;
    if r != 0 {
        s = ses_of(r - 1);
    }
    if ses_st(u) {
        if s == SES_BORROW {
            un_fail(126, line);
        } else if r != 0 && s != 0 {
            ses_set(r - 1, SES_GONE);
        }
        return 0;
    }
    if tm {
        un_fail(124, line);
    }
    if r != 0 && s != 0 && s != SES_GONE {
        un_fail(122, line);
    }
    return 0;
}

// x = value: x the target's name + 1 (0 when not a name alone), l its
// unit; the value's name r, fresh token tm.
@total fn ses_assign(x: u64, l: u64, r: u64, tm: u64, line: u64) -> u64 {
    if x > SYM_CAP || r > SYM_CAP {
        fail_at(1, 0);
    }
    // A store into a park table: only the session's own transitions write
    // it (122), and a token of the session stored there is parked (moved).
    let ps = ses_pstore;
    ses_pstore = 0;
    if ps != 0 && ps <= SYM_CAP {
        if ses_trans_of(un_cfn, ps - 1) == 0 {
            un_fail(122, line);
            return 0;
        }
        if r != 0 {
            let s = ses_of(r - 1);
            let u = un_lu[r - 1];
            if (s == SES_OWN || s == SES_LIVE) && u != 0 && u <= SYM_CAP && ses_sid[u - 1] == ps {
                ses_set(r - 1, SES_GONE);
                return 0;
            }
        }
    }
    if x != 0 && ses_lin(l) && un_isl[x - 1] != 0 {
        let s = ses_of(x - 1);
        if s == SES_LIVE {
            un_fail(124, line);
        } else if s == SES_BORROW {
            un_fail(126, line);
        }
        ses_take(l, r, tm, line);
        ses_set(x - 1, SES_LIVE);
        ses_fany = 1;
        return 0;
    }
    ses_take(0, r, tm, line);
    return 0;
}

// An expression statement whose value is a fresh token drops it.
@total fn ses_expr_stmt(tm: u64, line: u64) -> u64 {
    if tm {
        un_fail(124, line);
    }
    return 0;
}

// A live token among the names bound by log entries lo .. hi: 124.
@total fn ses_live_in(lo: u64, hi: u64) -> u64 {
    if ses_fany == 0 {
        return 0;
    }
    let k = lo;
    while k < hi && k < UN_LOG fuel UN_LOG {
        if ses_lk[k] != 0 {
            let n = un_ls[k];
            if n >= SYM_CAP {
                fail_at(1, 0);
            }
            if ses_ls[n] == SES_LIVE {
                un_fail(124, ses_ln[k]);
                return 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// A call that never returns at line: a live or owned token of a session
// that outlives the process ("outlives;") is dropped there (124), since
// the exit does not end what it stands for (#665, #651: children left
// running).
@total fn ses_exit_live(line: u64) -> u64 {
    if ses_fany == 0 || ses_dead {
        return 0;
    }
    let k = 0;
    while k < un_nlog && k < UN_LOG fuel UN_LOG {
        let n = un_ls[k];
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        let st = ses_ls[n];
        let u = un_lu[n];
        if (st == SES_LIVE || st == SES_OWN) && u != 0 && u <= SYM_CAP {
            let sid = ses_sid[u - 1];
            if sid != 0 && sid <= SYM_CAP && ses_sout[sid - 1] != 0 {
                un_fail(124, line);
                return 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

// return value (name r, fresh tm) from a function returning unit ru.
@total fn ses_ret(r: u64, tm: u64, ru: u64, line: u64) -> u64 {
    if r > SYM_CAP {
        fail_at(1, 0);
    }
    if ses_dead {
        return 0;
    }
    let s = 0;
    if r != 0 {
        s = ses_of(r - 1);
    }
    if ses_st(ru) {
        if s == SES_BORROW {
            un_fail(126, line);
        } else if r != 0 && s != 0 {
            ses_set(r - 1, SES_GONE);
        }
    } else {
        if tm {
            un_fail(124, line);
        }
        // A use's own token returned as a number is a read, as f + 0 is:
        // the caller still holds it.
        if r != 0 && s != 0 && s != SES_GONE && s != SES_NULL && s != SES_BORROW {
            un_fail(122, line);
        }
    }
    ses_live_in(0, un_nlog);
    return 0;
}

// A block's end (un_block_d) at log length m, lx when its last statement
// left it.
@total fn ses_block_end(m: u64, lx: u64) -> u64 {
    if lx == 0 {
        ses_live_in(m, un_nlog);
    }
    return 0;
}

// The token named by symbol + 1 g is known 0 on this path.
@total fn ses_null(g: u64) -> u64 {
    if g == 0 || g > SYM_CAP {
        return 0;
    }
    let s = ses_of(g - 1);
    if s == SES_LIVE || s == SES_OWN {
        ses_set(g - 1, SES_NULL);
    }
    return 0;
}

// Reserve n snapshot entries: their base.
@total fn ses_reserve(n: u64) -> u64 {
    let b = ses_nsnap;
    if n > SES_SNAP || b > SES_SNAP - n {
        t0_lim(23);
    }
    ses_nsnap = b + n;
    return b;
}

// The statuses of log entries 0 .. m into the snapshot at b, and back.
@total fn ses_save(b: u64, m: u64) -> u64 {
    let k = 0;
    while k < m && k < UN_LOG fuel UN_LOG {
        let n = un_ls[k];
        let q = b + k;
        if n >= SYM_CAP || q >= SES_SNAP {
            fail_at(1, 0);
        }
        ses_snap[q] = ses_ls[n];
        k = k + 1;
    }
    return 0;
}

@total fn ses_load(b: u64, m: u64) -> u64 {
    let k = 0;
    while k < m && k < UN_LOG fuel UN_LOG {
        let n = un_ls[k];
        let q = b + k;
        if n >= SYM_CAP || q >= SES_SNAP {
            fail_at(1, 0);
        }
        ses_ls[n] = ses_snap[q];
        k = k + 1;
    }
    return 0;
}

// An if at log length m: the snapshot before its branches (SES_NONE when
// the function has no token).
@total fn ses_if_begin(m: u64) -> u64 {
    if ses_fany == 0 {
        return SES_NONE;
    }
    if m > UN_LOG {
        fail_at(1, 0);
    }
    let b = ses_reserve(m + m);
    ses_save(b, m);
    return b;
}

// After the then branch: keep its statuses, start the else from before.
@total fn ses_if_mid(b: u64, m: u64) -> u64 {
    if b == SES_NONE {
        return 0;
    }
    if m > UN_LOG || b > SES_SNAP {
        fail_at(1, 0);
    }
    ses_save(b + m, m);
    ses_load(b, m);
    return 0;
}

// Two paths' statuses joined (125 when one consumed what the other kept).
@total fn ses_join(a: u64, c: u64, line: u64) -> u64 {
    if a == c || c == SES_NULL {
        return a;
    }
    if a == SES_NULL {
        return c;
    }
    un_fail(125, line);
    return a;
}

// After the else (or none): the join; e1 / e2 when a branch left.
@total fn ses_if_end(b: u64, m: u64, e1: u64, e2: u64, line: u64) -> u64 {
    if b == SES_NONE {
        return 0;
    }
    if m > UN_LOG || b > SES_SNAP {
        fail_at(1, 0);
    }
    let k = 0;
    while k < m && k < UN_LOG fuel UN_LOG {
        let n = un_ls[k];
        let q = b + m + k;
        if n >= SYM_CAP || q >= SES_SNAP {
            fail_at(1, 0);
        }
        let a = ses_snap[q];
        let c = ses_ls[n];
        if e2 && e1 == 0 {
            ses_ls[n] = a;
        } else if e1 == 0 {
            ses_set(n, ses_join(a, c, line));
        }
        k = k + 1;
    }
    ses_nsnap = b;
    return 0;
}

// A loop's body starts (at the log's length).
@total fn ses_loop_begin() -> u64 {
    let d = ses_ld;
    let m = un_nlog;
    if d >= SES_LD {
        t0_lim(23);
    }
    let b = SES_NONE;
    if ses_fany {
        b = ses_reserve(m);
        ses_save(b, m);
    }
    ses_lm[d] = m;
    ses_lb[d] = b;
    ses_ld = d + 1;
    return 0;
}

// The names from outside the innermost loop hold what they held at its
// start (125), and, with own, its own lets hold no live token (124).
@total fn ses_loop_same(line: u64, own: u64) -> u64 {
    let d = ses_ld;
    if d == 0 || d > SES_LD {
        return 0;
    }
    let m = ses_lm[d - 1];
    let b = ses_lb[d - 1];
    if own {
        ses_live_in(m, un_nlog);
    }
    if b == SES_NONE {
        return 0;
    }
    if b > SES_SNAP {
        fail_at(1, 0);
    }
    let k = 0;
    while k < m && k < UN_LOG fuel UN_LOG {
        let n = un_ls[k];
        let q = b + k;
        if n >= SYM_CAP || q >= SES_SNAP {
            fail_at(1, 0);
        }
        let a = ses_snap[q];
        let c = ses_ls[n];
        if a != c && a != SES_NULL && c != SES_NULL {
            un_fail(125, line);
            return 0;
        }
        k = k + 1;
    }
    return 0;
}

// The loop's body ended (lx: its last statement left it).
@total fn ses_loop_end(lx: u64, line: u64) -> u64 {
    if lx == 0 {
        ses_loop_same(line, 0);
    }
    let d = ses_ld;
    if d == 0 || d > SES_LD {
        fail_at(1, 0);
    }
    let b = ses_lb[d - 1];
    if b != SES_NONE {
        ses_nsnap = b;
    }
    ses_ld = d - 1;
    return 0;
}

// break or continue.
@total fn ses_jump(line: u64) -> u64 {
    if ses_dead {
        return 0;
    }
    ses_loop_same(line, 1);
    return 0;
}

// tlc check0's line for sessions: "sessions: N sessions, S states, T
// transitions, U uses, K tokens followed" (nothing for a program that
// declares none).
@total fn ses_report() -> u64 {
    if ses_nsess == 0 {
        return 0;
    }
    put('s');
    put('e');
    put('s');
    put('s');
    put('i');
    put('o');
    put('n');
    put('s');
    put(':');
    put(' ');
    put_num(ses_nsess);
    ses_say(0);
    put_num(ses_nstate);
    ses_say(1);
    put_num(ses_ne);
    ses_say(2);
    put_num(ses_nu);
    ses_say(3);
    put_num(ses_ntok);
    ses_say(4);
    put(10);
    flush();
    return 0;
}

// Piece k of ses_text2.
@total fn ses_say(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 80 fuel 80 {
        if ses_text2[i] == '|' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 80 && ses_text2[i] != '|' fuel 80 {
        put(ses_text2[i]);
        i = i + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
