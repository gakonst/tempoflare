// A random tl-ledger program generator for the checker and the DST (build
// after tests/lib/tl0_gen.tl, whose random stream it shares). lg_program
// (seed) writes into tl0_gen.tl's tg_p a ledger with u256 and u128 maps and
// scalars, optional conservation invariants (sum(m) == s0, sum(n) == s1),
// and ops over two addresses (aliasing allowed) and u64, u128 and u256
// parameters. Each op is checks then effects, as the checker wants: the
// checks are lets (MulV products a * b and a bounded c * b, DivV quotients
// c / (b + 1) with the require that restates them, terms over parameters,
// constants and state) and requires; the effects are credits, debits and
// transfers between map entries, u128 credits and writes of s2, some under
// (nested) if / else. Most effects have the requires the checker needs;
// one in lg_drop is dropped, so the checker must tell them apart, and what
// it accepts must run the same in the interpreter and native code (tlc
// dst).
//
// With tl0_gen.tl's tg_stress set, ops get up to 40 actions (the checker's
// 8 lets, then requires), terms nest 4 deep, effects sit under if / else
// chains up to 8 deep, and half the constants are edge values (tg_edge).

const LG_NT = 22;
const LG_FCAP = 262144;
var lg_txt: [u8; 800] = "ledger fz;\nstate m: map[address] u256;\nstate n: map[address] u128;\nstate s0: u256;\nstate s1: u128;\nstate s2: u256;\n|invariant i0: sum(m) == s0;\n|invariant i1: sum(n) == s1;\n|op o|(p: address, q: address, a: u64, b: u128, c: u256) {\n|require | else E|let |max_u256|max_u128|if | {\n|} else {\n|const C|: u256 = |m[p]|m[q]|n[p]|n[q]|s0|s1|s2|";
var lg_ts: [u64; 32];
var lg_te: [u64; 32];
var lg_ready: u64;
var lg_nerr: u64;
var lg_nlet: u64;
var lg_nx: u64;
var lg_drop: u64;
// Effects go to lg_fx (appended after the op's checks); lg_ph selects.
var lg_fx: [u8; LG_FCAP];
@capacity(LG_FCAP, fatal) var lg_fn: u64;
var lg_ph: u64;

const L_HEAD = 0;
const L_INV0 = 1;
const L_INV1 = 2;
const L_OP = 3;
const L_PARAMS = 4;
const L_REQ = 5;
const L_ELSE = 6;
const L_LET = 7;
const L_MAX256 = 8;
const L_MAX128 = 9;
const L_IF = 10;
const L_OPEN = 11;
const L_ELSEB = 12;
const L_CONST = 13;
const L_CTY = 14;
const L_MP = 15;
const L_MQ = 16;
const L_NP = 17;
const L_S0 = 19;
const L_S1 = 20;
const L_S2 = 21;

fn lg_init() -> u64 {
    if lg_ready != 0 {
        return 0;
    }
    let i = 0;
    let k = 0;
    let st = 0;
    while i < 800 && lg_txt[i] != 0 fuel 800 {
        if lg_txt[i] == '|' {
            if k >= LG_NT {
                exit(6);
            }
            lg_ts[k] = st;
            lg_te[k] = i;
            k = k + 1;
            st = i + 1;
        }
        i = i + 1;
    }
    if k != LG_NT {
        exit(6);
    }
    lg_ready = 1;
    return 0;
}

fn lg_c(c: u64) -> u64 {
    if lg_ph == 0 {
        tg_c1(c);
        return 0;
    }
    if lg_fn == LG_FCAP {
        exit(5);
    }
    lg_fx[lg_fn] = c & 255;
    lg_fn = lg_fn + 1;
    return 0;
}

fn lg_w(t: u64) -> u64 {
    if t >= LG_NT {
        exit(6);
    }
    let i = lg_ts[t];
    let e = lg_te[t];
    while i < e && i < 800 fuel 800 {
        lg_c(lg_txt[i]);
        i = i + 1;
    }
    return 0;
}

fn lg_dec(v: u64) -> u64 {
    let n = tg_digits(v);
    if n > 20 {
        return 0;
    }
    let i = 20 - n;
    while i < 20 fuel 20 {
        lg_c(tg_db[i]);
        i = i + 1;
    }
    return 0;
}

fn lg_name(c: u64, i: u64) -> u64 {
    lg_c(c);
    lg_dec(i);
    return 0;
}

fn lg_ind(d: u64) -> u64 {
    let i = 0;
    while i < d && i < 16 fuel 16 {
        lg_c(' ');
        lg_c(' ');
        lg_c(' ');
        lg_c(' ');
        i = i + 1;
    }
    return 0;
}

// " op " (two characters for <= and the like).
fn lg_op(c: u64, d: u64) -> u64 {
    lg_c(' ');
    lg_c(c);
    if d != 0 {
        lg_c(d);
    }
    lg_c(' ');
    return 0;
}

fn lg_end() -> u64 {
    lg_c(';');
    lg_c(10);
    return 0;
}

fn lg_bp1() -> u64 {
    lg_c('(');
    lg_c('b');
    lg_op('+', 0);
    lg_c('1');
    lg_c(')');
    return 0;
}

// A value term: a parameter, a let, a constant, a product or quotient, a
// cell.
fn lg_term(depth: u64) -> u64 {
    return lg_term_r(TG_DEP, depth);
}

@rec(TG_DEP) fn lg_term_r(dep: u64, depth: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    let r = tg_below(12);
    let dmax = 2 + 2 * (tg_stress != 0);
    if r == 0 {
        lg_c('a');
    } else if r == 1 {
        lg_c('b');
    } else if r == 2 {
        lg_c('c');
    } else if r == 3 && lg_nlet > 0 {
        lg_name('v', tg_below(lg_nlet));
    } else if r == 4 {
        lg_name('C', tg_below(3));
    } else if r == 5 && depth < dmax {
        lg_c('a');
        lg_op('*', 0);
        lg_c('b');
    } else if r == 6 && depth < dmax {
        lg_c('c');
        lg_op('/', 0);
        lg_bp1();
    } else if r == 7 && depth < dmax {
        lg_c('(');
        lg_term_r(dep - 1, wadd(depth, 1));
        lg_op('/', 0);
        lg_dec(tg_below(9) + 1);
        lg_c(')');
    } else if r == 8 {
        lg_dec(tg_val() >> (tg_below(64) & 63));
    } else if r == 9 && depth < dmax {
        lg_c('(');
        lg_c('a');
        lg_op('+', 0);
        lg_c('b');
        lg_c(')');
    } else if r == 10 {
        lg_w(L_MP + (tg_below(4) & 3));
    } else {
        lg_w(L_S0 + (tg_below(3) & 3));
    }
    return 0;
}

fn lg_cmp() -> u64 {
    let r = tg_below(6);
    if r == 0 {
        lg_op('<', '=');
    } else if r == 1 {
        lg_op('<', 0);
    } else if r == 2 {
        lg_op('>', '=');
    } else if r == 3 {
        lg_op('>', 0);
    } else if r == 4 {
        lg_op('=', '=');
    } else {
        lg_op('!', '=');
    }
    return 0;
}

fn lg_cond() -> u64 {
    lg_term(0);
    lg_cmp();
    lg_term(0);
    return 0;
}

fn lg_req() -> u64 {
    lg_ind(1);
    lg_w(L_REQ);
    return 0;
}

fn lg_req_end() -> u64 {
    lg_w(L_ELSE);
    lg_dec(lg_nerr);
    lg_nerr = wadd(lg_nerr, 1);
    lg_end();
    return 0;
}

// Whether to keep a guard: one in lg_drop is dropped.
fn lg_keep() -> u64 {
    return tg_below(lg_drop) != 0;
}

// require xN <= max - place;
fn lg_room(x: u64, max: u64, place: u64) -> u64 {
    if !lg_keep() {
        return 0;
    }
    lg_req();
    lg_name('x', x);
    lg_op('<', '=');
    lg_w(max);
    lg_op('-', 0);
    lg_w(place);
    lg_req_end();
    return 0;
}

// require xN <= place;
fn lg_have(x: u64, place: u64) -> u64 {
    if !lg_keep() {
        return 0;
    }
    lg_req();
    lg_name('x', x);
    lg_op('<', '=');
    lg_w(place);
    lg_req_end();
    return 0;
}

// let xN = term; (a check)
fn lg_let_x() -> u64 {
    let x = lg_nx;
    lg_nx = wadd(lg_nx, 1);
    lg_ind(1);
    lg_w(L_LET);
    lg_name('x', x);
    lg_op('=', 0);
    lg_term(0);
    lg_end();
    return x;
}

fn lg_upd(ind: u64, place: u64, c: u64, x: u64) -> u64 {
    lg_ind(ind);
    lg_w(place);
    lg_op(c, '=');
    lg_name('x', x);
    lg_end();
    return 0;
}

// The effects of one action, at indent ind (kind as lg_action drew).
fn lg_effect(kind: u64, ind: u64, x: u64, w: u64) -> u64 {
    if kind == 0 {
        lg_upd(ind, L_S0, '+', x);
        lg_upd(ind, w, '+', x);
    } else if kind == 1 {
        lg_upd(ind, w, '-', x);
        lg_upd(ind, L_S0, '-', x);
    } else if kind == 2 {
        lg_upd(ind, w, '-', x);
        lg_upd(ind, wsub(L_MQ, wsub(w, L_MP)), '+', x);
    } else if kind == 3 {
        lg_upd(ind, L_S1, '+', x);
        lg_upd(ind, w, '+', x);
    } else if kind == 4 {
        lg_ind(ind);
        lg_w(L_S2);
        lg_op('=', 0);
        lg_name('x', x);
        lg_end();
    } else {
        lg_ind(ind);
        lg_w(L_S2);
        lg_op('=', 0);
        lg_w(L_S2);
        lg_op('*', 0);
        lg_c('a');
        lg_end();
    }
    return 0;
}

// Stress mode's effects: if cond { effect } with, half the time, an else
// holding the effect or (left > 0) another such chain, at indent ind.
fn lg_branch(kind: u64, ind: u64, x: u64, w: u64, left: u64) -> u64 {
    return lg_branch_r(TG_DEP, kind, ind, x, w, left);
}

@rec(TG_DEP) fn lg_branch_r(dep: u64, kind: u64, ind: u64, x: u64, w: u64, left: u64) -> u64 {
    if dep == 0 {
        exit(5);
    }
    lg_ind(ind);
    lg_w(L_IF);
    lg_cond();
    lg_w(L_OPEN);
    lg_effect(kind, wadd(ind, 1), x, w);
    if tg_ch(1, 2) {
        lg_ind(ind);
        lg_w(L_ELSEB);
        if left > 0 && tg_ch(2, 3) {
            lg_branch_r(dep - 1, kind, wadd(ind, 1), x, w, left - 1);
        } else {
            lg_effect(kind, wadd(ind, 1), x, w);
        }
    }
    lg_ind(ind);
    lg_c('}');
    lg_c(10);
    return 0;
}

// One action: its checks now, its effects (some under if / else) into
// lg_fx.
fn lg_action() -> u64 {
    let r = tg_below(12);
    // The checker takes at most 8 lets an op.
    if tg_stress != 0 && r < 9 && wadd(lg_nx, lg_nlet) >= 8 {
        r = 9;
    }
    if r < 6 {
        let x = lg_let_x();
        let w = L_MP + (tg_below(2) & 1);
        if r == 0 {
            lg_room(x, L_MAX256, L_S0);
            lg_room(x, L_MAX256, w);
        } else if r == 1 {
            lg_have(x, w);
            lg_have(x, L_S0);
        } else if r == 2 {
            lg_have(x, w);
        } else if r == 3 {
            w = L_NP + (tg_below(2) & 1);
            lg_room(x, L_MAX128, L_S1);
            lg_room(x, L_MAX128, w);
        } else if r == 5 && lg_keep() {
            lg_req();
            lg_w(L_S2);
            lg_op('<', '=');
            lg_w(L_MAX128);
            lg_req_end();
        }
        lg_ph = 1;
        let k = tg_below(5);
        if k == 0 && tg_stress != 0 {
            lg_branch(r, 1, x, w, tg_below(8));
        } else if k == 0 {
            lg_ind(1);
            lg_w(L_IF);
            lg_cond();
            lg_w(L_OPEN);
            lg_effect(r, 2, x, w);
            if tg_ch(1, 2) {
                lg_ind(1);
                lg_w(L_ELSEB);
                if tg_ch(1, 2) {
                    lg_ind(2);
                    lg_w(L_IF);
                    lg_cond();
                    lg_w(L_OPEN);
                    lg_effect(r, 3, x, w);
                    lg_ind(2);
                    lg_c('}');
                    lg_c(10);
                } else {
                    lg_effect(r, 2, x, w);
                }
            }
            lg_ind(1);
            lg_c('}');
            lg_c(10);
        } else {
            lg_effect(r, 1, x, w);
        }
        lg_ph = 0;
        return 0;
    }
    if r == 6 {
        lg_ind(1);
        lg_w(L_LET);
        lg_name('v', lg_nlet);
        lg_nlet = wadd(lg_nlet, 1);
        lg_op('=', 0);
        lg_c('a');
        lg_op('*', 0);
        lg_c('b');
        lg_end();
        return 0;
    }
    if r == 7 {
        if lg_keep() {
            lg_req();
            lg_c('c');
            lg_op('<', '=');
            lg_w(L_MAX128);
            lg_req_end();
        }
        lg_ind(1);
        lg_w(L_LET);
        lg_name('v', lg_nlet);
        lg_nlet = wadd(lg_nlet, 1);
        lg_op('=', 0);
        lg_c('c');
        lg_op('*', 0);
        lg_c('b');
        lg_end();
        return 0;
    }
    if r == 8 {
        let v = lg_nlet;
        lg_nlet = wadd(lg_nlet, 1);
        lg_ind(1);
        lg_w(L_LET);
        lg_name('v', v);
        lg_op('=', 0);
        lg_c('c');
        lg_op('/', 0);
        lg_bp1();
        lg_end();
        lg_req();
        lg_name('v', v);
        lg_op('*', 0);
        lg_bp1();
        lg_op('<', '=');
        lg_c('c');
        lg_req_end();
        return 0;
    }
    lg_req();
    lg_cond();
    lg_req_end();
    return 0;
}

fn lg_program(s: u64) -> u64 {
    tg_init();
    lg_init();
    tg_rs = s;
    tg_pn = 0;
    lg_ph = 0;
    lg_nerr = 0;
    let dr = 8 + (tg_below(40) & 63);
    if tg_stress != 0 {
        dr = dr * 10;
    }
    lg_drop = dr;
    lg_w(L_HEAD);
    let k = 0;
    while k < 3 fuel 3 {
        lg_w(L_CONST);
        lg_dec(k);
        lg_w(L_CTY);
        if k == 0 {
            lg_dec(tg_below(1000) + 1);
        } else {
            lg_dec(tg_val() | 1);
        }
        lg_end();
        k = k + 1;
    }
    if tg_ch(3, 4) {
        lg_w(L_INV0);
    }
    if tg_ch(1, 2) {
        lg_w(L_INV1);
    }
    let nops = (tg_below(4) & 3) + 1;
    let o = 0;
    while o < nops fuel 4 {
        lg_w(L_OP);
        lg_dec(o);
        lg_w(L_PARAMS);
        lg_nlet = 0;
        lg_nx = 0;
        lg_fn = 0;
        let na = (tg_below(6) & 7) + 1;
        if tg_stress != 0 {
            na = (tg_below(40) & 63) + 1;
        }
        let i = 0;
        while i < na && i < 40 fuel 40 {
            lg_action();
            i = i + 1;
        }
        i = 0;
        while i < lg_fn fuel LG_FCAP {
            tg_c1(lg_fx[i]);
            i = i + 1;
        }
        tg_c1('}');
        tg_c1(10);
        o = o + 1;
    }
    return 0;
}
