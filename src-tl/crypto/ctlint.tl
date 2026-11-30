// ctlint: a constant-time lint for tl0 sources (build: tlc build0 rt.tl
// crypto/ctlint.tl -o ctlint; run: cat FILES | ctlint). It checks every
// function whose name starts with ct_ and prints one line per violation:
// "ctlint: <fn> line <n>: <rule>", then a summary; the exit code is 1 when
// any rule is broken.
//
// Model. A value is public when it is computed only from number literals,
// consts, public globals, loop counters, public parameters, public locals
// and bufaddr(global); everything else (array reads, call results, other
// parameters and locals) may be secret. Parameters are secret unless the
// comment line right before the fn says "// ct-public: a b ..." (slot
// numbers, offsets, lengths); a global var is public when a
// "// ct-public: ..." line comes right before it (fill counters, flags).
//
// Annotations (comment lines):
//   // ct-entry        before a fn (with or without a ct-public line): the
//                      public shell around secret work, checked like a ct_
//                      function except that if, else, break, continue, &&,
//                      || and return anywhere are allowed on public
//                      conditions, and a loop condition need only be public
//   // ct-declassify: why   before a let or assignment: its value is
//                      published on purpose (a verification verdict);
//                      before an if in a ct-entry shell: its condition is
//                      (as in crypto/cttaint.tl, which then still follows
//                      what the calls before it wrote)
//   // ct-trusted: why  before a statement: it may call functions outside
//                      the checked ones (public table setup, the SHA-NI
//                      JIT); counted in the summary
//   // ct-require: f g  each name must be a ct_ or ct-entry function (no
//                      hand list uses it any more: crypto/cttaint.tl
//                      derives the secret-handling functions from the
//                      declared secrets)
//
// Rules inside ct_ (and ct-entry) functions:
//   branch     no if, &&, ||, break or continue
//   return     a single return, as the last statement
//   loop       while COUNTER < PUBLIC fuel N, COUNTER a public local
//   index      every a[e] has a public e (no secret-dependent addresses)
//   div        / and % only on public operands (div time depends on data)
//   addr       load64/load8/store64/store8 addresses are public
//   call       calls only ct_ and ct-entry functions and wadd wsub wmul neg
//              load64 load8 store64 store8 mulhi adc sbb carry rotl rotr not
//              bufaddr (mulhi..not are the selfhost4 compiler's
//              branch-free intrinsics)
//   taint      a ct-public parameter or public global is never assigned a
//              secret value
//   pubarg     an argument in a callee's ct-public position is public (the
//              callee's loop bounds and addresses depend on it)
//   require    see ct-require
// A local is public when every assignment to it is public (a greatest fixed
// point, flow-insensitive), so "let c = 0; c = a[i];" makes c secret.
//
// tl0's checked + - * and bounds checks compile to never-taken branches to a
// trap, so they do not make timing depend on data while no trap fires.

const MAXT = 1048576;
const T_ID = 1;
const T_NUM = 2;
const T_P = 3;
const T_STR = 4;
const T_ANN = 5;
const T_ENTRY = 6;
const T_DECL = 7;
const T_REQ = 8;
const T_TRUST = 9;
const MAXP = 4096;
const MAXSIG = 8192;
// A token ends at most two bytes past the source (an unterminated string
// ending in a backslash), so token positions stay at most MAXPOS.
const MAXPOS = 16777218;
// Recursion depth budget of pub_range and check_expr: the runtime's call
// depth limit (x86.tl's ASM_MAX_DEPTH), which traps first.
const CT_REC = 10000;

// The token arrays: 8 slots past MAXT, so the look-ahead t + 1 .. t + 3 of
// a token t < MAXT reads zeros there, as it does for any token past nt.
var tk: [u64; MAXT + 8];
@range(MAXPOS) var ts: [u64; MAXT + 8];
@range(MAXPOS) var te: [u64; MAXT + 8];
var tl: [u64; MAXT + 8];
@capacity(MAXT, fatal) var nt: u64;
var pub_s: [u64; MAXP];
var pub_e: [u64; MAXP];
var pub_pin: [u64; MAXP];
@capacity(MAXP, fatal) var npub: u64;
var con_s: [u64; MAXP];
var con_e: [u64; MAXP];
var con_var: [u64; MAXP];
@capacity(MAXP, fatal) var ncon: u64;
var cur_fn: u64;
var nviol: u64;
var nfn: u64;
var line: u64;
// Signatures of the checked functions (ct_ and ct-entry): name, the bit
// mask of ct-public parameter positions, and 1 for ct-entry.
var sig_s: [u64; MAXSIG];
var sig_e: [u64; MAXSIG];
var sig_mask: [u64; MAXSIG];
var sig_entry: [u64; MAXSIG];
@capacity(MAXSIG, fatal) var nsig: u64;
var cur_entry: u64;
var trust: u64;
var ntrust: u64;
var nentry: u64;

fn is_alpha(c: u64) -> u64 {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

fn is_digit(c: u64) -> u64 {
    return c >= '0' && c <= '9';
}

fn push_tok(k: u64, s: u64, e: u64) -> u64 {
    // (a token never ends before it starts or past MAXPOS)
    if nt >= MAXT || s > e || e > MAXPOS {
        exit(6);
    }
    tk[nt] = k;
    ts[nt] = s;
    te[nt] = e;
    tl[nt] = line;
    nt = nt + 1;
    return 0;
}

// The annotation words, at the offsets AN_*.
var anns: [u8; 64] = " ct-public:  ct-require:  ct-declassify ct-entry ct-trusted: ";
const AN_PUBLIC = 0;
const AN_REQUIRE = 12;
const AN_DECL = 25;
const AN_ENTRY = 39;
const AN_TRUST = 48;

// src[i..i + n] is anns[k..k + n].
fn ann_at(i: u64, k: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 64 {
        if at(i + j) != anns[k + j] {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

fn lex_all() -> u64 {
    line = 1;
    let i = 0;
    // every step moves i forward, so steps stays below len
    let steps = 0;
    while i < len && steps < MAX_SRC fuel MAX_SRC {
        steps = steps + 1;
        let c = src[i];
        if c == '\n' {
            line = wadd(line, 1);
            i = i + 1;
        } else if c == ' ' || c == '\t' || c == '\r' {
            i = i + 1;
        } else if c == '/' && at(i + 1) == '/' {
            let s = i;
            while i < len && src[i] != '\n' fuel MAX_SRC {
                i = i + 1;
            }
            // "// ct-public:", "// ct-entry", "// ct-declassify" and
            // "// ct-require:" annotations become tokens.
            if ann_at(s + 2, AN_PUBLIC, 11) {
                push_tok(T_ANN, s + 13, i);
            } else if ann_at(s + 2, AN_REQUIRE, 12) {
                push_tok(T_REQ, s + 14, i);
            } else if ann_at(s + 2, AN_DECL, 13) {
                push_tok(T_DECL, s, i);
            } else if ann_at(s + 2, AN_ENTRY, 9) && (s + 11 >= i || at(s + 11) == ' ') {
                push_tok(T_ENTRY, s, i);
            } else if ann_at(s + 2, AN_TRUST, 13) && s + 15 < i {
                push_tok(T_TRUST, s, i);
            }
        } else if c == '@' {
            // An attribute (@slots(...), @trusted("..."), @total) says
            // nothing about constant time: skipped, so that a ct-public
            // annotation still reaches the fn after it.
            i = i + 1;
            while i < len && (is_alpha(src[i]) || is_digit(src[i])) fuel MAX_SRC {
                i = i + 1;
            }
            if i < len && src[i] == '(' {
                let depth = 0;
                let n = 0;
                while i < len && n < MAX_SRC fuel MAX_SRC {
                    n = n + 1;
                    let a = src[i];
                    if a == '"' {
                        i = i + 1;
                        while i < len && src[i] != '"' fuel MAX_SRC {
                            i = i + 1;
                        }
                    } else if a == '(' {
                        depth = wadd(depth, 1);
                    } else if a == ')' {
                        // depth >= 1: the first byte was the opener
                        if depth <= 1 {
                            i = i + 1;
                            break;
                        }
                        depth = depth - 1;
                    } else if a == '\n' {
                        line = wadd(line, 1);
                    }
                    i = i + 1;
                }
            }
        } else if is_alpha(c) {
            let s = i;
            while i < len && (is_alpha(src[i]) || is_digit(src[i])) fuel MAX_SRC {
                i = i + 1;
            }
            push_tok(T_ID, s, i);
        } else if is_digit(c) {
            let s = i;
            while i < len && (is_alpha(src[i]) || is_digit(src[i])) fuel MAX_SRC {
                i = i + 1;
            }
            push_tok(T_NUM, s, i);
        } else if c == '"' || c == 39 {
            let s = i;
            i = i + 1;
            let n = 0;
            while i < len && src[i] != c && n < MAX_SRC fuel MAX_SRC {
                n = n + 1;
                if src[i] == 92 {
                    i = i + 1;
                }
                i = i + 1;
            }
            i = i + 1;
            if c == 39 {
                push_tok(T_NUM, s, i);
            } else {
                push_tok(T_STR, s, i);
            }
        } else {
            let d = at(i + 1);
            if (d == '=' && (c == '=' || c == '!' || c == '<' || c == '>')) || (c == '&' && d == '&') || (c == '|' && d == '|') || (c == '<' && d == '<') || (c == '>' && d == '>') {
                push_tok(T_P, i, i + 2);
                i = i + 2;
            } else {
                push_tok(T_P, i, i + 1);
                i = i + 1;
            }
        }
    }
    return 0;
}

// Token t is the punctuation (or keyword) of one or two chars a b (b = 0
// for one char).
fn is_p(t: u64, a: u64, b: u64) -> u64 {
    if t >= nt || tk[t] != T_P {
        return 0;
    }
    let s = ts[t];
    if b == 0 {
        return te[t] == s + 1 && at(s) == a;
    }
    return te[t] == s + 2 && at(s) == a && at(s + 1) == b;
}

// Token t's start, end and kind, and the kind of the token before it (0
// past the token arrays, as past nt, and before the first token).
fn tsa(t: u64) -> u64 {
    if t < MAXT + 8 {
        return ts[t];
    }
    return 0;
}

fn tea(t: u64) -> u64 {
    if t < MAXT + 8 {
        return te[t];
    }
    return 0;
}

fn tka(t: u64) -> u64 {
    if t < MAXT + 8 {
        return tk[t];
    }
    return 0;
}

fn tk_before(t: u64) -> u64 {
    if t == 0 {
        return 0;
    }
    return tka(t - 1);
}

// Source spans s1..e1 and s2..e2 (s <= e <= MAXPOS) hold the same bytes.
fn same(s1: u64, e1: u64, s2: u64, e2: u64) -> u64 {
    if s1 > e1 || s2 > e2 || e1 > MAXPOS || e2 > MAXPOS {
        return 0;
    }
    let n = e1 - s1;
    if n != e2 - s2 {
        return 0;
    }
    let i = 0;
    while i < n fuel MAXPOS {
        if at(s1 + i) != at(s2 + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

var kw: [u8; 256] = "if while fuel return break continue let fn const var struct else wadd wsub wmul neg load64 load8 store64 store8 mulhi adc sbb carry rotl rotr not bufaddr ";

// Is identifier token t the word w, given as a run of kw[ws..we]?
fn id_is(t: u64, w: u64) -> u64 {
    if t >= nt || tk[t] != T_ID {
        return 0;
    }
    // w-th word of kw
    let i = 0;
    let k = 0;
    while i < 255 && k < w fuel 255 {
        if kw[i] == ' ' {
            k = k + 1;
        }
        i = i + 1;
    }
    let s = ts[t];
    let e = te[t];
    if s > e || e - s > 255 {
        return 0;
    }
    // m: the word's end; past kw's last byte no word is this long (kw
    // ends in zeros, which no identifier byte matches)
    let m = i + (e - s);
    if m > 255 {
        return 0;
    }
    let j = i;
    let p = s;
    while j < m fuel 256 {
        if kw[j] != at(p) {
            return 0;
        }
        j = j + 1;
        p = wadd(p, 1);
    }
    return kw[m] == ' ';
}

const W_IF = 0;
const W_WHILE = 1;
const W_FUEL = 2;
const W_RETURN = 3;
const W_BREAK = 4;
const W_CONTINUE = 5;
const W_LET = 6;
const W_FN = 7;
const W_CONST = 8;
const W_VAR = 9;
const W_ELSE = 11;
const W_WADD = 12;
const W_STORE8 = 19;
const W_LOAD64 = 16;
const W_NOT = 26;
const W_BUFADDR = 27;

fn is_pub_id(t: u64) -> u64 {
    let i = 0;
    while i < npub fuel MAXP {
        if same(tsa(t), tea(t), pub_s[i], pub_e[i]) {
            return 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < ncon fuel MAXP {
        if same(tsa(t), tea(t), con_s[i], con_e[i]) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Is identifier t a global var declared after a "// ct-public" line?
fn is_pub_var(t: u64) -> u64 {
    let i = 0;
    while i < ncon fuel MAXP {
        if con_var[i] && same(tsa(t), tea(t), con_s[i], con_e[i]) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn add_pub(t: u64) -> u64 {
    if is_pub_id(t) {
        return 0;
    }
    if npub == MAXP {
        exit(7);
    }
    pub_s[npub] = tsa(t);
    pub_e[npub] = tea(t);
    pub_pin[npub] = 0;
    npub = npub + 1;
    return 0;
}

// Drop identifier t from the public locals; a pinned (ct-public) parameter
// that gets a secret value is a taint violation.
fn drop_pub(t: u64) -> u64 {
    let i = 0;
    while i < npub fuel MAXP {
        if same(tsa(t), tea(t), pub_s[i], pub_e[i]) {
            if pub_pin[i] {
                viol(t, R_TAINT);
            }
            npub = npub - 1;
            pub_s[i] = pub_s[npub];
            pub_e[i] = pub_e[npub];
            pub_pin[i] = pub_pin[npub];
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The statement-start assignment at t: returns the first RHS token, or 0
// when t starts no assignment ("let x = e;" or "x = e;").
fn assign_rhs(t: u64, body: u64) -> u64 {
    if id_is(t, W_LET) {
        let r = t + 2;
        let k = 0;
        while k < 8 && r < nt && !is_p(r, '=', 0) fuel 8 {
            r = r + 1;
            k = k + 1;
        }
        return r + 1;
    }
    if t >= 1 && tka(t) == T_ID && is_p(t + 1, '=', 0) && (t == body + 1 || is_p(t - 1, ';', 0) || is_p(t - 1, '{', 0) || is_p(t - 1, '}', 0) || tka(t - 1) == T_DECL) {
        return t + 2;
    }
    return 0;
}

// Flow-insensitive taint: a local is public when every assignment to it is
// public, computed as a greatest fixed point from "all lets public". An
// assignment right after a "// ct-declassify" line counts as public: the
// value is published on purpose (a verification result, say).
fn prepass(body: u64, end: u64) -> u64 {
    let t = body + 1;
    while t < end && t < MAXT fuel MAXT {
        if id_is(t, W_LET) {
            add_pub(t + 1);
        }
        t = t + 1;
    }
    // each round that changes drops a public local (at most MAXP)
    let changed = 1;
    let rounds = 0;
    while changed && rounds < 4097 fuel 4097 {
        rounds = rounds + 1;
        changed = 0;
        t = body + 1;
        while t < end && t < MAXT fuel MAXT {
            let r = assign_rhs(t, body);
            if r != 0 {
                let x = t;
                if id_is(t, W_LET) {
                    x = t + 1;
                }
                if is_pub_id(x) && tk_before(t) != T_DECL && !pub_range(r, stmt_end(r)) {
                    // a public global stays public (its stores are checked
                    // as taint); a local turns secret
                    if drop_pub(x) {
                        changed = 1;
                    }
                }
            }
            t = t + 1;
        }
    }
    return 0;
}

// Tokens a..b (exclusive) form a public expression.
fn pub_range(a: u64, b: u64) -> u64 {
    return pub_range_d(CT_REC, a, b);
}

// pub_range within dep nested brackets (b <= nt; every step moves t on).
@rec(CT_REC) fn pub_range_d(dep: u64, a: u64, b: u64) -> u64 {
    if dep == 0 {
        return 0;
    }
    let t = a;
    let n = 0;
    while t < b && t < MAXT && n < MAXT fuel MAXT {
        n = n + 1;
        if tk[t] == T_ID {
            if id_is(t, W_BUFADDR) && is_p(t + 1, '(', 0) && tk[t + 2] == T_ID && is_p(t + 3, ')', 0) {
                // the address of a global buffer is public
                t = t + 3;
            } else if is_p(t + 1, '[', 0) && is_pub_var(t) {
                let c = group_close(t + 1);
                if !pub_range_d(dep - 1, t + 2, c) {
                    return 0;
                }
                t = c;
            } else if is_p(t + 1, '(', 0) || is_p(t + 1, '[', 0) {
                return 0;
            } else if !is_pub_id(t) {
                return 0;
            }
        } else if tk[t] == T_STR {
            return 0;
        }
        t = t + 1;
    }
    return 1;
}

fn put_tok(t: u64) -> u64 {
    return put_src(ts[t], te[t]);
}

fn viol(t: u64, rule: u64) -> u64 {
    nviol = wadd(nviol, 1);
    let ln = 0;
    if t < MAXT + 8 {
        ln = tl[t];
    }
    put('c');
    put('t');
    put('l');
    put('i');
    put('n');
    put('t');
    put(':');
    put(' ');
    put_tok(cur_fn);
    put(' ');
    put('l');
    put('i');
    put('n');
    put('e');
    put(' ');
    put_num(ln);
    put(':');
    put(' ');
    put_word(rule);
    put('\n');
    return 0;
}

var rules: [u8; 128] = "branch return loop index div addr call taint pubarg require ";

fn put_word(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while i < 127 && k < w fuel 127 {
        if rules[i] == ' ' {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 127 && rules[i] != ' ' fuel 127 {
        put(rules[i]);
        i = i + 1;
    }
    return 0;
}

const R_BRANCH = 0;
const R_RETURN = 1;
const R_LOOP = 2;
const R_INDEX = 3;
const R_DIV = 4;
const R_ADDR = 5;
const R_CALL = 6;
const R_TAINT = 7;
const R_PUBARG = 8;
const R_REQUIRE = 9;

// The token after the matching closer of the opener at t.
fn skip_group(t: u64) -> u64 {
    let d = 0;
    let i = t;
    while i < nt fuel MAXT {
        if is_p(i, '(', 0) || is_p(i, '[', 0) || is_p(i, '{', 0) {
            d = wadd(d, 1);
        } else if is_p(i, ')', 0) || is_p(i, ']', 0) || is_p(i, '}', 0) {
            // d >= 1 when t is an opener
            if d <= 1 {
                return i + 1;
            }
            d = d - 1;
        }
        i = i + 1;
    }
    return nt;
}

// The closer of the opener at t (skip_group(t) - 1; nt - 1 when unclosed).
fn group_close(t: u64) -> u64 {
    let e = skip_group(t);
    if e == 0 {
        return 0;
    }
    return e - 1;
}

// The index of the next ';' at depth 0 from t.
fn stmt_end(t: u64) -> u64 {
    let i = t;
    let n = 0;
    while i < nt && n < MAXT fuel MAXT {
        n = n + 1;
        if is_p(i, ';', 0) {
            return i;
        }
        if is_p(i, '(', 0) || is_p(i, '[', 0) {
            i = skip_group(i);
        } else {
            i = i + 1;
        }
    }
    return nt;
}

fn starts_ct(t: u64) -> u64 {
    let s = tsa(t);
    if s > MAXPOS {
        return 0;
    }
    return tea(t) > s + 3 && at(s) == 'c' && at(s + 1) == 't' && at(s + 2) == '_';
}

fn allowed_intrinsic(t: u64) -> u64 {
    let w = W_WADD;
    while w <= W_BUFADDR fuel 32 {
        if id_is(t, w) {
            return 1;
        }
        w = w + 1;
    }
    return 0;
}

// Check the expression tokens a..b for index, div, call, addr and pubarg
// rules; pub_stmt says the whole statement is public (div then allowed),
// logic that && and || are allowed (a ct-entry condition already public).
fn check_expr(a: u64, b: u64, pub_stmt: u64, logic: u64) -> u64 {
    return check_expr_d(CT_REC, a, b, pub_stmt, logic);
}

// check_expr within dep nested calls (b <= nt; every step moves t on).
@rec(CT_REC) fn check_expr_d(dep: u64, a: u64, b: u64, pub_stmt: u64, logic: u64) -> u64 {
    if dep == 0 {
        return 0;
    }
    let t = a;
    let n = 0;
    while t < b && t < MAXT && n < MAXT fuel MAXT {
        n = n + 1;
        if (is_p(t, '&', '&') || is_p(t, '|', '|')) && !logic {
            viol(t, R_BRANCH);
        }
        if (is_p(t, '/', 0) || is_p(t, '%', 0)) && !pub_stmt {
            viol(t, R_DIV);
        }
        if is_p(t, '[', 0) {
            let c = group_close(t);
            if !pub_range(t + 1, c) {
                viol(t, R_INDEX);
            }
            t = c + 1;
        } else if tk[t] == T_ID && is_p(t + 1, '(', 0) {
            // ce: the call's ')'
            let ce = group_close(t + 1);
            let g = find_sig(t);
            if g == nsig && !starts_ct(t) && !allowed_intrinsic(t) && !trust {
                viol(t, R_CALL);
            }
            if g < nsig {
                check_args(t, g, ce);
            }
            if id_is(t, W_LOAD64) || id_is(t, W_LOAD64 + 1) || id_is(t, W_LOAD64 + 2) || id_is(t, W_STORE8) {
                // the first argument is the address
                let c = t + 2;
                let k = 0;
                while c < ce && !is_p(c, ',', 0) && k < MAXT fuel MAXT {
                    k = k + 1;
                    if is_p(c, '(', 0) || is_p(c, '[', 0) {
                        c = skip_group(c);
                    } else {
                        c = c + 1;
                    }
                }
                if !pub_range(t + 2, c) {
                    viol(t, R_ADDR);
                }
            }
            check_expr_d(dep - 1, t + 2, ce, pub_stmt, logic);
            t = ce + 1;
        } else {
            t = t + 1;
        }
    }
    return 0;
}

var ab_entry: u64;

// The ct-public annotation token among the annotations right before "fn"
// (token f - 1), or 0; ab_entry = 1 when "// ct-entry" is among them.
fn ann_before(f: u64) -> u64 {
    ab_entry = 0;
    let a = 0;
    if f == 0 {
        return 0;
    }
    let k = f - 1;
    let n = 0;
    while n < 4 && k >= 1 && (tka(k - 1) == T_ANN || tka(k - 1) == T_ENTRY) fuel 4 {
        n = n + 1;
        k = k - 1;
        if tka(k) == T_ANN {
            a = k;
        } else {
            ab_entry = 1;
        }
    }
    return a;
}

// Does annotation token a name identifier token p?
fn ann_names(a: u64, p: u64) -> u64 {
    let s = tsa(a);
    let end = tea(a);
    if end > MAXPOS {
        return 0;
    }
    // every step moves s past a word and its separator
    let n = 0;
    while s < end && n < MAXPOS fuel MAXPOS {
        n = n + 1;
        let e = s;
        while e < end && (is_alpha(at(e)) || is_digit(at(e))) fuel MAXPOS {
            e = e + 1;
        }
        if e > s && same(s, e, tsa(p), tea(p)) {
            return 1;
        }
        s = e + 1;
    }
    return 0;
}

// Bit k set when parameter k of the fn named by token f is in annotation a.
fn pub_mask(f: u64, a: u64) -> u64 {
    if a == 0 {
        return 0;
    }
    let m = 0;
    let k = 0;
    let p = f + 2;
    let close = group_close(f + 1);
    while p < close && p < MAXT fuel MAXT {
        if tk[p] == T_ID && is_p(p + 1, ':', 0) {
            if k < 64 && ann_names(a, p) {
                m = m | (1 << k);
            }
            k = wadd(k, 1);
        }
        p = p + 1;
    }
    return m;
}

// The signature of the checked function named like token t, or nsig.
fn find_sig(t: u64) -> u64 {
    let g = 0;
    while g < nsig fuel MAXSIG {
        if same(tsa(t), tea(t), sig_s[g], sig_e[g]) {
            return g;
        }
        g = g + 1;
    }
    return nsig;
}

// The call of signature g whose name is token t (its ')' is token ce):
// every argument in a ct-public position of the callee is public.
fn check_args(t: u64, g: u64, ce: u64) -> u64 {
    if g >= MAXSIG {
        return 0;
    }
    let m = sig_mask[g];
    if m == 0 {
        return 0;
    }
    let k = 0;
    let a = t + 2;
    // every step moves a past an argument (ce <= nt)
    let n = 0;
    while a < ce && n < MAXT fuel MAXT {
        n = n + 1;
        let b = a;
        let j = 0;
        while b < ce && !is_p(b, ',', 0) && j < MAXT fuel MAXT {
            j = j + 1;
            if is_p(b, '(', 0) || is_p(b, '[', 0) {
                b = skip_group(b);
            } else {
                b = b + 1;
            }
        }
        if k < 64 && ((m >> k) & 1) == 1 && !pub_range(a, b) {
            viol(a, R_PUBARG);
        }
        k = wadd(k, 1);
        a = wadd(b, 1);
    }
    return 0;
}

// The token index of the '{' that opens the block of the if at t.
fn cond_end(t: u64) -> u64 {
    let i = t + 1;
    let n = 0;
    while i < nt && !is_p(i, '{', 0) && n < MAXT fuel MAXT {
        n = n + 1;
        if is_p(i, '(', 0) || is_p(i, '[', 0) {
            i = skip_group(i);
        } else {
            i = i + 1;
        }
    }
    return i;
}

// Check the function whose name is token f (a ct_ function, or a ct-entry
// one when entry is 1); returns the token after it.
//
// A ct-entry function is the public shell around secret work (a signing
// entry point hashing a key, an AEAD open): the same rules, except that if,
// else, break, continue, && and || are allowed on public conditions, a loop
// condition need only be public, and return may appear anywhere.
fn check_fn(f: u64, entry: u64) -> u64 {
    cur_fn = f;
    cur_entry = entry;
    nfn = wadd(nfn, 1);
    nentry = wadd(nentry, entry);
    npub = 0;
    // parameters named by a ct-public annotation right before "fn"
    let a = ann_before(f);
    if a != 0 {
        let p = f + 2;
        let close = group_close(f + 1);
        while p < close && p < MAXT fuel MAXT {
            if tk[p] == T_ID && is_p(p + 1, ':', 0) && ann_names(a, p) {
                add_pub(p);
                // npub >= 1: p is (now) public
                if npub >= 1 {
                    pub_pin[npub - 1] = 1;
                }
            }
            p = p + 1;
        }
    }
    let body = skip_group(f + 1);
    while body < nt && !is_p(body, '{', 0) fuel MAXT {
        body = body + 1;
    }
    let end = group_close(body);
    prepass(body, end);
    let t = body + 1;
    let returns = 0;
    // every step moves t on (end < nt)
    let n = 0;
    while t < end && t < MAXT && n < MAXT fuel MAXT {
        n = n + 1;
        trust = tk_before(t) == T_TRUST;
        ntrust = wadd(ntrust, trust);
        if is_p(t, '{', 0) || is_p(t, '}', 0) || tk[t] == T_DECL || tk[t] == T_ANN || tk[t] == T_ENTRY || tk[t] == T_REQ || tk[t] == T_TRUST {
            ntrust = wsub(ntrust, trust);
            t = t + 1;
        } else if entry && id_is(t, W_IF) {
            let c = cond_end(t);
            // (a declassified condition: a verdict the shell returns)
            if !pub_range(t + 1, c) && tk_before(t) != T_DECL {
                viol(t, R_BRANCH);
            }
            check_expr(t + 1, c, 1, 1);
            t = c;
        } else if entry && (id_is(t, W_ELSE) || id_is(t, W_BREAK) || id_is(t, W_CONTINUE)) {
            t = t + 1;
        } else if id_is(t, W_IF) || id_is(t, W_ELSE) || id_is(t, W_BREAK) || id_is(t, W_CONTINUE) {
            viol(t, R_BRANCH);
            t = t + 1;
        } else if id_is(t, W_WHILE) {
            let fu = t + 1;
            while fu < end && fu < MAXT && !id_is(fu, W_FUEL) fuel MAXT {
                fu = fu + 1;
            }
            if entry {
                if !pub_range(t + 1, fu) {
                    viol(t, R_LOOP);
                }
            } else if !(tk[t + 1] == T_ID && is_pub_id(t + 1) && is_p(t + 2, '<', 0) && pub_range(t + 3, fu)) {
                viol(t, R_LOOP);
            }
            check_expr(t + 1, fu, 1, entry);
            t = fu + 2;
        } else if id_is(t, W_RETURN) {
            let e = stmt_end(t);
            returns = wadd(returns, 1);
            if e + 1 != end && !entry {
                viol(t, R_RETURN);
            }
            check_expr(t + 1, e, 0, 0);
            t = e + 1;
        } else if id_is(t, W_LET) {
            let e = stmt_end(t);
            let rhs = t + 2;
            let k = 0;
            while k < 8 && rhs < e && !is_p(rhs, '=', 0) fuel 8 {
                rhs = rhs + 1;
                k = k + 1;
            }
            check_expr(rhs + 1, e, is_pub_id(t + 1) && tk_before(t) != T_DECL, 0);
            t = e + 1;
        } else {
            let e = stmt_end(t);
            let lhs = t + 1;
            if tk[t] == T_ID && is_p(t + 1, '[', 0) {
                lhs = skip_group(t + 1);
            }
            if tk[t] == T_ID && is_p(lhs, '=', 0) && is_pub_var(t) && tk_before(t) != T_DECL && (!pub_range(lhs + 1, e) || !pub_range(t + 1, lhs)) {
                viol(t, R_TAINT);
            }
            if tk[t] == T_ID && is_p(t + 1, '=', 0) {
                check_expr(t + 2, e, is_pub_id(t) && tk_before(t) != T_DECL, 0);
            } else {
                check_expr(t, e, 0, 0);
            }
            t = e + 1;
        }
    }
    if returns != 1 && !entry {
        viol(end, R_RETURN);
    }
    return end + 1;
}

// The messages of check_required, each ending in a zero byte, at MSG_*.
var msgs: [u8; 64] = "ctlint: require \0: not a ct_ or ct-entry function\n";
const MSG_REQ = 0;
const MSG_UNCHK = 17;

// msgs from offset o to its zero byte.
fn put_msg(o: u64) -> u64 {
    let i = o;
    while i < 63 && msgs[i] != 0 fuel 64 {
        put(msgs[i]);
        i = i + 1;
    }
    return 0;
}

// Every name of the "// ct-require:" lines is a checked function: the
// secret-handling entry points stay inside the lint whatever they are
// renamed to.
fn check_required() -> u64 {
    let t = 0;
    while t < nt fuel MAXT {
        if tk[t] == T_REQ {
            let s = ts[t];
            let end = te[t];
            // every step moves s past a word and its separator
            let n = 0;
            while s < end && n < MAXPOS fuel MAXPOS {
                n = n + 1;
                let e = s;
                while e < end && (is_alpha(at(e)) || is_digit(at(e))) fuel MAXPOS {
                    e = e + 1;
                }
                if e > s {
                    let g = 0;
                    let found = 0;
                    while g < nsig fuel MAXSIG {
                        if same(s, e, sig_s[g], sig_e[g]) {
                            found = 1;
                        }
                        g = g + 1;
                    }
                    if !found {
                        nviol = wadd(nviol, 1);
                        put_msg(MSG_REQ);
                        put_src(s, e);
                        put_msg(MSG_UNCHK);
                    }
                }
                s = e + 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

fn main() -> u64 {
    read_all();
    lex_all();
    // consts are public everywhere
    let t = 0;
    while t < nt fuel MAXT {
        // so are globals declared right after a "// ct-public" line
        // (counters, flags, lengths); a checked function storing a secret
        // in one is a taint violation
        let pv = id_is(t, W_VAR) && t >= 1 && tk[t - 1] == T_ANN;
        if (id_is(t, W_CONST) || pv) && t + 1 < nt && tk[t + 1] == T_ID {
            if ncon == MAXP {
                exit(9);
            }
            con_s[ncon] = ts[t + 1];
            con_e[ncon] = te[t + 1];
            con_var[ncon] = pv;
            ncon = ncon + 1;
        }
        t = t + 1;
    }
    // the signatures first: calls are checked against the callee's
    // ct-public parameters wherever it is defined
    t = 0;
    while t < nt fuel MAXT {
        if id_is(t, W_FN) && t + 1 < nt && tk[t + 1] == T_ID {
            let a = ann_before(t + 1);
            if starts_ct(t + 1) || ab_entry {
                if nsig == MAXSIG {
                    exit(8);
                }
                sig_s[nsig] = ts[t + 1];
                sig_e[nsig] = te[t + 1];
                sig_mask[nsig] = pub_mask(t + 1, a);
                sig_entry[nsig] = ab_entry;
                nsig = nsig + 1;
            }
        }
        t = t + 1;
    }
    t = 0;
    // every step moves t on (check_fn returns past the fn's body)
    let n = 0;
    while t < nt && n < MAXT fuel MAXT {
        n = n + 1;
        if id_is(t, W_FN) && t + 1 < nt && tk[t + 1] == T_ID {
            ann_before(t + 1);
            if starts_ct(t + 1) || ab_entry {
                t = check_fn(t + 1, ab_entry && !starts_ct(t + 1));
            } else {
                t = t + 1;
            }
        } else {
            t = t + 1;
        }
    }
    check_required();
    put('c');
    put('t');
    put('l');
    put('i');
    put('n');
    put('t');
    put(':');
    put(' ');
    put_num(nfn);
    put(' ');
    put('f');
    put('n');
    put(' ');
    if ntrust != 0 {
        put_num(ntrust);
        put(' ');
        put('t');
        put('r');
        put('u');
        put('s');
        put('t');
        put('e');
        put('d');
        put(' ');
    }
    if nentry != 0 {
        put_num(nentry);
        put(' ');
        put('e');
        put('n');
        put('t');
        put('r');
        put('y');
        put(' ');
    }
    put_num(nviol);
    put(' ');
    put('v');
    put('\n');
    flush();
    if nviol != 0 {
        return 1;
    }
    return 0;
}
@kinds("outside the node: compares its T_ kinds as numbers");
