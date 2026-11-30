// The tl-ledger parser in tl0 (built from rt.tl u256.tl lex.tl parse.tl and a driver,
// drivers/parse.tl):
// a port of src/parse.rs that reads a .tl file on stdin and prints its
// canonical AST dump, the format of tempolang::ast::Program::dump. The AST
// is flat: fixed tables of states, invariants, ops, parameters, locals,
// statements (linked by next), atoms (each condition a contiguous run) and
// expressions (literals in the U256 limb pool, slot = expression id), plus
// constants, guards (resolved per op after all ops, as resolve_guards) and
// each op's key terms (constants and cells used as map keys). On the
// first error it prints "error <kind> <line>" and exits 1, like parse().

// PA_TOKS1, PA_TOKS3, PA_UWORDS, PA_SRC4: guard bounds as named consts (check0 reads a const, not an expression, in a condition).
const PA_TOKS1 = MAX_TOKS - 1;
const PA_TOKS3 = MAX_TOKS - 3;
const PA_UWORDS = U_LIMBS / 4;
const PA_SRC4 = MAX_SRC - 4;
const PA_SRC8 = MAX_SRC - 8;

const MAX_STATES = 64;
const MAX_CONSTS = 16;
// Key terms per op: 8, or 16 under 'ledger NAME lang2;' (the tm_k stride).
const MAX_TERMS = 16;
const MAX_GUARDS = 256;
const MAX_OGS = 65536;
const KEY_CONST = 256;
const KEY_CELL = 272;
// A scalar cell read as a key (Rust KeyRef::Scalar): KEY_SCALAR + s.
const KEY_SCALAR = 784;
// A key node (a map cell KEY_CELL cannot encode): KEY_NODE + n, n < MAX_KNODES.
const KEY_NODE = 848;
const MAX_KNODES = 176;
// Cell levels a key may nest: seen[ring[ptr]] is 2.
const MAX_KDEPTH = 3;
// The bound variable of a keyed invariant.
const KEY_BOUND = 254;
// The second bound variable of a two-variable keyed step invariant.
const KEY_BOUND2 = 253;
// Constant values live in the U256 limb pool at slot CN_SLOT + c.
const CN_SLOT = 65600;
const MAX_PARAMS = 12;
const MAX_LOCALS = 8;
const MAX_OPS = 4096;
// Recursion depth budget of the parser's recursive descent (block, stmt, expr, ...): the
// call-depth trap (10,000 frames, x86.tl's ASM_MAX_DEPTH) stops it first.
const PS_REC = 10000;
const MAX_INVS = 4096;
const MAX_ALL_PARAMS = 49152;
const MAX_ALL_LOCALS = 32768;
const MAX_EXPRS = 65536;
// Deeper + - * / trees are a limit error: the checker walks them by
// recursion, which would reach the call depth's trap.
const MAX_EDEPTH = 256;
const MAX_STMTS = 65536;
const MAX_ATOMS = 65536;
const NIL = 4294967295;
const NO_KEY = 255;

const K_SYNTAX = 0;
const K_NAME = 1;
const K_TYPE = 2;
const K_LIMIT = 3;

// Word ids: offsets into words. 0..15 are tl's reserved words.
const W_LEDGER = 0;
const W_STATE = 1;
const W_MAP = 2;
const W_ADDRESS = 3;
const W_U256 = 4;
const W_INVARIANT = 5;
const W_REQUIRE = 6;
const W_ELSE = 7;
const W_LET = 8;
const W_IF = 9;
const W_OP = 10;
const W_SUM = 11;
const W_MAX_U256 = 12;
const W_MAX_U128 = 13;
const N_RESERVED = 16;
const W_KIND = 16;
// Dump words.
const W_INV = 20;
const W_CONSERVE = 21;
const W_SCALAR = 22;
const W_PARAM = 23;
const W_LOCAL = 24;
const W_EXPR = 25;
const W_LIT = 26;
const W_ADD = 27;
const W_SUB = 28;
const W_CMP = 29;
const W_ADDR = 30;
const W_ASSIGN = 31;
const W_THEN = 32;
const W_END = 33;
// Reserved words added with bool, extern, guard, u64, bytes32 and const
// (34..39), and 'before' (40, not reserved).
const W_BOOL = 34;
const W_EXTERN = 35;
const W_GUARD = 36;
const W_U64 = 37;
const W_BYTES32 = 38;
const W_CONST = 39;
const W_BEFORE = 40;
const W_TRUE = 14;
const W_FALSE = 15;
// Added with lang2: u128 (41, reserved) and dump words (42..47).
const W_U128 = 41;
const W_KEYED = 42;
const W_KSUM = 43;
const W_MUL = 44;
const W_DIV = 45;
const W_NODE = 46;
const W_BOUND = 47;
// 'unless' (48, not reserved): a guard's exemption run (resolve_guards).
const W_UNLESS = 48;
const N_WORDS = 49;

var words: [u8; 512] = "ledgerstatemapaddressu256invariantrequireelseletifopsummax_u256max_u128truefalsesyntaxnametypelimitinvconservescalarparamlocalexprlitaddsubcmpaddrassignthenendboolexternguardu64bytes32constbeforeu128keyedksummuldivnodeboundunless";
var wl: [u64; N_WORDS];
var wo: [u64; N_WORDS];

var pos: u64;
var in_op: u64;

var st_s: [u64; MAX_STATES];
var st_e: [u64; MAX_STATES];
var st_kind: [u64; MAX_STATES];
var st_line: [u64; MAX_STATES];
// The call-depth limit (x86.tl's ASM_MAX_DEPTH, defined after this file) that bounds
// the parser's recursions; their @rec depth uses it.
const PS_DEPTH = 10000;

@capacity(MAX_STATES, drop) var n_states: u64;
// State flags (0/1) and key types (0 address, 1 u256 where there is no key,
// 2 u64, 3 bytes32, 4 u128).
var st_bool: [u64; MAX_STATES];
var st_ext: [u64; MAX_STATES];
var st_b32: [u64; MAX_STATES];
var st_addr: [u64; MAX_STATES];
var st_k0ty: [u64; MAX_STATES];
var st_k1ty: [u64; MAX_STATES];
// Value bound: 1 u128 (a state, map or extern declared u128), 2 u64 (an
// extern declared u64), else 0.
var st_u128: [u64; MAX_STATES];

// Key nodes (KEY_NODE + n): map cell kn_st[n][kn_k0[n]][kn_k1[n]], interned.
var kn_st: [u64; MAX_KNODES];
var kn_k0: [u64; MAX_KNODES];
var kn_k1: [u64; MAX_KNODES];
@capacity(MAX_KNODES, drop) var n_kn: u64;
@capacity(MAX_KDEPTH, drop) var kdepth: u64;

// The bound variable of the keyed invariant being parsed (kb_on).
var kb_on: u64;
var kb_s: u64;
var kb_e: u64;
var kb_ty: u64;
// The second bound variable (kb2_on), in a two-variable invariant.
var kb2_on: u64;
var kb2_s: u64;
var kb2_e: u64;
var kb2_ty: u64;

// Constants: name, type, line; the value is limb slot CN_SLOT + c.
var cn_s: [u64; MAX_CONSTS];
var cn_e: [u64; MAX_CONSTS];
var cn_ty: [u64; MAX_CONSTS];
var cn_line: [u64; MAX_CONSTS];
@capacity(MAX_CONSTS, drop) var n_consts: u64;

// Guards: name, line, condition text, guarded states (bit s), and the token
// position of the condition, parsed again per writing op.
var gd_s: [u64; MAX_GUARDS];
var gd_e: [u64; MAX_GUARDS];
var gd_line: [u64; MAX_GUARDS];
var gd_ts: [u64; MAX_GUARDS];
var gd_te: [u64; MAX_GUARDS];
var gd_mask: [u64; MAX_GUARDS];
var gd_at: [u64; MAX_GUARDS];
@capacity(MAX_GUARDS, drop) var n_guards: u64;

// Op key terms (KeyRef codes of constants and cells): op o's are
// tm_k[op_t0[o] .. op_t0[o] + op_nt[o]], op_t0[o] = o * MAX_TERMS.
var tm_k: [u64; 65536];
var cur_t0: u64;
var cur_nt: u64;

// Op guard instances: og_g (guard), og_a0/og_n (condition atom run).
var og_g: [u64; MAX_OGS];
var og_a0: [u64; MAX_OGS];
var og_n: [u64; MAX_OGS];
// Its exemption run (og_u0/og_un, og_un 0 for none): guard NAME: COND
// unless EXEMPT before ...; holds where COND or EXEMPT does.
var og_u0: [u64; MAX_OGS];
var og_un: [u64; MAX_OGS];
@capacity(MAX_OGS, drop) var n_og: u64;

var inv_s: [u64; MAX_INVS];
var inv_e: [u64; MAX_INVS];
var inv_line: [u64; MAX_INVS];
var inv_ts: [u64; MAX_INVS];
var inv_te: [u64; MAX_INVS];
var inv_kind: [u64; MAX_INVS];
var inv_a: [u64; MAX_INVS];
var inv_b: [u64; MAX_INVS];
// A two-variable keyed step invariant (inv_two, inv_vty2 its second
// variable's type; KEY_BOUND2 in its cells' second key).
var inv_two: [u64; MAX_INVS];
var inv_vty2: [u64; MAX_INVS];

// 1 if an atom from a on (the invariant's and its when's) reads a state
// that is not a cell m[a][b] of the two bound variables.
@total fn inv2_atoms(a: u64) -> u64 {
    let k = a;
    let e = n_atoms;
    while k < e && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 1 {
            return 1;
        }
        if !inv2_ok(a_y[k]) || !inv2_ok(a_z[k]) {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// Keyed invariants (inv_kind 2, or 4 a keyed step invariant): bound
// variable type and name. Kind 3 is a scalar step invariant.
var inv_vty: [u64; MAX_INVS];
var inv_vs: [u64; MAX_INVS];
var inv_ve: [u64; MAX_INVS];
@capacity(MAX_INVS, drop) var n_invs: u64;

var op_s: [u64; MAX_OPS];
var op_e: [u64; MAX_OPS];
var op_line: [u64; MAX_OPS];
var op_p0: [u64; MAX_OPS];
@range(MAX_PARAMS) var op_np: [u64; MAX_OPS];
var op_l0: [u64; MAX_OPS];
var op_nl: [u64; MAX_OPS];
var op_body: [u64; MAX_OPS];
var op_t0: [u64; MAX_OPS];
var op_nt: [u64; MAX_OPS];
var op_g0: [u64; MAX_OPS];
var op_ng: [u64; MAX_OPS];
@capacity(MAX_OPS, drop) var n_ops: u64;

var pa_s: [u64; MAX_ALL_PARAMS];
var pa_e: [u64; MAX_ALL_PARAMS];
var pa_ty: [u64; MAX_ALL_PARAMS];
@capacity(MAX_ALL_PARAMS, fatal) var n_pa: u64;
// lang3 loops. A parameter's role: 0 a scalar, 1 an array ('name: T[N]': an
// ABI T[] of at most N elements, which only a for loop reads), 2 a for
// loop's element while its body parses, 3 that element after the body (out
// of scope). pa_alen is an array's static maximum length N.
var pa_role: [u64; MAX_ALL_PARAMS];
var pa_alen: [u64; MAX_ALL_PARAMS];
const MAX_ALEN = 1048576;
// Locals out of scope (1, or 2 while a for body hides the op's earlier
// ones): a for body reads no local of the op before it, nor the op one of
// the body's after it.
var la_hid: [u64; MAX_ALL_LOCALS];
// 1 while a for body parses; the block depth (an op's body is 1).
var in_for: u64;
@capacity(PS_REC, fatal) var blk_depth: u64;
var la_s: [u64; MAX_ALL_LOCALS];
var la_e: [u64; MAX_ALL_LOCALS];
@capacity(MAX_ALL_LOCALS, fatal) var n_la: u64;
var cur_p0: u64;
@capacity(MAX_PARAMS, drop) var cur_np: u64;
var cur_l0: u64;
@capacity(MAX_LOCALS, drop) var cur_nl: u64;

// Statement kinds: 0 require, 1 let, 2 assign, 3 if.
var sk: [u64; MAX_STMTS];
var s_line: [u64; MAX_STMTS];
var s_ts: [u64; MAX_STMTS];
var s_te: [u64; MAX_STMTS];
var s_a: [u64; MAX_STMTS];
var s_b: [u64; MAX_STMTS];
var s_c: [u64; MAX_STMTS];
var s_d: [u64; MAX_STMTS];
var s_e: [u64; MAX_STMTS];
var s_f: [u64; MAX_STMTS];
var s_next: [u64; MAX_STMTS];
// A walk (statement kind 4 with s_b NIL, walk_stmt): s_wh the expression
// of its head cell, s_wn its next map's state.
var s_wh: [u64; MAX_STMTS];
var s_wn: [u64; MAX_STMTS];
@capacity(MAX_STMTS, drop) var n_stmts: u64;

// Atom kinds: 0 cmp (op, l, r), 1 addr (eq, a, b).
var ak: [u64; MAX_ATOMS];
var a_x: [u64; MAX_ATOMS];
var a_y: [u64; MAX_ATOMS];
var a_z: [u64; MAX_ATOMS];
@capacity(MAX_ATOMS, drop) var n_atoms: u64;

// Expression kinds: 0 lit, 1 param, 2 local, 3 scalar, 4 map, 5 add, 6 sub,
// 7 sum(m) (e_a the map; only in invariants).
var ek: [u64; MAX_EXPRS];
var e_a: [u64; MAX_EXPRS];
var e_b: [u64; MAX_EXPRS];
var e_c: [u64; MAX_EXPRS];
// The depth of each expression's tree (0 for a leaf), at most MAX_EDEPTH.
var e_dep: [u64; MAX_EXPRS];
@capacity(MAX_EXPRS, drop) var n_exprs: u64;

var mk0: u64;
var mk1: u64;

// Information-flow labels (flow.tl): a zone id per state and parameter (0
// public, z secret(zone z), zone z spelled zn_s[z - 1]..zn_e[z - 1]), each
// op's zone, whether it is that zone's declassifier, and its body's '{'.
const MAX_ZONES = 32;
var fl_used: u64;
var zn_s: [u64; MAX_ZONES];
var zn_e: [u64; MAX_ZONES];
@capacity(MAX_ZONES, drop) var n_zones: u64;
var st_lab: [u64; MAX_STATES];
var pa_lab: [u64; MAX_ALL_PARAMS];
var op_zone: [u64; MAX_OPS];
var op_decl: [u64; MAX_OPS];
var op_bt: [u64; MAX_OPS];

@total fn init_words() -> u64 {
    wl[0] = 6;
    wl[1] = 5;
    wl[2] = 3;
    wl[3] = 7;
    wl[4] = 4;
    wl[5] = 9;
    wl[6] = 7;
    wl[7] = 4;
    wl[8] = 3;
    wl[9] = 2;
    wl[10] = 2;
    wl[11] = 3;
    wl[12] = 8;
    wl[13] = 8;
    wl[14] = 4;
    wl[15] = 5;
    wl[16] = 6;
    wl[17] = 4;
    wl[18] = 4;
    wl[19] = 5;
    wl[20] = 3;
    wl[21] = 8;
    wl[22] = 6;
    wl[23] = 5;
    wl[24] = 5;
    wl[25] = 4;
    wl[26] = 3;
    wl[27] = 3;
    wl[28] = 3;
    wl[29] = 3;
    wl[30] = 4;
    wl[31] = 6;
    wl[32] = 4;
    wl[33] = 3;
    wl[34] = 4;
    wl[35] = 6;
    wl[36] = 5;
    wl[37] = 3;
    wl[38] = 7;
    wl[39] = 5;
    wl[40] = 6;
    wl[41] = 4;
    wl[42] = 5;
    wl[43] = 4;
    wl[44] = 3;
    wl[45] = 3;
    wl[46] = 4;
    wl[47] = 5;
    wl[48] = 6;
    let i = 0;
    let o = 0;
    while i < N_WORDS fuel N_WORDS {
        if o > 512 || wl[i] > 512 {
            fail(K_LIMIT, 0);
        }
        wo[i] = o;
        o = o + wl[i];
        i = i + 1;
    }
    return 0;
}

@total fn put_word(w: u64) -> u64 {
    if w >= N_WORDS {
        rt_fatal(1);
    }
    let n = wl[w];
    let o = wo[w];
    if n > 16 || o > 496 {
        rt_fatal(1);
    }
    let i = 0;
    while i < n fuel 16 {
        put(words[o + i]);
        i = i + 1;
    }
    return 0;
}

// The failure's message for tlc (fail_m): its id (tlc.tl's tlc_pm; every
// failure has its own, 0 is the bare "parse error"), its token and operand
// (an expected tag or word). With pe_full set, fail prints them after the line.
var pe_full: u64;
var pe_msg: u64;
var pe_t: u64;
var pe_x: u64;

// tk_line[t], or the limit failure for a token past the table.
@total fn line_at(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    return tk_line[t];
}

@total fn fail_m(kind: u64, line: u64, msg: u64, t: u64, x: u64) -> ! {
    pe_msg = msg;
    pe_t = t;
    pe_x = x;
    return fail(kind, line);
}

@total fn fail(kind: u64, line: u64) -> ! {
    flush();
    put('e');
    put('r');
    put('r');
    put('o');
    put('r');
    put(' ');
    if kind >= N_WORDS {
        rt_fatal(1);
    }
    put_word(W_KIND + kind);
    put(' ');
    put_num(line);
    if pe_full {
        put(' ');
        put_num(pe_msg);
        put(' ');
        put_num(pe_t);
        put(' ');
        put_num(pe_x);
    }
    put('\n');
    flush();
    rt_fatal(1);
    return 0;
}

// Whether src[s..e] spells word w.
@total fn src_is(s: u64, e: u64, w: u64) -> u64 {
    if w >= N_WORDS || e < s || e > MAX_SRC || s > MAX_SRC {
        fail(K_LIMIT, 0);
    }
    let n = wl[w];
    let o = wo[w];
    if n > 16 || o > 496 {
        fail(K_LIMIT, 0);
    }
    if e - s != n {
        return 0;
    }
    let i = 0;
    while i < n fuel 16 {
        let a = s + i;
        if a >= MAX_SRC {
            fail(K_LIMIT, 0);
        }
        if src[a] != words[o + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total fn src_eq(s1: u64, e1: u64, s2: u64, e2: u64) -> u64 {
    if e1 < s1 || e2 < s2 || e1 > MAX_SRC || e2 > MAX_SRC || s1 > MAX_SRC || s2 > MAX_SRC {
        fail(K_LIMIT, 0);
    }
    let n = e1 - s1;
    if n != e2 - s2 {
        return 0;
    }
    let i = 0;
    while i < n fuel MAX_SRC {
        let a = s1 + i;
        let b = s2 + i;
        if a >= MAX_SRC || b >= MAX_SRC {
            fail(K_LIMIT, 0);
        }
        if src[a] != src[b] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total fn is_kw(t: u64, w: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    return tk_tag[t] == T_IDENT && src_is(tk_s[t], tk_e[t], w);
}

@total fn peek_at(n: u64) -> u64 {
    let p = pos;
    if p >= MAX_TOKS || n >= MAX_TOKS || n_tok == 0 || n_tok > MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let q = p + n;
    if q < n_tok {
        return q;
    }
    return n_tok - 1;
}

// The parser's position moves only through these (and expect): it stays
// below MAX_TOKS, so every tk_*[pos] is in bounds (the lexer ends each
// stream with T_EOF, which nothing steps past).
@total fn pa_next() -> u64 {
    let p = pos;
    if p >= PA_TOKS1 {
        fail(K_LIMIT, 0);
    }
    pos = p + 1;
    return 0;
}

// pos + k for k <= 3.
@total fn pa_skip(k: u64) -> u64 {
    let p = pos;
    if k > 3 || p >= PA_TOKS3 {
        fail(K_LIMIT, 0);
    }
    pos = p + k;
    return 0;
}

@total fn expect(tag: u64) -> u64 {
    let p = pos;
    if p >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[p] != tag {
        fail_m(K_SYNTAX, tk_line[p], 1, p, tag);
    }
    if p >= PA_TOKS1 {
        fail(K_LIMIT, 0);
    }
    pos = p + 1;
    return p;
}

@total fn expect_word(w: u64) -> u64 {
    let p = pos;
    if p >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if !is_kw(p, w) {
        fail_m(K_SYNTAX, tk_line[p], 2, p, w);
    }
    if p >= PA_TOKS1 {
        fail(K_LIMIT, 0);
    }
    pos = p + 1;
    return p;
}

@total fn find_state(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < n_states fuel MAX_STATES {
        if src_eq(st_s[i], st_e[i], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

@total fn find_param(s: u64, e: u64) -> u64 {
    if !in_op {
        return NIL;
    }
    let i = 0;
    while i < cur_np fuel MAX_PARAMS {
        if cur_p0 >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        let k = cur_p0 + i;
        if k >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        if pa_role[k] != 1 && (pa_role[k] != 3 || pa_elem) && src_eq(pa_s[k], pa_e[k], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// The op's array parameter named src[s..e] (its index in the op), or NIL.
@total fn find_arr(s: u64, e: u64) -> u64 {
    if !in_op {
        return NIL;
    }
    let i = 0;
    while i < cur_np fuel MAX_PARAMS {
        if cur_p0 >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        let k = cur_p0 + i;
        if k >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        if pa_role[k] == 1 && src_eq(pa_s[k], pa_e[k], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

@total fn find_local(s: u64, e: u64) -> u64 {
    if !in_op {
        return NIL;
    }
    let i = 0;
    while i < cur_nl fuel MAX_LOCALS {
        if cur_l0 >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        let k = cur_l0 + i;
        if k >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        if la_hid[k] == 0 && src_eq(la_s[k], la_e[k], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

@total fn find_op(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < n_ops fuel MAX_OPS {
        if src_eq(op_s[i], op_e[i], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

@total fn find_const(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < n_consts fuel MAX_CONSTS {
        if src_eq(cn_s[i], cn_e[i], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

@total fn find_guard(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < n_guards fuel MAX_GUARDS {
        if src_eq(gd_s[i], gd_e[i], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

@total fn find_inv(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < n_invs fuel MAX_INVS {
        if src_eq(inv_s[i], inv_e[i], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// A fresh, unreserved, undeclared identifier: its token.
@total fn new_name() -> u64 {
    let t = expect(T_IDENT);
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let s = tk_s[t];
    let e = tk_e[t];
    let w = 0;
    while w < N_RESERVED fuel N_RESERVED {
        if src_is(s, e, w) {
            fail_m(K_NAME, tk_line[t], 3, t, 0);
        }
        w = w + 1;
    }
    w = W_BOOL;
    while w < W_BEFORE fuel N_WORDS {
        if src_is(s, e, w) {
            fail_m(K_NAME, tk_line[t], 3, t, 0);
        }
        w = w + 1;
    }
    if src_is(s, e, W_U128) {
        fail_m(K_NAME, tk_line[t], 3, t, 0);
    }
    if find_state(s, e) != NIL || find_const(s, e) != NIL || find_param(s, e) != NIL
        || find_local(s, e) != NIL || find_op(s, e) != NIL || find_inv(s, e) != NIL
        || find_guard(s, e) != NIL {
        fail_m(K_NAME, tk_line[t], 4, t, 0);
    }
    return t;
}

@total fn add_expr(kind: u64, a: u64, b: u64, c: u64) -> u64 {
    if n_exprs == MAX_EXPRS {
        fail_m(K_LIMIT, line_at(pos), 27, pos, 0);
    }
    if n_exprs < MAX_EXPRS {
        e_prop[n_exprs] = prp_inop != 0;
        e_old[n_exprs] = prp_old == 2;
    }
    if prp_old {
        // Inside old() or a when condition: a scalar or cell read is of
        // the pre-state; a sum has no pre-state form yet.
        if kind == 3 {
            kind = 13;
        } else if kind == 4 {
            kind = 14;
        } else if kind == 7 || kind == 8 {
            fail_m(K_TYPE, line_at(pos), 74, pos, 0);
        }
    }
    ek[n_exprs] = kind;
    e_a[n_exprs] = a;
    e_b[n_exprs] = b;
    e_c[n_exprs] = c;
    e_dep[n_exprs] = 0;
    n_exprs = n_exprs + 1;
    return n_exprs - 1;
}

// The binary expression kind over l and r (expr and factor), one deeper
// than the deeper of them.
@total fn add_bin(kind: u64, l: u64, r: u64) -> u64 {
    let n = add_expr(kind, l, r, 0);
    if n >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    if l >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let dep = e_dep[l];
    if r >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    if e_dep[r] > dep {
        dep = e_dep[r];
    }
    if dep >= MAX_EDEPTH {
        fail_m(K_LIMIT, line_at(pos), 28, pos, 0);
    }
    e_dep[n] = dep + 1;
    return n;
}

@total fn add_atom(kind: u64, x: u64, y: u64, z: u64) -> u64 {
    if n_atoms == MAX_ATOMS {
        fail_m(K_LIMIT, line_at(pos), 29, pos, 0);
    }
    ak[n_atoms] = kind;
    a_x[n_atoms] = x;
    a_y[n_atoms] = y;
    a_z[n_atoms] = z;
    n_atoms = n_atoms + 1;
    return n_atoms - 1;
}

@total fn add_stmt(kind: u64, line: u64, ts: u64, te: u64) -> u64 {
    if n_stmts == MAX_STMTS {
        fail_m(K_LIMIT, line, 30, pos, 0);
    }
    sk[n_stmts] = kind;
    s_line[n_stmts] = line;
    s_ts[n_stmts] = ts;
    s_te[n_stmts] = te;
    s_next[n_stmts] = NIL;
    n_stmts = n_stmts + 1;
    return n_stmts - 1;
}

// str::trim_end over ASCII whitespace: the end of src[s..e] without it.
@total fn trim_end(s: u64, e: u64) -> u64 {
    if e > MAX_SRC {
        fail(K_LIMIT, 0);
    }
    if e <= s {
        return e;
    }
    let n = e - s;
    let i = e;
    let k = 0;
    while k < n fuel MAX_SRC {
        if i == 0 || i > MAX_SRC {
            fail(K_LIMIT, 0);
        }
        let c = src[i - 1];
        if c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != 11 && c != 12 {
            break;
        }
        i = i - 1;
        k = k + 1;
    }
    return i;
}

@total fn skip_us(i: u64, e: u64) -> u64 {
    if e > MAX_SRC {
        fail(K_LIMIT, 0);
    }
    while i < e && src[i] == '_' fuel MAX_SRC {
        i = i + 1;
    }
    return i;
}

// U256::parse of src[s..e] into pool slot d: 1 if it is a u256 literal.
fn parse_lit(d: u64, s: u64, e: u64) -> u64 {
    if e > MAX_SRC {
        fail(K_LIMIT, 0);
    }
    u_zero(d);
    let i = skip_us(s, e);
    let radix = 10;
    if i < e && src[i] == '0' {
        let j = skip_us(i + 1, e);
        if j < e {
            if j >= MAX_SRC {
                fail(K_LIMIT, 0);
            }
            let c = src[j];
            if c == 'x' || c == 'X' {
                radix = 16;
                i = j + 1;
            } else if c == 'o' {
                radix = 8;
                i = j + 1;
            } else if c == 'b' {
                radix = 2;
                i = j + 1;
            }
        }
    }
    let any = 0;
    while i < e fuel MAX_SRC {
        let c = src[i];
        if c != '_' {
            let v = 99;
            if c >= '0' && c <= '9' {
                v = c - '0';
            } else if c >= 'a' && c <= 'z' {
                v = c - 'a' + 10;
            } else if c >= 'A' && c <= 'Z' {
                v = c - 'A' + 10;
            }
            if v >= radix {
                return 0;
            }
            if u_mul_small_add(d, radix, v) {
                return 0;
            }
            any = 1;
        }
        i = i + 1;
    }
    return any;
}

// lang2 forms the frozen Rust differentials pinned as errors (opaque values
// in map2 and map[address] bytes32, u128 parameters, 16 key terms per op)
// are on for every program: derust3 deletes those differentials before
// lang2 lands. 'ledger NAME lang2;' is still accepted (a no-op marker).
var lang2: u64;

@total fn is_lang2_word(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if tk_tag[t] != T_IDENT || e < s || e - s != 5 {
        return 0;
    }
    if s >= PA_SRC4 {
        fail(K_LIMIT, 0);
    }
    return src[s] == 'l' && src[s + 1] == 'a' && src[s + 2] == 'n' && src[s + 3] == 'g' && src[s + 4] == '2';
}

@total fn term_cap() -> u64 {
    if lang2 {
        return 16;
    }
    return 8;
}

fn program() -> u64 {
    expect_word(W_LEDGER);
    expect(T_IDENT);
    lang2 = 1;
    if is_lang2_word(pos) {
        pa_next();
    }
    expect(T_SEMI);
    let fk828 = 0;
    while fk828 < MAX_TOKS && tk_tag[pos] != T_EOF fuel MAX_TOKS {
        if is_kw(pos, W_STATE) || is_kw(pos, W_EXTERN) {
            state();
        } else if is_kw(pos, W_CONST) {
            pconst();
        } else if is_kw(pos, W_GUARD) {
            pguard();
        } else if is_kw(pos, W_INVARIANT) {
            invariant();
        } else if is_kw(pos, W_OP) {
            op();
        } else if nd_word(pos) {
            node_decl();
        } else {
            fail_m(K_SYNTAX, tk_line[pos], 5, pos, 0);
        }
        fk828 = fk828 + 1;
    }
    if fk828 >= MAX_TOKS {
        if tk_tag[pos] != T_EOF {
            fail(K_LIMIT, 0);
        }
    }
    resolve_guards();
    return 0;
}

// --- node bindings (read by gen0's node module, src-tl/gen0_node.tl) ---
//
//   node WORD ... ;
//
// How the node runs the program: its cells' storage slots, its externs'
// sources, its ABI and events. The checker, the interpreter and flow.tl
// skip them (they change no cell or op); gen0 node checks and reads their
// tokens. "node" is matched as an identifier here only, so nothing new is
// reserved.
const MAX_NODE = 128;
var nd_t: [u64; MAX_NODE];      // the declaration's first token after "node"
var nd_end: [u64; MAX_NODE];    // its ';'
@capacity(MAX_NODE, fatal) var n_nd: u64;
var nd_w: [u8; 8] = "node";

@total fn nd_word(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] != T_IDENT || tk_tag[peek_at(1)] != T_IDENT {
        return 0;
    }
    let s = tk_s[t];
    if s > PA_SRC4 {
        return 0;
    }
    if tk_e[t] != s + 4 {
        return 0;
    }
    let i = 0;
    while i < 4 fuel 4 {
        if src[s + i] != nd_w[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total fn node_decl() -> u64 {
    pa_next();
    if n_nd >= MAX_NODE {
        fail(K_LIMIT, 0);
    }
    nd_t[n_nd] = pos;
    let fk = 0;
    while fk < MAX_TOKS && tk_tag[pos] != T_SEMI && tk_tag[pos] != T_EOF fuel MAX_TOKS {
        pa_next();
        fk = fk + 1;
    }
    nd_end[n_nd] = expect(T_SEMI);
    n_nd = n_nd + 1;
    return 0;
}

@total fn state() -> u64 {
    let kw = pos;
    let ext = is_kw(kw, W_EXTERN);
    pa_next();
    let nt = new_name();
    expect(T_COLON);
    let kind = 0;
    let k0 = 1;
    let k1 = 1;
    if is_kw(pos, W_MAP) {
        pa_next();
        k0 = key_type();
        kind = 1;
        if tk_tag[pos] == T_LBRACKET {
            k1 = key_type();
            kind = 2;
        }
    }
    let vt = pos;
    let boolean = is_kw(vt, W_BOOL);
    let b32 = is_kw(vt, W_BYTES32);
    let addr = is_kw(vt, W_ADDRESS);
    let u128 = is_kw(vt, W_U128);
    // lang2: an extern may hold u64 values (st_u128 = 2): a read is at
    // most max_u64, so it keys a u64 map with no extra proof.
    let u64v = ext && is_kw(vt, W_U64);
    if addr && kind == 2 && !lang2 {
        fail_m(K_TYPE, tk_line[vt], 31, vt, 0);
    }
    if boolean || b32 || addr || u128 || u64v {
        pa_next();
    } else {
        expect_word(W_U256);
    }
    let lab = fl_label();
    expect(T_SEMI);
    if b32 && !lang2 && (kind == 2 || (kind == 1 && k0 == 0)) {
        fail_m(K_TYPE, tk_line[vt], 31, vt, 0);
    }
    if n_states >= MAX_STATES {
        fail_m(K_LIMIT, tk_line[kw], 6, kw, 0);
    }
    st_s[n_states] = tk_s[nt];
    st_e[n_states] = tk_e[nt];
    st_kind[n_states] = kind;
    st_line[n_states] = tk_line[kw];
    st_bool[n_states] = boolean;
    st_ext[n_states] = ext;
    st_b32[n_states] = b32;
    st_addr[n_states] = addr;
    st_u128[n_states] = u128 + 2 * u64v;
    st_k0ty[n_states] = k0;
    st_k1ty[n_states] = k1;
    st_lab[n_states] = lab;
    n_states = n_states + 1;
    return 0;
}

// The type of an opaque cell's value (3 bytes32, 0 address), else NIL.
@total fn st_opaque(st: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_b32[st] {
        return 3;
    }
    if st_addr[st] {
        return 0;
    }
    return NIL;
}

// "[" keyty "]": 0 address, 3 bytes32, 2 u64, 4 u128 (the reference's
// Mapping<u128, _>, such as the DEX's orders by id).
@total fn key_type() -> u64 {
    expect(T_LBRACKET);
    let t = expect(T_IDENT);
    let ty = 0;
    if is_kw(t, W_ADDRESS) {
        ty = 0;
    } else if is_kw(t, W_BYTES32) {
        ty = 3;
    } else if is_kw(t, W_U64) {
        ty = 2;
    } else if lang2 && is_kw(t, W_U128) {
        ty = 4;
    } else {
        if t >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_SYNTAX, tk_line[t], 32, t, 0);
    }
    expect(T_RBRACKET);
    return ty;
}

// const NAME: ty = number;
@total fn pconst() -> u64 {
    let kw = expect_word(W_CONST);
    let nt = new_name();
    expect(T_COLON);
    let tt = expect(T_IDENT);
    let ty = 0;
    if is_kw(tt, W_BYTES32) {
        ty = 3;
    } else if is_kw(tt, W_U64) {
        ty = 2;
    } else if is_kw(tt, W_U256) {
        ty = 1;
    } else if is_kw(tt, W_ADDRESS) {
        ty = 0;
    } else {
        if tt >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_SYNTAX, tk_line[tt], 33, tt, 0);
    }
    expect(T_ASSIGN);
    let vt = expect(T_NUMBER);
    // Past MAX_CONSTS the limit error below exits; parse into the last slot.
    let c = n_consts;
    if c >= MAX_CONSTS {
        c = MAX_CONSTS - 1;
    }
    if c >= MAX_CONSTS {
        fail(K_LIMIT, 0);
    }
    let d = CN_SLOT + c;
    if d >= PA_UWORDS {
        fail(K_LIMIT, 0);
    }
    if vt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if !parse_lit(d, tk_s[vt], tk_e[vt]) {
        fail_m(K_SYNTAX, tk_line[vt], 21, vt, 0);
    }
    if ty == 2 && (limb[d * 4 + 1] != 0 || limb[d * 4 + 2] != 0 || limb[d * 4 + 3] != 0) {
        fail_m(K_TYPE, tk_line[vt], 34, vt, 0);
    }
    if ty == 0 && (limb[d * 4 + 3] != 0 || limb[d * 4 + 2] > M32) {
        fail_m(K_TYPE, tk_line[vt], 35, vt, 0);
    }
    expect(T_SEMI);
    if n_consts >= MAX_CONSTS {
        if kw >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_LIMIT, tk_line[kw], 36, kw, 0);
    }
    if nt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    cn_s[n_consts] = tk_s[nt];
    cn_e[n_consts] = tk_e[nt];
    cn_ty[n_consts] = ty;
    if kw >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    cn_line[n_consts] = tk_line[kw];
    n_consts = n_consts + 1;
    return 0;
}

// guard name: cond before s1, s2;  The condition is skipped here and parsed
// once per op that writes a guarded state (resolve_guards). 'before' is not
// reserved, so the condition ends at its first 'before'. A condition may end
// in 'unless' and a second run (guard name: cond unless exempt before ...),
// which holds where either run does: a check a fork skips.
@total fn pguard() -> u64 {
    let kw = expect_word(W_GUARD);
    let nt = new_name();
    expect(T_COLON);
    let at = pos;
    let start = tk_s[pos];
    let fk1017 = 0;
    while fk1017 < MAX_TOKS && !is_kw(pos, W_BEFORE) fuel MAX_TOKS {
        if tk_tag[pos] == T_EOF || tk_tag[pos] == T_SEMI {
            fail_m(K_SYNTAX, tk_line[pos], 37, nt, 0);
        }
        pa_next();
        fk1017 = fk1017 + 1;
    }
    if fk1017 >= MAX_TOKS {
        if !is_kw(pos, W_BEFORE) {
            fail(K_LIMIT, 0);
        }
    }
    let te = trim_end(start, tk_s[pos]);
    pa_next();
    let mask = 0;
    let fk1026 = 0;
    while fk1026 < MAX_TOKS fuel MAX_TOKS {
        let t = expect(T_IDENT);
        if t >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        let st = find_state(tk_s[t], tk_e[t]);
        if st == NIL {
            fail_m(K_NAME, tk_line[t], 8, t, 0);
        }
        if st >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        if st_ext[st] {
            fail_m(K_TYPE, tk_line[t], 38, t, 0);
        }
        mask = mask | (1 << st);
        if tk_tag[pos] != T_COMMA {
            break;
        }
        pa_next();
        fk1026 = fk1026 + 1;
    }
    if fk1026 >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    expect(T_SEMI);
    if n_guards >= MAX_GUARDS {
        if kw >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_LIMIT, tk_line[kw], 39, kw, 0);
    }
    if nt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    gd_s[n_guards] = tk_s[nt];
    gd_e[n_guards] = tk_e[nt];
    if kw >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    gd_line[n_guards] = tk_line[kw];
    gd_ts[n_guards] = start;
    gd_te[n_guards] = te;
    gd_mask[n_guards] = mask;
    gd_at[n_guards] = at;
    n_guards = n_guards + 1;
    return 0;
}

// The states a statement list may write (bit s).
@total fn op_wmask(s: u64) -> u64 {
    return op_wmask_d(PS_DEPTH, s);
}

// op_wmask with a depth budget dep, which the call-depth trap (PS_DEPTH frames) bounds anyway.
@rec(PS_DEPTH) @total fn op_wmask_d(dep: u64, s: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let m = 0;
    let fk1074 = 0;
    while fk1074 < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        if s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        if sk[s] == 2 {
            let b = s_b[s];
            if b >= 64 {
                fail(K_LIMIT, 0);
            }
            m = m | (1 << b);
        } else if sk[s] == 3 {
            m = m | op_wmask_d(dep - 1, s_c[s]) | op_wmask_d(dep - 1, s_d[s]);
        } else if sk[s] == 4 {
            m = m | op_wmask_d(dep - 1, s_c[s]);
        }
        s = s_next[s];
        fk1074 = fk1074 + 1;
    }
    if fk1074 >= MAX_STMTS {
        if s < MAX_STMTS {
            fail(K_LIMIT, 0);
        }
    }
    return m;
}

// 1 while resolve_guards parses a guard: a for loop's element (role 3) is
// a name too, so a guard on a write in the loop's body names the element
// (a write outside the loop finds it unbound, and the guard fails there).
var pa_elem: u64;

// Give each op an instance of every guard whose states it writes, the
// condition parsed against the op's parameters and loop elements
// (src/parse.rs resolve_guards).
fn resolve_guards() -> u64 {
    let end = pos;
    let o = 0;
    while o < n_ops fuel MAX_OPS {
        let wm = op_wmask(op_body[o]);
        op_g0[o] = n_og;
        let g = 0;
        while g < n_guards fuel MAX_GUARDS {
            if (gd_mask[g] & wm) != 0 {
                cur_p0 = op_p0[o];
                cur_np = op_np[o];
                cur_l0 = op_l0[o];
                cur_nl = 0;
                cur_t0 = op_t0[o];
                cur_nt = op_nt[o];
                in_op = 1;
                let ga = gd_at[g];
                if ga >= MAX_TOKS {
                    fail(K_LIMIT, 0);
                }
                pos = ga;
                let a0 = n_atoms;
                pa_elem = 1;
                cond();
                pa_elem = 0;
                in_op = 0;
                op_nt[o] = cur_nt;
                if n_og == MAX_OGS {
                    fail_m(K_LIMIT, gd_line[g], 40, gd_at[g], 0);
                }
                og_g[n_og] = g;
                og_a0[n_og] = a0;
                if n_atoms < a0 {
                    fail(K_LIMIT, 0);
                }
                og_n[n_og] = n_atoms - a0;
                og_un[n_og] = 0;
                if is_kw(pos, W_UNLESS) {
                    pa_next();
                    let u0 = n_atoms;
                    pa_elem = 1;
                    in_op = 1;
                    cond();
                    pa_elem = 0;
                    in_op = 0;
                    op_nt[o] = cur_nt;
                    if n_atoms < u0 {
                        fail(K_LIMIT, 0);
                    }
                    og_u0[n_og] = u0;
                    og_un[n_og] = n_atoms - u0;
                }
                n_og = n_og + 1;
            }
            g = g + 1;
        }
        let g0 = op_g0[o];
        if n_og < g0 {
            fail(K_LIMIT, 0);
        }
        op_ng[o] = n_og - g0;
        o = o + 1;
    }
    if end >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    pos = end;
    return 0;
}

// A keyed invariant's ': ty]' after its bound variable's name: the type
// code (0 address, 2 u64, 3 bytes32).
@total fn inv_var_ty() -> u64 {
    expect(T_COLON);
    let tt = expect(T_IDENT);
    let vty = 0;
    if is_kw(tt, W_ADDRESS) {
        vty = 0;
    } else if is_kw(tt, W_U64) {
        vty = 2;
    } else if is_kw(tt, W_BYTES32) {
        vty = 3;
    } else {
        if tt >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_SYNTAX, tk_line[tt], 32, tt, 0);
    }
    expect(T_RBRACKET);
    return vty;
}

// 1 if every state expression under expression id is a cell m[a][b] of
// a two-variable invariant's bound variables (no scalars, sums, nodes).
@total fn inv2_ok(id: u64) -> u64 {
    return inv2_ok_d(PS_DEPTH, id);
}

// inv2_ok with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_DEPTH) @total fn inv2_ok_d(dep: u64, id: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 4 || k == 14 {
        return e_b[id] == KEY_BOUND && e_c[id] == KEY_BOUND2;
    }
    if k == 3 || k == 7 || k == 8 || k == 13 || k == 15 || k == 16 {
        return 0;
    }
    if k == 5 || k == 6 || k == 9 || k == 10 || k == 11 || k == 12 {
        return inv2_ok_d(dep - 1, e_a[id]) && inv2_ok_d(dep - 1, e_b[id]);
    }
    return 1;
}

fn invariant() -> u64 {
    let kw = expect_word(W_INVARIANT);
    let nt = new_name();
    let vtk = NIL;
    let vty = 0;
    let vtk2 = NIL;
    let vty2 = 0;
    if tk_tag[pos] == T_LBRACKET {
        // invariant NAME[v: ty]: cond;  cond holds for every v.
        pa_next();
        vtk = new_name();
        vty = inv_var_ty();
        if tk_tag[pos] == T_LBRACKET {
            // invariant NAME[a: ty][b: ty]: a step invariant over every
            // pair (docs/PROPERTIES.md); each map it reads is m[a][b].
            pa_next();
            vtk2 = new_name();
            vty2 = inv_var_ty();
        }
    }
    expect(T_COLON);
    let start = tk_s[pos];
    let kind = 0;
    let a = 0;
    let b = 0;
    let exact_sum_first = is_kw(pos, W_SUM) && tk_tag[peek_at(4)] == T_EQ && tk_tag[peek_at(5)] == T_IDENT && tk_tag[peek_at(6)] == T_SEMI;
    // old() or when: a step invariant (kind 3, keyed 4; docs/PROPERTIES.md)
    prp_ens = 1;
    prp_uold = 0;
    if n_invs < MAX_INVS {
        inv_wn[n_invs] = 0;
    }
    if vtk != NIL {
        if vtk >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        kb_on = 1;
        kb_s = tk_s[vtk];
        kb_e = tk_e[vtk];
        kb_ty = vty;
        kb2_on = 0;
        if vtk2 != NIL {
            if vtk2 >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            kb2_on = 1;
            kb2_s = tk_s[vtk2];
            kb2_e = tk_e[vtk2];
            kb2_ty = vty2;
        }
        a = n_atoms;
        cond();
        let nab = n_atoms;
        if nab < a {
            fail(K_LIMIT, 0);
        }
        b = nab - a;
        inv_when(n_invs);
        kb_on = 0;
        kb2_on = 0;
        kind = 2;
        let k = a;
        while k < a + b && k < n_atoms fuel MAX_ATOMS {
            if ak[k] == 0 && a_x[k] == 5 {
                if kw >= MAX_TOKS {
                    fail(K_LIMIT, 0);
                }
                fail_m(K_SYNTAX, tk_line[kw], 7, nt, 0);
            }
            k = k + 1;
        }
    } else if exact_sum_first {
        a = sum();
        expect(T_EQ);
        b = scalar_name();
        kind = 1;
    } else if tk_tag[pos] == T_IDENT && tk_tag[peek_at(1)] == T_EQ && is_kw(peek_at(2), W_SUM) && tk_tag[peek_at(6)] == T_SEMI {
        b = scalar_name();
        expect(T_EQ);
        a = sum();
        kind = 1;
    } else {
        a = n_atoms;
        cond();
        let nab = n_atoms;
        if nab < a {
            fail(K_LIMIT, 0);
        }
        b = nab - a;
        inv_when(n_invs);
        let k = a;
        while k < a + b && k < n_atoms fuel MAX_ATOMS {
            if ak[k] == 0 && a_x[k] == 5 {
                if kw >= MAX_TOKS {
                    fail(K_LIMIT, 0);
                }
                fail_m(K_SYNTAX, tk_line[kw], 7, nt, 0);
            }
            k = k + 1;
        }
    }
    prp_ens = 0;
    if prp_uold && (kind == 0 || kind == 2) {
        kind = kind / 2 + 3;
    }
    if vtk2 != NIL {
        // two bound variables: a step invariant whose every state is m[a][b]
        if kw >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        if kind != 4 {
            fail_m(K_TYPE, tk_line[kw], 79, nt, 0);
        }
        if inv2_atoms(a) {
            fail_m(K_TYPE, tk_line[kw], 80, nt, 0);
        }
    }
    let end = expect(T_SEMI);
    if n_invs == MAX_INVS {
        if kw >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_LIMIT, tk_line[kw], 41, kw, 0);
    }
    if nt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    inv_s[n_invs] = tk_s[nt];
    inv_e[n_invs] = tk_e[nt];
    if kw >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    inv_line[n_invs] = tk_line[kw];
    inv_ts[n_invs] = start;
    if end >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    inv_te[n_invs] = trim_end(start, tk_s[end]);
    inv_kind[n_invs] = kind;
    if n_invs >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    inv_a[n_invs] = a;
    inv_b[n_invs] = b;
    inv_vty[n_invs] = vty;
    inv_two[n_invs] = vtk2 != NIL;
    inv_vty2[n_invs] = vty2;
    if vtk != NIL {
        if vtk >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        inv_vs[n_invs] = tk_s[vtk];
        inv_ve[n_invs] = tk_e[vtk];
    }
    n_invs = n_invs + 1;
    return 0;
}

@total fn sum() -> u64 {
    expect_word(W_SUM);
    expect(T_LPAREN);
    let t = expect(T_IDENT);
    expect(T_RPAREN);
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let idx = find_state(tk_s[t], tk_e[t]);
    if idx == NIL {
        fail_m(K_NAME, tk_line[t], 8, t, 0);
    }
    if idx >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_kind[idx] == 0 {
        fail_m(K_TYPE, tk_line[t], 9, t, 0);
    }
    if st_bool[idx] {
        fail_m(K_TYPE, tk_line[t], 42, t, 0);
    }
    return idx;
}

@total fn scalar_name() -> u64 {
    let t = expect(T_IDENT);
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let idx = find_state(tk_s[t], tk_e[t]);
    if idx == NIL {
        fail_m(K_NAME, tk_line[t], 8, t, 0);
    }
    if idx >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_kind[idx] != 0 || st_bool[idx] {
        fail_m(K_TYPE, tk_line[t], 10, t, 0);
    }
    return idx;
}

var op_cost: [u64; MAX_OPS];
var pc_cost: [u8; 8] = "cost";
// lang3: 1 if the op is declared 'rollback' (a require may follow a state
// write: a revert rolls every write of the op back, and the gas the writes
// metered stays spent, as a reference precompile's journal does).
var op_rb: [u64; MAX_OPS];
var pc_rb: [u8; 8] = "rollback";

// 1 if src[s..e] is the word rollback (not reserved: a name elsewhere).
@total fn src_is_rb(s: u64, e: u64) -> u64 {
    if e < s || e - s != 8 {
        return 0;
    }
    if s > PA_SRC8 {
        fail(K_LIMIT, 0);
    }
    let i = 0;
    while i < 8 fuel 8 {
        if src[s + i] != pc_rb[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Whether op o is a rollback op (0 for an index past the ops).
@total fn op_rollback(o: u64) -> u64 {
    if o >= MAX_OPS {
        return 0;
    }
    return op_rb[o];
}

// Properties (docs/PROPERTIES.md): an op's 'ensures C [when P]' and
// 'modifies L' clauses, between its other clauses and its body. Clause c
// proves atoms prp_ea[c] .. + prp_en[c] on the post-state of every path
// that returns, assuming atoms prp_wa[c] .. + prp_wn[c] (P, read in the
// pre-state); old(e) is e in the pre-state (expression kinds 13 and 14,
// a scalar and a map cell, as 3 and 4). A modifies clause lists the cells
// the op may change: entry m names state prp_mst[m], at keys prp_mk0[m] and
// prp_mk1[m], or every key when prp_mk0[m] is NIL. op_pmn is NIL for an op
// without one.
const MAX_ENS = 64;
const MAX_MODS = 64;
var pc_pw: [u8; 56] = "ensures\0modifies\0when\0old\0read\0completes\0reverts\0";
const PW_ENSURES = 0;
const PW_MODIFIES = 8;
const PW_WHEN = 17;
const PW_OLD = 22;
const PW_READ = 26;
const PW_COMPLETES = 31;
const PW_REVERTS = 41;
var prp_ea: [u64; MAX_ENS];
var prp_en: [u64; MAX_ENS];
var prp_wa: [u64; MAX_ENS];
var prp_wn: [u64; MAX_ENS];
var prp_ts: [u64; MAX_ENS];
var prp_line: [u64; MAX_ENS];
// 1 for a 'completes [when P]' clause (no goals): every require on a path
// where P held in the pre-state holds (check.tl ck_completes); 2 for a
// 'reverts when P' clause: no path where P held completes.
var prp_cmp: [u64; MAX_ENS];
var prp_te: [u64; MAX_ENS];
var prp_n: u64;
var op_pe0: [u64; MAX_OPS];
var op_pen: [u64; MAX_OPS];
var prp_mst: [u64; MAX_MODS];
var prp_mk0: [u64; MAX_MODS];
var prp_mk1: [u64; MAX_MODS];
var prp_nm: u64;
var op_pm0: [u64; MAX_OPS];
var op_pmn: [u64; MAX_OPS];
// 1 if an ensures clause of the op uses read(): check.tl then records the
// cells each path reads.
var op_prd: [u64; MAX_OPS];
// 1 while parsing an ensures clause (old() is allowed); prp_old is 1 in a
// when condition and 2 inside old() (state reads are of the pre-state),
// prp_osv what it was outside the old().
var prp_ens: u64;
var prp_old: u64;
// 1 while parsing an op's property clauses: their expressions are marked
// (e_prop), so code generators can skip them (gen0 ignores properties).
var prp_inop: u64;
var e_prop: [u8; MAX_EXPRS];
// 1 for an expression parsed inside old(): tlc renders its pre-state reads
// (kinds 13 and 14) as old(x), and a when condition's as x, as written.
var e_old: [u8; MAX_EXPRS];
var prp_osv: u64;
// 1 once old() was parsed (an invariant that uses it is a step invariant).
var prp_uold: u64;
// A step invariant's 'when P' (atoms inv_wa[i] .. + inv_wn[i], read in the
// pre-state): it is owed only by transitions from a state where P holds.
var inv_wa: [u64; MAX_INVS];
var inv_wn: [u64; MAX_INVS];

// An invariant's optional 'when P' at pos, for invariant i: makes it a
// step invariant.
fn inv_when(i: u64) -> u64 {
    if !pw_is(pos, PW_WHEN) {
        return 0;
    }
    if i >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    pa_next();
    prp_old = 1;
    let w0 = n_atoms;
    cond();
    prp_old = 0;
    if n_atoms < w0 {
        fail(K_LIMIT, 0);
    }
    inv_wa[i] = w0;
    inv_wn[i] = n_atoms - w0;
    prp_uold = 1;
    return 0;
}

// 1 if token t is the word at pc_pw[w..] (not reserved: a name elsewhere).
@total fn pw_is(t: u64, w: u64) -> u64 {
    if t >= MAX_TOKS || w >= 42 {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] != T_IDENT {
        return 0;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if e < s || s >= PA_SRC8 {
        return 0;
    }
    let n = e - s;
    if n > 9 {
        return 0;
    }
    let i = 0;
    while i < n fuel 9 {
        if src[s + i] != pc_pw[w + i] {
            return 0;
        }
        i = i + 1;
    }
    return pc_pw[w + n] == 0;
}

// 1 if old( starts at token t inside an ensures clause.
@total fn old_at(t: u64) -> u64 {
    if !prp_ens || t >= MAX_TOKS || t + 1 >= n_tok {
        return 0;
    }
    return pw_is(t, PW_OLD) && tk_tag[t + 1] == T_LPAREN;
}

// The state named at token t + 2 when old( starts at token t (not
// shadowed by a parameter, local or constant), else NIL.
@total fn old_st(t: u64) -> u64 {
    if t >= MAX_TOKS {
        return NIL;
    }
    let n = t + 2;
    if !old_at(t) || n >= n_tok || n >= MAX_TOKS {
        return NIL;
    }
    if tk_tag[n] != T_IDENT {
        return NIL;
    }
    let s = tk_s[n];
    let e = tk_e[n];
    if find_param(s, e) != NIL || find_local(s, e) != NIL || find_const(s, e) != NIL {
        return NIL;
    }
    return find_state(s, e);
}

// read( at token rt (after a '!' when neg): the atom cell-read == !neg.
fn read_atom(neg: u64, rt: u64) -> u64 {
    if rt >= MAX_TOKS || n_ops >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    if prp_old {
        fail_m(K_TYPE, tk_line[rt], 78, rt, 0);
    }
    pa_skip(2 + neg);
    let mt = expect(T_IDENT);
    if mt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let st = find_state(tk_s[mt], tk_e[mt]);
    if st == NIL || st >= MAX_STATES {
        fail_m(K_NAME, tk_line[mt], 24, mt, 0);
    }
    if st_ext[st] {
        fail_m(K_TYPE, tk_line[mt], 77, mt, 0);
    }
    let x = 0;
    if st_kind[st] == 0 {
        x = add_expr(15, st, 0, 0);
    } else {
        map_keys(st);
        x = add_expr(16, st, mk0, mk1);
    }
    expect(T_RPAREN);
    op_prd[n_ops] = 1;
    let one = add_small(!neg);
    return add_atom(0, 4, x, one);
}

// Consume old( at token t: what follows reads the pre-state.
@total fn old_open(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if prp_old == 2 {
        fail_m(K_SYNTAX, tk_line[t], 73, t, 0);
    }
    pa_skip(2);
    prp_osv = prp_old;
    prp_old = 2;
    prp_uold = 1;
    return 0;
}

@total fn old_close() -> u64 {
    expect(T_RPAREN);
    prp_old = prp_osv;
    return 0;
}

// An op's ensures and modifies clauses (none, either or both, repeated),
// at token nt (the op's name).
fn op_props(nt: u64) -> u64 {
    let o = n_ops;
    if o >= MAX_OPS || nt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    op_pe0[o] = prp_n;
    op_pen[o] = 0;
    op_pm0[o] = prp_nm;
    op_pmn[o] = NIL;
    op_prd[o] = 0;
    prp_inop = 1;
    let fk = 0;
    while fk < MAX_TOKS fuel MAX_TOKS {
        let ct = pos;
        if ct >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        let cmp = pw_is(ct, PW_COMPLETES);
        if pw_is(ct, PW_REVERTS) {
            cmp = 2;
        }
        if pw_is(ct, PW_ENSURES) || cmp != 0 {
            pa_next();
            let c = prp_n;
            if c >= MAX_ENS {
                fail_m(K_LIMIT, tk_line[ct], 76, ct, 0);
            }
            prp_ens = 1;
            prp_line[c] = tk_line[ct];
            prp_cmp[c] = cmp;
            prp_ts[c] = tk_s[pos];
            let a0 = n_atoms;
            if cmp != 0 {
                // completes, reverts: no goal; the clause's text starts at the word
                prp_ts[c] = tk_s[ct];
                prp_te[c] = tk_e[ct];
            } else {
                cond();
                if n_atoms < a0 || pos == 0 {
                    fail(K_LIMIT, 0);
                }
                prp_te[c] = tk_e[pos - 1];
            }
            prp_ea[c] = a0;
            if n_atoms < a0 {
                fail(K_LIMIT, 0);
            }
            prp_en[c] = n_atoms - a0;
            prp_wa[c] = n_atoms;
            prp_wn[c] = 0;
            if pw_is(pos, PW_WHEN) {
                pa_next();
                prp_old = 1;
                let w0 = n_atoms;
                cond();
                prp_old = 0;
                if n_atoms < w0 || pos == 0 {
                    fail(K_LIMIT, 0);
                }
                prp_wa[c] = w0;
                prp_wn[c] = n_atoms - w0;
                prp_te[c] = tk_e[pos - 1];
            }
            prp_ens = 0;
            prp_n = c + 1;
            let pe = op_pen[o];
            if pe >= MAX_ENS {
                fail(K_LIMIT, 0);
            }
            op_pen[o] = pe + 1;
        } else if pw_is(ct, PW_MODIFIES) {
            pa_next();
            if op_pmn[o] == NIL {
                op_pmn[o] = 0;
            }
            if op_pmn[o] >= MAX_MODS {
                fail(K_LIMIT, 0);
            }
            let fm = 0;
            while fm < MAX_MODS fuel MAX_MODS {
                let mt = expect(T_IDENT);
                if mt >= MAX_TOKS {
                    fail(K_LIMIT, 0);
                }
                let st = find_state(tk_s[mt], tk_e[mt]);
                if st == NIL || st >= MAX_STATES {
                    fail_m(K_NAME, tk_line[mt], 24, mt, 0);
                }
                let m = prp_nm;
                if m >= MAX_MODS {
                    fail_m(K_LIMIT, tk_line[mt], 76, mt, 0);
                }
                prp_mst[m] = st;
                prp_mk0[m] = NIL;
                prp_mk1[m] = NO_KEY;
                if st_kind[st] != 0 && tk_tag[pos] == T_LBRACKET {
                    map_keys(st);
                    prp_mk0[m] = mk0;
                    prp_mk1[m] = mk1;
                }
                prp_nm = m + 1;
                let pm = op_pmn[o];
                if pm >= MAX_MODS {
                    fail(K_LIMIT, 0);
                }
                op_pmn[o] = pm + 1;
                if tk_tag[pos] != T_COMMA {
                    break;
                }
                pa_next();
                fm = fm + 1;
            }
        } else {
            break;
        }
        fk = fk + 1;
    }
    prp_inop = 0;
    return 0;
}

// 1 if src[s..e] is the word cost (not reserved: a name elsewhere).
@total fn src_is_cost(s: u64, e: u64) -> u64 {
    if e < s || e - s != 4 {
        return 0;
    }
    if s > PA_SRC4 {
        fail(K_LIMIT, 0);
    }
    let i = 0;
    while i < 4 fuel 4 {
        if src[s + i] != pc_cost[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// hillclimb facts (docs/HILLCLIMB.md, "Implemented: facts"): an op's
// optional 'facts { ... }' clause, right after its parameter list. The
// parser keeps only its token span (op_fx0[o] the word facts, op_fx1[o]
// its closing brace, NIL without one); tlc check and tlc facts read and
// verify it (tlc.tl fx_clauses), and every other reader (gen0, the
// interpreter, the backends) never sees it, so a facts clause changes no
// generated code. It comes before the zone clauses so that op_bt, where
// flow.tl and gen0 start looking for the body's '{', is past it.
var op_fx0: [u64; MAX_OPS];
var op_fx1: [u64; MAX_OPS];
var pc_facts: [u8; 8] = "facts";

// 1 if token t is the identifier facts followed by '{' (not reserved).
@total fn tok_is_facts(t: u64) -> u64 {
    if t >= PA_TOKS1 {
        return 0;
    }
    if tk_tag[t] != T_IDENT || tk_tag[t + 1] != T_LBRACE {
        return 0;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if e < s || e - s != 5 || s > PA_SRC8 {
        return 0;
    }
    let i = 0;
    while i < 5 fuel 5 {
        if src[s + i] != pc_facts[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The facts clause at pos, if any, for the op being parsed (nt its name):
// its braces must balance before the end of the file.
@total fn op_facts(nt: u64) -> u64 {
    let o = n_ops;
    if o >= MAX_OPS || nt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    op_fx0[o] = NIL;
    op_fx1[o] = NIL;
    if !tok_is_facts(pos) {
        return 0;
    }
    op_fx0[o] = pos;
    pa_next();
    let dep = 0;
    let fk = 0;
    while fk < MAX_TOKS fuel MAX_TOKS {
        let t = pos;
        if t >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        if tk_tag[t] == T_EOF {
            fail_m(K_SYNTAX, tk_line[nt], 82, nt, 0);
        }
        if tk_tag[t] == T_LBRACE && dep < MAX_TOKS {
            dep = dep + 1;
        }
        if tk_tag[t] == T_RBRACE {
            if dep == 0 {
                fail(K_LIMIT, 0);
            }
            dep = dep - 1;
            if dep == 0 {
                op_fx1[o] = t;
                pa_next();
                return 0;
            }
        }
        pa_next();
        fk = fk + 1;
    }
    fail(K_LIMIT, 0);
    return 0;
}

var pc_list: [u8; 8] = "list";

// hillclimb (aara.tl): 1 if token t is the identifier list, the head of a
// sized list type 'list[T; <= N]' (not reserved: a name elsewhere).
@total fn tok_is_list(t: u64) -> u64 {
    if t >= MAX_TOKS || tk_tag[t] != T_IDENT {
        return 0;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if e < s || e - s != 4 || s > PA_SRC4 {
        return 0;
    }
    let i = 0;
    while i < 4 fuel 4 {
        if src[s + i] != pc_list[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// hillclimb (aara.tl): steps past a vector bound 'cost (sload 7 + len(xs),
// ..)' at pos (the word cost, then its balanced parentheses), which tlc cost
// reads and checks; every other pass skips it.
@total fn op_skip_costv() -> u64 {
    pa_next();
    let cvd = 0;
    let fk = 0;
    while fk < MAX_TOKS && tk_tag[pos] != T_EOF && (cvd == 0 || tk_tag[pos] != T_LBRACE) fuel MAX_TOKS {
        if tk_tag[pos] == T_LPAREN {
            if cvd >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            cvd = cvd + 1;
        } else if tk_tag[pos] == T_RPAREN {
            if cvd == 0 {
                break;
            }
            cvd = cvd - 1;
        }
        pa_next();
        if cvd == 0 {
            break;
        }
        fk = fk + 1;
    }
    return 0;
}

fn op() -> u64 {
    let kw = expect_word(W_OP);
    let nt = new_name();
    if n_ops == MAX_OPS {
        if kw >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_LIMIT, tk_line[kw], 43, kw, 0);
    }
    cur_p0 = n_pa;
    cur_np = 0;
    cur_l0 = n_la;
    cur_nl = 0;
    cur_t0 = n_ops * MAX_TERMS;
    cur_nt = 0;
    in_op = 1;
    expect(T_LPAREN);
    let fk1338 = 0;
    while fk1338 < MAX_TOKS && tk_tag[pos] != T_RPAREN fuel MAX_TOKS {
        if cur_np != 0 {
            expect(T_COMMA);
        }
        let pt = new_name();
        expect(T_COLON);
        let tt = pos;
        let ty = 0;
        // hillclimb (aara.tl): 'list[T; <= N]', a sized list, is the array
        // parameter T[N] with its bound in the type (tlc cost's size |name|).
        let lst = 0;
        if tok_is_list(tt) && tk_tag[peek_at(1)] == T_LBRACKET {
            pa_skip(2);
            tt = pos;
            lst = 1;
        }
        if is_kw(tt, W_ADDRESS) {
            ty = 0;
        } else if is_kw(tt, W_U256) {
            ty = 1;
        } else if is_kw(tt, W_U64) {
            ty = 2;
        } else if is_kw(tt, W_BYTES32) {
            ty = 3;
        } else if lang2 && is_kw(tt, W_U128) {
            ty = 4;
        } else {
            if tt >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_SYNTAX, tk_line[tt], 11, tt, 0);
        }
        pa_next();
        // lang3: an array parameter, T[N] (1 <= N <= MAX_ALEN, T address,
        // u256 or bytes32).
        let role = 0;
        let alen = 0;
        if lst || (pos < MAX_TOKS && tk_tag[pos] == T_LBRACKET) {
            if lst {
                expect(T_SEMI);
                expect(T_LE);
            } else {
                pa_next();
            }
            let nt2 = expect(T_NUMBER);
            if nt2 >= MAX_TOKS || n_exprs >= MAX_EXPRS {
                fail(K_LIMIT, 0);
            }
            if !parse_lit(n_exprs, tk_s[nt2], tk_e[nt2]) {
                fail_m(K_SYNTAX, tk_line[nt2], 21, nt2, 0);
            }
            let l0 = limb[n_exprs * 4];
            // elements of whole words: address, u256, bytes32
            if limb[n_exprs * 4 + 1] != 0 || limb[n_exprs * 4 + 2] != 0 || limb[n_exprs * 4 + 3] != 0 || l0 == 0 || l0 > MAX_ALEN || ty == 2 || ty == 4 {
                fail_m(K_TYPE, tk_line[nt2], 71, nt2, 0);
            }
            expect(T_RBRACKET);
            role = 1;
            alen = l0;
        }
        let lab = fl_label();
        if cur_np >= MAX_PARAMS {
            if tt >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_LIMIT, tk_line[tt], 12, nt, 0);
        }
        if n_pa >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        pa_lab[n_pa] = lab;
        if pt >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        pa_s[n_pa] = tk_s[pt];
        pa_e[n_pa] = tk_e[pt];
        pa_ty[n_pa] = ty;
        pa_role[n_pa] = role;
        pa_alen[n_pa] = alen;
        n_pa = n_pa + 1;
        cur_np = cur_np + 1;
        fk1338 = fk1338 + 1;
    }
    if fk1338 >= MAX_TOKS {
        if tk_tag[pos] != T_RPAREN {
            fail(K_LIMIT, 0);
        }
    }
    expect(T_RPAREN);
    op_facts(nt);
    fl_op_clauses();
    // lang3: an optional 'rollback' (op_rb).
    op_rb[n_ops] = 0;
    if tk_tag[pos] == T_IDENT && src_is_rb(tk_s[pos], tk_e[pos]) {
        pa_next();
        op_rb[n_ops] = 1;
    }
    // hillclimb (aara.tl): a vector bound 'cost (sload 7 + len(xs), ..)',
    // read and checked by tlc cost; every other pass skips it.
    if tk_tag[pos] == T_IDENT && src_is_cost(tk_s[pos], tk_e[pos]) && tk_tag[peek_at(1)] == T_LPAREN {
        op_skip_costv();
    }
    // lang3: an optional cost bound, 'cost N' (N < 2^32 storage operations).
    op_cost[n_ops] = NIL;
    if tk_tag[pos] == T_IDENT && src_is_cost(tk_s[pos], tk_e[pos]) {
        pa_next();
        let ct = expect(T_NUMBER);
        if n_exprs == MAX_EXPRS {
            if ct >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_LIMIT, tk_line[ct], 27, ct, 0);
        }
        if ct >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        if !parse_lit(n_exprs, tk_s[ct], tk_e[ct]) {
            fail_m(K_SYNTAX, tk_line[ct], 21, ct, 0);
        }
        if limb[n_exprs * 4 + 1] != 0 || limb[n_exprs * 4 + 2] != 0 || limb[n_exprs * 4 + 3] != 0 || limb[n_exprs * 4] >= 4294967295 {
            fail_m(K_TYPE, tk_line[ct], 44, ct, 0);
        }
        op_cost[n_ops] = limb[n_exprs * 4];
    }
    op_props(nt);
    blk_depth = 0;
    let body = block();
    for_rules(body);
    let po = n_ops;
    if po >= MAX_OPS || nt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if (op_pen[po] != 0 || op_pmn[po] != NIL) && has_for(body) {
        fail_m(K_TYPE, tk_line[nt], 75, nt, 0);
    }
    if op_cost[n_ops] != NIL && has_for(body) {
        if nt >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_TYPE, tk_line[nt], 72, nt, 0);
    }
    if nt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    op_s[n_ops] = tk_s[nt];
    op_e[n_ops] = tk_e[nt];
    if kw >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    op_line[n_ops] = tk_line[kw];
    op_p0[n_ops] = cur_p0;
    op_np[n_ops] = cur_np;
    if n_ops >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    op_l0[n_ops] = cur_l0;
    op_nl[n_ops] = cur_nl;
    op_body[n_ops] = body;
    op_t0[n_ops] = cur_t0;
    op_nt[n_ops] = cur_nt;
    op_g0[n_ops] = 0;
    op_ng[n_ops] = 0;
    n_ops = n_ops + 1;
    in_op = 0;
    return 0;
}

// A block's statements: the first, linked by s_next, or NIL.
fn block() -> u64 {
    return block_d(PS_REC);
}

// block with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn block_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    expect(T_LBRACE);
    if blk_depth >= PS_REC {
        fail(K_LIMIT, 0);
    }
    blk_depth = blk_depth + 1;
    let first = NIL;
    let last = NIL;
    let fk1439 = 0;
    while fk1439 < MAX_TOKS && tk_tag[pos] != T_RBRACE fuel MAX_TOKS {
        let s = stmt_d(dep - 1);
        if first == NIL {
            first = s;
        } else {
            if last >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            s_next[last] = s;
        }
        last = s;
        fk1439 = fk1439 + 1;
    }
    if fk1439 >= MAX_TOKS {
        if tk_tag[pos] != T_RBRACE {
            fail(K_LIMIT, 0);
        }
    }
    expect(T_RBRACE);
    if blk_depth == 0 {
        fail(K_LIMIT, 0);
    }
    blk_depth = blk_depth - 1;
    return first;
}

var pc_for: [u8; 8] = "for";
var pc_in: [u8; 8] = "in";
var pc_walk: [u8; 16] = "walkfromnext";

// 1 if token t is the identifier walk (w 0), from (w 1) or next (w 2):
// words of walk statements, not reserved (names elsewhere).
@total fn tok_is_walk(t: u64, w: u64) -> u64 {
    if t >= MAX_TOKS || tk_tag[t] != T_IDENT || w > 2 {
        return 0;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if e < s || e - s != 4 || s > PA_SRC4 {
        return 0;
    }
    let i = 0;
    while i < 4 fuel 4 {
        if src[s + i] != pc_walk[w * 4 + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// 1 if token t is the identifier for (w 0) or in (w 1): words of for loops,
// not reserved (names elsewhere).
@total fn tok_is_for(t: u64, w: u64) -> u64 {
    if t >= MAX_TOKS || tk_tag[t] != T_IDENT {
        return 0;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    let n = 3;
    if w == 1 {
        n = 2;
    }
    if e < s || e - s != n || s > PA_SRC4 {
        return 0;
    }
    let i = 0;
    while i < n fuel 3 {
        if w == 0 && src[s + i] != pc_for[i] {
            return 0;
        }
        if w == 1 && src[s + i] != pc_in[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// 1 if statement list s (and the ifs in it) holds a require.
@total fn has_require(s: u64) -> u64 {
    return has_kind_d(PS_DEPTH, s, 0);
}

// 1 if statement list s holds a for loop.
@total fn has_for(s: u64) -> u64 {
    return has_kind_d(PS_DEPTH, s, 4);
}

@rec(PS_DEPTH) @total fn has_kind_d(dep: u64, s: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let fk = 0;
    while fk < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        if sk[s] == k {
            return 1;
        }
        if sk[s] == 3 && (has_kind_d(dep - 1, s_c[s], k) || has_kind_d(dep - 1, s_d[s], k)) {
            return 1;
        }
        if sk[s] == 4 && has_kind_d(dep - 1, s_c[s], k) {
            return 1;
        }
        s = s_next[s];
        fk = fk + 1;
    }
    if fk >= MAX_STMTS {
        if s < MAX_STMTS {
            fail(K_LIMIT, 0);
        }
    }
    return 0;
}

// An op body's for loops (each at its top level, which the parser enforces):
// one that writes state is the body's last statement and holds no require,
// so every check of the op still comes before its first write (a revert in
// a later iteration would follow an earlier one's writes).
@total fn for_rules(s: u64) -> u64 {
    let fk = 0;
    while fk < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        if sk[s] == 4 && s_e[s] != 0 && (s_next[s] != NIL || (s_d[s] != 0 && op_rollback(n_ops) == 0)) {
            let t = s_f[s];
            if t >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_TYPE, tk_line[t], 70, t, 0);
        }
        s = s_next[s];
        fk = fk + 1;
    }
    if fk >= MAX_STMTS {
        if s < MAX_STMTS {
            fail(K_LIMIT, 0);
        }
    }
    return 0;
}

// lang3: 'for x in arr { ... }' over the op's array parameter arr, at the
// op body's top level and not nested. x is a parameter of the array's
// element type, in scope in the body alone; the body reads no earlier local
// (the checker checks it as an op of its own, from any state the
// invariants admit). Statement kind 4: s_a the element's parameter index,
// s_b the array's, s_c the body, s_d 1 if the body holds a require, s_e
// the states it writes (op_wmask), s_f the for token.
fn for_stmt(first: u64, line: u64) -> u64 {
    return for_stmt_d(PS_REC, first, line);
}

// for_stmt with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn for_stmt_d(dep: u64, first: u64, line: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if in_for || blk_depth != 1 {
        fail_m(K_TYPE, line, 69, first, 0);
    }
    pa_next();
    let et = expect(T_IDENT);
    pa_next();
    let at = expect(T_IDENT);
    if et >= MAX_TOKS || at >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let ap = find_arr(tk_s[at], tk_e[at]);
    if ap == NIL {
        fail_m(K_NAME, tk_line[at], 24, at, 0);
    }
    if find_local(tk_s[et], tk_e[et]) != NIL || find_param(tk_s[et], tk_e[et]) != NIL || find_state(tk_s[et], tk_e[et]) != NIL || find_const(tk_s[et], tk_e[et]) != NIL || find_arr(tk_s[et], tk_e[et]) != NIL {
        fail_m(K_NAME, tk_line[et], 4, et, 0);
    }
    if cur_np >= MAX_PARAMS {
        fail_m(K_LIMIT, line, 12, first, 0);
    }
    if n_pa >= MAX_ALL_PARAMS || cur_p0 + ap >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let ak = cur_p0 + ap;
    if ak >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let ek = n_pa;
    pa_s[ek] = tk_s[et];
    pa_e[ek] = tk_e[et];
    pa_ty[ek] = pa_ty[ak];
    pa_lab[ek] = pa_lab[ak];
    pa_role[ek] = 2;
    pa_alen[ek] = 0;
    n_pa = n_pa + 1;
    let ep = cur_np;
    cur_np = cur_np + 1;
    let nl0 = cur_nl;
    let i = 0;
    while i < nl0 fuel MAX_LOCALS {
        let li = cur_l0 + i;
        if li >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        if la_hid[li] == 0 {
            la_hid[li] = 2;
        }
        i = i + 1;
    }
    let head_end = tk_s[pos];
    in_for = 1;
    let body = block_d(dep - 1);
    in_for = 0;
    i = 0;
    while i < cur_nl fuel MAX_LOCALS {
        let li = cur_l0 + i;
        if li >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        if i < nl0 && la_hid[li] == 2 {
            la_hid[li] = 0;
        }
        if i >= nl0 {
            la_hid[li] = 1;
        }
        i = i + 1;
    }
    pa_role[ek] = 3;
    if first >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let s = add_stmt(4, line, tk_s[first], trim_end(tk_s[first], head_end));
    s_a[s] = ep;
    s_b[s] = ap;
    s_c[s] = body;
    s_d[s] = has_require(body);
    s_e[s] = op_wmask(body);
    s_f[s] = first;
    return s;
}

// lang3: 'walk v from CELL next NEXT { ... }': a linked list's walk, at the
// op body's top level and not nested, as a for loop. CELL is a u128 state
// cell (its value the first link), NEXT a map[u128] u128 state or a u128
// scalar; v is a fresh u128 parameter, in scope in the body alone, and the
// body runs for v = CELL, then NEXT[v] (or NEXT, read after the body, which
// set it: a ghost the body writes from the layout it read) while v is not
// 0. The body reads no
// earlier local (the checker checks it as an op of its own, from any state
// the invariants admit, as a for loop's). Statement kind 4 as a for loop's,
// with s_b NIL, s_wh CELL's expression and s_wn NEXT.
fn walk_stmt(first: u64, line: u64) -> u64 {
    return walk_stmt_d(PS_REC, first, line);
}

// walk_stmt with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn walk_stmt_d(dep: u64, first: u64, line: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if in_for || blk_depth != 1 {
        fail_m(K_TYPE, line, 69, first, 0);
    }
    pa_next();
    let vt = expect(T_IDENT);
    if !lang2 || !tok_is_walk(pos, 1) {
        fail_m(K_TYPE, line, 81, pos, 0);
    }
    pa_next();
    let ht = pos;
    let h = expr();
    if h >= MAX_EXPRS || ht >= MAX_TOKS || vt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if (ek[h] != 3 && ek[h] != 4) || e_a[h] >= MAX_STATES {
        fail_m(K_TYPE, tk_line[ht], 81, ht, 0);
    }
    let hs = e_a[h];
    if hs >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_u128[hs] != 1 || st_ext[hs] {
        fail_m(K_TYPE, tk_line[ht], 81, ht, 0);
    }
    if !tok_is_walk(pos, 2) {
        fail_m(K_TYPE, line, 81, pos, 0);
    }
    pa_next();
    let nt = expect(T_IDENT);
    if nt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let ns = find_state(tk_s[nt], tk_e[nt]);
    if ns == NIL || ns >= MAX_STATES {
        fail_m(K_TYPE, tk_line[nt], 81, nt, 0);
    }
    if (st_kind[ns] != 0 && (st_kind[ns] != 1 || st_k0ty[ns] != 4)) || st_u128[ns] != 1 || st_ext[ns] {
        fail_m(K_TYPE, tk_line[nt], 81, nt, 0);
    }
    if find_local(tk_s[vt], tk_e[vt]) != NIL || find_param(tk_s[vt], tk_e[vt]) != NIL || find_state(tk_s[vt], tk_e[vt]) != NIL || find_const(tk_s[vt], tk_e[vt]) != NIL || find_arr(tk_s[vt], tk_e[vt]) != NIL {
        fail_m(K_NAME, tk_line[vt], 4, vt, 0);
    }
    if cur_np >= MAX_PARAMS {
        fail_m(K_LIMIT, line, 12, first, 0);
    }
    if n_pa >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let ek2 = n_pa;
    pa_s[ek2] = tk_s[vt];
    pa_e[ek2] = tk_e[vt];
    pa_ty[ek2] = 4;
    pa_lab[ek2] = 0;
    pa_role[ek2] = 2;
    pa_alen[ek2] = 0;
    n_pa = n_pa + 1;
    let ep = cur_np;
    cur_np = cur_np + 1;
    let nl0 = cur_nl;
    let i = 0;
    while i < nl0 fuel MAX_LOCALS {
        let li = cur_l0 + i;
        if li >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        if la_hid[li] == 0 {
            la_hid[li] = 2;
        }
        i = i + 1;
    }
    let head_end = tk_s[pos];
    in_for = 1;
    let body = block_d(dep - 1);
    in_for = 0;
    i = 0;
    while i < cur_nl fuel MAX_LOCALS {
        let li = cur_l0 + i;
        if li >= MAX_ALL_LOCALS {
            fail(K_LIMIT, 0);
        }
        if i < nl0 && la_hid[li] == 2 {
            la_hid[li] = 0;
        }
        if i >= nl0 {
            la_hid[li] = 1;
        }
        i = i + 1;
    }
    pa_role[ek2] = 3;
    if first >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let s = add_stmt(4, line, tk_s[first], trim_end(tk_s[first], head_end));
    s_a[s] = ep;
    s_b[s] = NIL;
    s_c[s] = body;
    s_d[s] = has_require(body);
    s_e[s] = op_wmask(body);
    s_f[s] = first;
    s_wh[s] = h;
    s_wn[s] = ns;
    return s;
}

fn stmt() -> u64 {
    return stmt_d(PS_REC);
}

// stmt with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn stmt_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let first = pos;
    if first >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let line = tk_line[first];
    if is_kw(first, W_REQUIRE) {
        pa_next();
        let a0 = n_atoms;
        cond();
        let na0 = n_atoms;
        if na0 < a0 {
            fail(K_LIMIT, 0);
        }
        let na = na0 - a0;
        expect_word(W_ELSE);
        let et = expect(T_IDENT);
        let semi = expect(T_SEMI);
        let s = add_stmt(0, line, tk_s[first], tk_e[semi]);
        s_a[s] = a0;
        s_b[s] = na;
        if et >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        s_c[s] = tk_s[et];
        s_d[s] = tk_e[et];
        return s;
    }
    if is_kw(first, W_LET) {
        pa_next();
        let nt = new_name();
        expect(T_ASSIGN);
        let e = expr();
        let semi = expect(T_SEMI);
        if cur_nl >= MAX_LOCALS {
            fail_m(K_LIMIT, line, 13, first, 0);
        }
        if n_la >= MAX_ALL_LOCALS {
            fail(K_LIMIT, line);
        }
        if nt >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        la_s[n_la] = tk_s[nt];
        la_e[n_la] = tk_e[nt];
        n_la = n_la + 1;
        cur_nl = cur_nl + 1;
        let s = add_stmt(1, line, tk_s[first], tk_e[semi]);
        s_a[s] = cur_nl - 1;
        s_b[s] = e;
        return s;
    }
    if tok_is_for(first, 0) && tk_tag[peek_at(1)] == T_IDENT && tok_is_for(peek_at(2), 1) {
        return for_stmt_d(dep - 1, first, line);
    }
    if tok_is_walk(first, 0) && tk_tag[peek_at(1)] == T_IDENT && tok_is_walk(peek_at(2), 1) {
        return walk_stmt_d(dep - 1, first, line);
    }
    if is_kw(first, W_IF) {
        pa_next();
        let a0 = n_atoms;
        cond();
        let na0 = n_atoms;
        if na0 < a0 {
            fail(K_LIMIT, 0);
        }
        let na = na0 - a0;
        let head_end = tk_s[pos];
        let th = block_d(dep - 1);
        let el = NIL;
        if is_kw(pos, W_ELSE) {
            pa_next();
            if is_kw(pos, W_IF) {
                el = stmt_d(dep - 1);
            } else {
                el = block_d(dep - 1);
            }
        }
        let s = add_stmt(3, line, tk_s[first], trim_end(tk_s[first], head_end));
        s_a[s] = a0;
        s_b[s] = na;
        s_c[s] = th;
        s_d[s] = el;
        return s;
    }
    // Assignment.
    let tt = expect(T_IDENT);
    if tt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let st = find_state(tk_s[tt], tk_e[tt]);
    if st == NIL {
        if find_local(tk_s[tt], tk_e[tt]) != NIL || find_param(tk_s[tt], tk_e[tt]) != NIL {
            fail_m(K_TYPE, tk_line[tt], 14, tt, 0);
        }
        fail_m(K_NAME, tk_line[tt], 8, tt, 0);
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_ext[st] {
        fail_m(K_TYPE, tk_line[tt], 45, tt, 0);
    }
    let target = 0;
    let k0 = 0;
    let k1 = 0;
    if st_kind[st] != 0 {
        map_keys(st);
        target = 1;
        k0 = mk0;
        k1 = mk1;
    }
    let ot = pos;
    let aop = 0;
    if ot >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[ot] == T_ASSIGN {
        aop = 0;
    } else if tk_tag[ot] == T_PLUS_ASSIGN {
        aop = 1;
    } else if tk_tag[ot] == T_MINUS_ASSIGN {
        aop = 2;
    } else {
        if ot >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_SYNTAX, tk_line[ot], 15, ot, 0);
    }
    pa_next();
    let e = 0;
    if st_bool[st] {
        let vt = pos;
        let tv = is_kw(vt, W_TRUE);
        if aop != 0 || !(tv || is_kw(vt, W_FALSE)) {
            if vt >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_TYPE, tk_line[vt], 46, tt, 0);
        }
        pa_next();
        e = add_small(tv);
    } else if st_opaque(st) != NIL {
        e = opaque_value(st_opaque(st), aop);
    } else {
        e = expr();
    }
    let semi = expect(T_SEMI);
    let s = add_stmt(2, line, tk_s[first], tk_e[semi]);
    s_a[s] = target;
    s_b[s] = st;
    s_c[s] = k0;
    s_d[s] = k1;
    s_e[s] = aop;
    s_f[s] = e;
    return s;
}

// A literal expression 0 or 1.
@total fn add_small(v: u64) -> u64 {
    if n_exprs == MAX_EXPRS {
        fail_m(K_LIMIT, line_at(pos), 27, pos, 0);
    }
    u_set(n_exprs, v, 0, 0, 0);
    return add_expr(0, 0, 0, 0);
}

// A literal expression with the value of limb slot d (a constant).
fn add_lit_slot(d: u64) -> u64 {
    if n_exprs == MAX_EXPRS {
        fail_m(K_LIMIT, line_at(pos), 27, pos, 0);
    }
    u_copy(n_exprs, d);
    return add_expr(0, 0, 0, 0);
}

// The right side of x = ... for an opaque x of type ty (3 bytes32, 0
// address): a parameter, constant, scalar or map cell of that type.
fn opaque_value(ty: u64, aop: u64) -> u64 {
    let vt = pos;
    if aop != 0 {
        if vt >= MAX_TOKS || vt == 0 {
            fail(K_LIMIT, 0);
        }
        fail_m(K_TYPE, tk_line[vt], 47, vt - 1, 0);
    }
    if vt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[vt] != T_IDENT {
        fail_m(K_TYPE, tk_line[vt], 48, vt, 0);
    }
    let s = tk_s[vt];
    let e = tk_e[vt];
    let p = find_param(s, e);
    if p != NIL {
        let gb1677 = cur_p0;
        if gb1677 >= MAX_ALL_PARAMS || p >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        let gx1677 = gb1677 + p;
        if gx1677 >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        if pa_ty[gx1677] != ty {
            fail_m(K_TYPE, tk_line[vt], 48, vt, 0);
        }
        pa_next();
        return add_expr(1, p, 0, 0);
    }
    let c = find_const(s, e);
    if c != NIL {
        if c >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        if cn_ty[c] != ty {
            fail_m(K_TYPE, tk_line[vt], 48, vt, 0);
        }
        pa_next();
        return add_lit_slot(CN_SLOT + c);
    }
    if find_local(s, e) == NIL {
        let st = find_state(s, e);
        if st != NIL {
            if st_opaque(st) != ty {
                fail_m(K_TYPE, tk_line[vt], 48, vt, 0);
            }
            pa_next();
            if st >= MAX_STATES {
                fail(K_LIMIT, 0);
            }
            if st_kind[st] == 0 {
                return add_expr(3, st, 0, 0);
            }
            // A copy from a map1 or map2 cell of the same type.
            map_keys(st);
            return add_expr(4, st, mk0, mk1);
        }
    }
    fail_m(K_TYPE, tk_line[vt], 48, vt, 0);
    return 0;
}

// The keys of a map reference into mk0, mk1 (KeyRef codes).
fn map_keys(st: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    let k0 = key(st_k0ty[st]);
    let k1 = NO_KEY;
    if st_kind[st] == 2 {
        k1 = key(st_k1ty[st]);
    }
    mk0 = k0;
    mk1 = k1;
    return 0;
}

// Record a constant or cell key as one of the current op's terms.
@total fn add_term(k: u64, line: u64) -> u64 {
    let i = 0;
    let fk1691 = 0;
    while fk1691 < MAX_TERMS && i < cur_nt fuel MAX_TERMS {
        let gb1736 = cur_t0;
        if gb1736 >= 65536 || i >= 65536 {
            fail(K_LIMIT, 0);
        }
        let gx1736 = gb1736 + i;
        if gx1736 >= 65536 {
            fail(K_LIMIT, 0);
        }
        if tm_k[gx1736] == k {
            return 0;
        }
        i = i + 1;
        fk1691 = fk1691 + 1;
    }
    if fk1691 >= MAX_TERMS {
        if i < cur_nt {
            fail(K_LIMIT, 0);
        }
    }
    if cur_nt >= term_cap() {
        fail_m(K_LIMIT, line, 49, pos, 0);
    }
    let t0 = cur_t0;
    let nt = cur_nt;
    if t0 >= 65536 || nt >= 65536 {
        fail(K_LIMIT, 0);
    }
    let tx = t0 + nt;
    if tx >= 65536 {
        fail(K_LIMIT, 0);
    }
    tm_k[tx] = k;
    cur_nt = nt + 1;
    return 0;
}

// "[" key "]" for a key of type ty: a parameter p, a constant
// (KEY_CONST + c), an opaque map1 cell state[param < 8] of the key's type
// (KEY_CELL + s * 8 + p), a scalar cell (KEY_SCALAR + s), any other map
// cell (KEY_NODE + n) or, in a keyed invariant, its bound variable
// (KEY_BOUND).
fn key(ty: u64) -> u64 {
    return key_d(PS_REC, ty);
}

// key with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn key_d(dep: u64, ty: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    expect(T_LBRACKET);
    let t = expect(T_IDENT);
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let s = tk_s[t];
    let e = tk_e[t];
    let k = 0;
    if tk_tag[pos] == T_LBRACKET {
        k = cell_key_d(dep - 1, t, ty);
    } else if kb_on && src_eq(kb_s, kb_e, s, e) {
        if kb_ty != ty {
            if t >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_TYPE, tk_line[t], 50, t, 0);
        }
        k = KEY_BOUND;
    } else if kb2_on && src_eq(kb2_s, kb2_e, s, e) {
        if kb2_ty != ty {
            if t >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_TYPE, tk_line[t], 50, t, 0);
        }
        k = KEY_BOUND2;
    } else {
        let p = find_param(s, e);
        if p != NIL {
            let gb1782 = cur_p0;
            if gb1782 >= MAX_ALL_PARAMS || p >= MAX_ALL_PARAMS {
                fail(K_LIMIT, 0);
            }
            let gx1782 = gb1782 + p;
            if gx1782 >= MAX_ALL_PARAMS {
                fail(K_LIMIT, 0);
            }
            if pa_ty[gx1782] != ty {
                if t >= MAX_TOKS {
                    fail(K_LIMIT, 0);
                }
                fail_m(K_TYPE, tk_line[t], 17, t, 0);
            }
            k = p;
        } else {
            let c = find_const(s, e);
            if c != NIL {
                if c >= MAX_CONSTS {
                    fail(K_LIMIT, 0);
                }
                if cn_ty[c] != ty {
                    if t >= MAX_TOKS {
                        fail(K_LIMIT, 0);
                    }
                    fail_m(K_TYPE, tk_line[t], 50, t, 0);
                }
                k = KEY_CONST + c;
            } else {
                // A scalar cell read as a key: an address or bytes32 scalar
                // of the key's type, or a u256 scalar keying a u64 map.
                let st = find_state(s, e);
                if st == NIL || st >= MAX_STATES || st_kind[st] != 0 {
                    if t >= MAX_TOKS {
                        fail(K_LIMIT, 0);
                    }
                    fail_m(K_NAME, tk_line[t], 16, t, 0);
                }
                if !in_op {
                    if t >= MAX_TOKS {
                        fail(K_LIMIT, 0);
                    }
                    fail_m(K_TYPE, tk_line[t], 51, t, 0);
                }
                if !key_fits(st, ty) {
                    if t >= MAX_TOKS {
                        fail(K_LIMIT, 0);
                    }
                    fail_m(K_TYPE, tk_line[t], 50, t, 0);
                }
                k = KEY_SCALAR + st;
            }
        }
    }
    expect(T_RBRACKET);
    if k >= KEY_CONST && in_op {
        add_term(k, tk_line[t]);
    }
    return k;
}

// Whether state st's value can key a map key of type ty: an address or
// bytes32 value of that type, or a numeric (u256, u128) value for u64 or
// u128 (check.tl's ck_key_fits proves it fits).
@total fn key_fits(st: u64, ty: u64) -> u64 {
    if ty == 0 {
        if st >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        return st_addr[st];
    }
    if ty == 3 {
        if st >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        return st_b32[st];
    }
    if ty == 2 || ty == 4 {
        if st >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        return st_opaque(st) == NIL && !st_bool[st];
    }
    return 0;
}

// A map cell m[..] read as a key of type ty (t its name token, at '[').
fn cell_key(t: u64, ty: u64) -> u64 {
    return cell_key_d(PS_REC, t, ty);
}

// cell_key with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn cell_key_d(dep: u64, t: u64, ty: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let st = find_state(tk_s[t], tk_e[t]);
    if st == NIL {
        fail_m(K_NAME, tk_line[t], 8, t, 0);
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_kind[st] == 0 || !in_op || !key_fits(st, ty) {
        fail_m(K_TYPE, tk_line[t], 52, t, 0);
    }
    if kdepth >= MAX_KDEPTH {
        fail_m(K_LIMIT, tk_line[t], 53, t, 0);
    }
    kdepth = kdepth + 1;
    let k0 = key_d(dep - 1, st_k0ty[st]);
    let k1 = NO_KEY;
    if st_kind[st] == 2 {
        k1 = key_d(dep - 1, st_k1ty[st]);
    }
    if kdepth == 0 {
        fail(K_LIMIT, 0);
    }
    kdepth = kdepth - 1;
    if st_kind[st] == 1 && st_opaque(st) == ty && k0 < 8 {
        return KEY_CELL + st * 8 + k0;
    }
    return intern_node(st, k0, k1, tk_line[t]);
}

@total fn intern_node(st: u64, k0: u64, k1: u64, line: u64) -> u64 {
    let i = 0;
    while i < n_kn fuel MAX_KNODES {
        if kn_st[i] == st && kn_k0[i] == k0 && kn_k1[i] == k1 {
            return KEY_NODE + i;
        }
        i = i + 1;
    }
    if n_kn >= MAX_KNODES {
        fail_m(K_LIMIT, line, 54, pos, 0);
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    kn_st[n_kn] = st;
    kn_k0[n_kn] = k0;
    kn_k1[n_kn] = k1;
    n_kn = n_kn + 1;
    return KEY_NODE + n_kn - 1;
}

fn cond() -> u64 {
    let fk1865 = 0;
    while fk1865 < MAX_TOKS fuel MAX_TOKS {
        atom();
        if tk_tag[pos] != T_ANDAND {
            break;
        }
        pa_next();
        fk1865 = fk1865 + 1;
    }
    if fk1865 >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    return 0;
}

@total fn address_param(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] != T_IDENT {
        return NIL;
    }
    let idx = find_param(tk_s[t], tk_e[t]);
    if idx == NIL {
        return NIL;
    }
    if cur_p0 >= MAX_ALL_PARAMS || idx >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let pi = cur_p0 + idx;
    if pi >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    if pa_ty[pi] != 0 {
        return NIL;
    }
    return idx;
}

// Whether token t starts a non-parameter address operand or the literal 0
// (the right side of an address parameter's equality with a cell or const).
@total fn opaque_rhs(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] == T_NUMBER {
        return is_zero_lit(t);
    }
    if tk_tag[t] != T_IDENT {
        return 0;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if find_param(s, e) != NIL || find_local(s, e) != NIL {
        return 0;
    }
    let c = find_const(s, e);
    if c != NIL {
        if c >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        return cn_ty[c] == 0;
    }
    let st = find_state(s, e);
    if st == NIL {
        return 0;
    }
    return st_opaque(st) == 0;
}

// Whether number token t is the literal 0 (parsed into the free slot).
@total fn is_zero_lit(t: u64) -> u64 {
    let d = n_exprs;
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if !parse_lit(d, tk_s[t], tk_e[t]) {
        return 0;
    }
    return limb[d * 4] == 0 && limb[d * 4 + 1] == 0 && limb[d * 4 + 2] == 0 && limb[d * 4 + 3] == 0;
}

// The type of the last opaque_operand (3 bytes32, 0 address).
var oo_ty: u64;

// A bytes32 or address operand of an equality: a parameter, constant or
// cell of that type, as an expression (its type in oo_ty), else NIL.
fn opaque_operand() -> u64 {
    let t = pos;
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    // old(cell) of an address or bytes32 state.
    let ob = 0;
    let os = old_st(t);
    if os != NIL && st_opaque(os) != NIL {
        old_open(t);
        ob = 1;
        t = pos;
    }
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] != T_IDENT {
        return NIL;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if find_local(s, e) != NIL {
        return NIL;
    }
    let p = find_param(s, e);
    if p != NIL {
        let gb2017 = cur_p0;
        if gb2017 >= MAX_ALL_PARAMS || p >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        let gx2017 = gb2017 + p;
        if gx2017 >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        let pt = pa_ty[gx2017];
        if pt != 3 && pt != 0 {
            return NIL;
        }
        pa_next();
        oo_ty = pt;
        return add_expr(1, p, 0, 0);
    }
    let c = find_const(s, e);
    if c != NIL {
        if c >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        if cn_ty[c] != 3 && cn_ty[c] != 0 {
            return NIL;
        }
        pa_next();
        oo_ty = cn_ty[c];
        return add_lit_slot(CN_SLOT + c);
    }
    let st = find_state(s, e);
    if st == NIL || st_opaque(st) == NIL {
        return NIL;
    }
    let ty = st_opaque(st);
    pa_next();
    let x = 0;
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_kind[st] == 0 {
        x = add_expr(3, st, 0, 0);
    } else {
        if !in_op && !kb_on {
            if t >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_TYPE, tk_line[t], 55, t, 0);
        }
        map_keys(st);
        x = add_expr(4, st, mk0, mk1);
    }
    if ob {
        old_close();
    }
    oo_ty = ty;
    return x;
}

fn atom() -> u64 {
    return atom_d(PS_REC);
}

// atom with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn atom_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if fl_wraps_atom() {
        pa_skip(2);
        let w = atom_d(dep - 1);
        expect(T_RPAREN);
        return w;
    }
    let a = address_param(pos);
    if a != NIL && (address_param(peek_at(2)) != NIL || !opaque_rhs(peek_at(2))) {
        let ot = peek_at(1);
        if tk_tag[ot] != T_EQ && tk_tag[ot] != T_NE {
            fail_m(K_TYPE, tk_line[ot], 18, ot, 0);
        }
        let bt = peek_at(2);
        let b = address_param(bt);
        if b == NIL {
            fail_m(K_TYPE, tk_line[bt], 19, bt, 0);
        }
        pa_skip(3);
        return add_atom(1, tk_tag[ot] == T_EQ, a, b);
    }
    // A bool cell, read as cell == 1 (or == 0 under '!').
    let neg = tk_tag[pos] == T_BANG;
    let bt = pos;
    if neg {
        bt = peek_at(1);
    }
    // read(x) or read(m[k]) in an ensures goal: 1 if the path read the
    // cell (expression kinds 15 and 16).
    if bt < MAX_TOKS && bt + 1 < MAX_TOKS && pw_is(bt, PW_READ) && tk_tag[bt + 1] == T_LPAREN && prp_ens {
        return read_atom(neg, bt);
    }
    // old(flag) of a bool state.
    let ob = 0;
    let os = old_st(bt);
    if os != NIL {
        if os >= MAX_STATES || bt >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        if st_bool[os] {
            ob = 1;
        }
    }
    if ob {
        if neg {
            pa_skip(1);
        }
        old_open(pos);
        pa_skip(1);
        let ocell = 0;
        if os >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        if st_kind[os] == 0 {
            ocell = add_expr(3, os, 0, 0);
        } else {
            map_keys(os);
            ocell = add_expr(4, os, mk0, mk1);
        }
        old_close();
        let oone = add_small(!neg);
        return add_atom(0, 4, ocell, oone);
    }
    let bs = bool_state(bt);
    if bs != NIL {
        pa_skip(1 + neg);
        let cell = 0;
        if bs >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        if st_kind[bs] == 0 {
            cell = add_expr(3, bs, 0, 0);
        } else {
            if !in_op && !kb_on {
                fail_m(K_TYPE, tk_line[bt], 55, bt, 0);
            }
            map_keys(bs);
            cell = add_expr(4, bs, mk0, mk1);
        }
        let one = add_small(!neg);
        return add_atom(0, 4, cell, one);
    }
    if neg {
        fail_m(K_TYPE, tk_line[bt], 56, bt, 0);
    }
    let ol = opaque_operand();
    if ol != NIL {
        // A bytes32 or address value compares only for (in)equality, with
        // one of its type or the literal 0 (unset).
        let ty = oo_ty;
        let qt = pos;
        if qt >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        if tk_tag[qt] != T_EQ && tk_tag[qt] != T_NE {
            fail_m(K_TYPE, tk_line[qt], 57, qt, 0);
        }
        pa_next();
        let rt = pos;
        let orr = 0;
        if rt >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        if tk_tag[rt] == T_NUMBER && is_zero_lit(rt) {
            pa_next();
            orr = add_small(0);
        } else {
            orr = opaque_operand();
            if orr == NIL || oo_ty != ty {
                if rt >= MAX_TOKS {
                    fail(K_LIMIT, 0);
                }
                fail_m(K_TYPE, tk_line[rt], 58, rt, 0);
            }
        }
        let qop = 5;
        if tk_tag[qt] == T_EQ {
            qop = 4;
        }
        return add_atom(0, qop, ol, orr);
    }
    let l = expr();
    let ot = pos;
    let t = tk_tag[ot];
    let cop = 99;
    if t == T_LE { cop = 0; }
    if t == T_LT { cop = 1; }
    if t == T_GE { cop = 2; }
    if t == T_GT { cop = 3; }
    if t == T_EQ { cop = 4; }
    if t == T_NE { cop = 5; }
    if cop == 99 {
        fail_m(K_SYNTAX, tk_line[ot], 20, ot, 0);
    }
    pa_next();
    let r = expr();
    return add_atom(0, cop, l, r);
}

@total fn bool_state(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] != T_IDENT {
        return NIL;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if find_param(s, e) != NIL || find_local(s, e) != NIL || find_const(s, e) != NIL {
        return NIL;
    }
    let st = find_state(s, e);
    if st == NIL {
        return NIL;
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if !st_bool[st] {
        return NIL;
    }
    return st;
}

fn expr() -> u64 {
    return expr_d(PS_REC);
}

// expr with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn expr_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let l = factor_d(dep - 1);
    let fk2138 = 0;
    while fk2138 < MAX_TOKS && (tk_tag[pos] == T_PLUS || tk_tag[pos] == T_MINUS) fuel MAX_TOKS {
        let kind = 6;
        if tk_tag[pos] == T_PLUS {
            kind = 5;
        }
        pa_next();
        let r = factor_d(dep - 1);
        l = add_bin(kind, l, r);
        fk2138 = fk2138 + 1;
    }
    if fk2138 >= MAX_TOKS {
        if tk_tag[pos] == T_PLUS || tk_tag[pos] == T_MINUS {
            fail(K_LIMIT, 0);
        }
    }
    return l;
}

// factor := term (('*' | '/') operand)*: Mul (ek 9) and Div (ek 10) by a
// constant 1 <= C < 2^64 (a number or a numeric const), binding tighter
// than + and -. lang3: in an op, * or / by any other term (a parameter,
// local, cell, max_u256 or a parenthesized expression) is MulV (ek 11) or
// DivV (ek 12), e_b the right operand's expression; the checker discharges
// its overflow or nonzero-divisor obligation.
fn factor() -> u64 {
    return factor_d(PS_REC);
}

// factor with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn factor_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let l = term_d(dep - 1);
    let fk2158 = 0;
    while fk2158 < MAX_TOKS && (tk_tag[pos] == T_STAR || tk_tag[pos] == T_SLASH) fuel MAX_TOKS {
        let kind = 10;
        if tk_tag[pos] == T_STAR {
            kind = 9;
        }
        pa_next();
        if in_op && !scale_operand(pos) {
            let r = term_d(dep - 1);
            l = add_bin(kind + 2, l, r);
        } else {
            let r = scale_const();
            l = add_bin(kind, l, r);
        }
        fk2158 = fk2158 + 1;
    }
    if fk2158 >= MAX_TOKS {
        if tk_tag[pos] == T_STAR || tk_tag[pos] == T_SLASH {
            fail(K_LIMIT, 0);
        }
    }
    return l;
}

// 1 if token t starts a constant operand of * or / in scale_const's form:
// a number (except one past 2^64 - 1, a MulV/DivV operand in an op), or a
// constant name, not a local or parameter, in 1 .. 2^64 - 1 (a larger or
// zero constant is a MulV/DivV operand).
@total fn scale_operand(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] == T_NUMBER {
        if n_exprs == MAX_EXPRS || !parse_lit(n_exprs, tk_s[t], tk_e[t]) {
            return 1;
        }
        return limb[n_exprs * 4 + 1] == 0 && limb[n_exprs * 4 + 2] == 0 && limb[n_exprs * 4 + 3] == 0;
    }
    if tk_tag[t] != T_IDENT {
        return 0;
    }
    if t >= PA_TOKS1 {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t + 1] == T_LBRACKET {
        return 0;
    }
    let s = tk_s[t];
    let e = tk_e[t];
    let c = find_const(s, e);
    if c == NIL || find_local(s, e) != NIL || find_param(s, e) != NIL {
        return 0;
    }
    let v = CN_SLOT + c;
    if c >= MAX_CONSTS {
        fail(K_LIMIT, 0);
    }
    if cn_ty[c] != 1 && cn_ty[c] != 2 {
        return 1;
    }
    if v >= PA_UWORDS {
        fail(K_LIMIT, 0);
    }
    return limb[v * 4 + 1] == 0 && limb[v * 4 + 2] == 0 && limb[v * 4 + 3] == 0 && limb[v * 4] != 0;
}

// The right operand of * or /: a literal expression of a number or numeric
// constant in 1 .. 2^64 - 1, else a type error.
@total fn scale_const() -> u64 {
    let t = pos;
    if n_exprs == MAX_EXPRS {
        if t >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_LIMIT, tk_line[t], 27, t, 0);
    }
    let d = n_exprs;
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] == T_NUMBER {
        if !parse_lit(d, tk_s[t], tk_e[t]) {
            fail_m(K_SYNTAX, tk_line[t], 21, t, 0);
        }
    } else if tk_tag[t] == T_IDENT {
        if t >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        let c = find_const(tk_s[t], tk_e[t]);
        if c == NIL || find_local(tk_s[t], tk_e[t]) != NIL || find_param(tk_s[t], tk_e[t]) != NIL {
            fail_m(K_TYPE, tk_line[t], 59, t, 0);
        }
        if c >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        if cn_ty[c] != 1 && cn_ty[c] != 2 {
            fail_m(K_TYPE, tk_line[t], 60, t, 0);
        }
        u_copy(d, CN_SLOT + c);
    } else {
        if t >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_TYPE, tk_line[t], 59, t, 0);
    }
    if limb[d * 4 + 1] != 0 || limb[d * 4 + 2] != 0 || limb[d * 4 + 3] != 0 || limb[d * 4] == 0 {
        fail_m(K_TYPE, tk_line[t], 61, t, 0);
    }
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if t >= PA_TOKS1 {
        fail(K_LIMIT, 0);
    }
    pos = t + 1;
    return add_expr(0, 0, 0, 0);
}

// sum(m[k]) (KSum, ek 8): the sum over the second key of map2 m with first
// key k (the bound variable or a constant); only in invariants.
fn ksum_term(t: u64) -> u64 {
    if in_op {
        if t >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fail_m(K_TYPE, tk_line[t], 62, t, 0);
    }
    expect(T_LPAREN);
    let mt = expect(T_IDENT);
    if mt >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let st = find_state(tk_s[mt], tk_e[mt]);
    if st == NIL {
        fail_m(K_NAME, tk_line[mt], 8, mt, 0);
    }
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_kind[st] != 2 || st_bool[st] || st_opaque(st) != NIL {
        fail_m(K_TYPE, tk_line[mt], 63, mt, 0);
    }
    let k = key(st_k0ty[st]);
    expect(T_RPAREN);
    return add_expr(8, st, k, 0);
}

fn term() -> u64 {
    return term_d(PS_REC);
}

// term with a depth budget dep, which the call-depth trap bounds anyway.
@rec(PS_REC) fn term_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let t = pos;
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let tag = tk_tag[t];
    if tag == T_NUMBER {
        pa_next();
        if n_exprs == MAX_EXPRS {
            fail_m(K_LIMIT, tk_line[t], 27, t, 0);
        }
        if !parse_lit(n_exprs, tk_s[t], tk_e[t]) {
            fail_m(K_SYNTAX, tk_line[t], 21, t, 0);
        }
        return add_expr(0, 0, 0, 0);
    }
    if tag == T_LPAREN {
        pa_next();
        let e = expr_d(dep - 1);
        expect(T_RPAREN);
        return e;
    }
    if tag == T_IDENT && old_at(t) {
        old_open(t);
        let oe = expr_d(dep - 1);
        old_close();
        return oe;
    }
    if tag == T_IDENT && !in_op && is_kw(t, W_SUM) && tk_tag[peek_at(3)] != T_LBRACKET {
        // sum(m) in a linear invariant: the sum of every entry of m.
        let m = sum();
        return add_expr(7, m, 0, 0);
    }
    if tag == T_IDENT && in_op && fl_word(t, 3) && tk_tag[peek_at(1)] == T_LPAREN {
        // declassify(e): e itself; flow.tl checks where it may appear.
        fl_used = 1;
        pa_skip(2);
        let d = expr_d(dep - 1);
        expect(T_RPAREN);
        return d;
    }
    if tag == T_IDENT {
        pa_next();
        let s = tk_s[t];
        let e = tk_e[t];
        if src_is(s, e, W_MAX_U256) {
            if n_exprs == MAX_EXPRS {
                fail_m(K_LIMIT, tk_line[t], 27, t, 0);
            }
            u_set(n_exprs, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
            return add_expr(0, 0, 0, 0);
        }
        if src_is(s, e, W_MAX_U128) {
            if n_exprs == MAX_EXPRS {
                fail_m(K_LIMIT, tk_line[t], 27, t, 0);
            }
            u_set(n_exprs, U64_MAX, U64_MAX, 0, 0);
            return add_expr(0, 0, 0, 0);
        }
        if src_is(s, e, W_SUM) && tk_tag[pos] == T_LPAREN && tk_tag[peek_at(2)] == T_LBRACKET {
            return ksum_term(t);
        }
        let i = find_local(s, e);
        if i != NIL {
            return add_expr(2, i, 0, 0);
        }
        i = find_param(s, e);
        if i != NIL {
            let gb2429 = cur_p0;
            if gb2429 >= MAX_ALL_PARAMS || i >= MAX_ALL_PARAMS {
                fail(K_LIMIT, 0);
            }
            let gx2429 = gb2429 + i;
            if gx2429 >= MAX_ALL_PARAMS {
                fail(K_LIMIT, 0);
            }
            let pt = pa_ty[gx2429];
            if pt != 1 && pt != 2 && pt != 4 {
                fail_m(K_TYPE, tk_line[t], 22, t, 0);
            }
            return add_expr(1, i, 0, 0);
        }
        let c = find_const(s, e);
        if c != NIL {
            if c >= MAX_CONSTS {
                fail(K_LIMIT, 0);
            }
            if cn_ty[c] == 3 || cn_ty[c] == 0 {
                fail_m(K_TYPE, tk_line[t], 64, t, 0);
            }
            return add_lit_slot(CN_SLOT + c);
        }
        let st = find_state(s, e);
        if st != NIL {
            if st >= MAX_STATES {
                fail(K_LIMIT, 0);
            }
            if st_bool[st] || st_opaque(st) != NIL {
                fail_m(K_TYPE, tk_line[t], 65, t, 0);
            }
            if st_kind[st] == 0 {
                return add_expr(3, st, 0, 0);
            }
            if !in_op && !kb_on {
                fail_m(K_TYPE, tk_line[t], 23, t, 0);
            }
            map_keys(st);
            return add_expr(4, st, mk0, mk1);
        }
        fail_m(K_NAME, tk_line[t], 24, t, 0);
    }
    fail_m(K_SYNTAX, tk_line[t], 25, t, 0);
    return 0;
}

// --- KeyRef rendering in tl syntax (Program::key_text), for diagnostics ---

// KeyRef k of operation op in tl syntax, every kind: a param or constant by
// name, a cell or node as state[key][key] (keys rendered recursively), a
// scalar by name, KEY_BOUND as bound, NO_KEY as nothing.
@total fn put_keyref(op: u64, k: u64) -> u64 {
    return put_keyref_d(PS_DEPTH, op, k);
}

// put_keyref with a depth budget dep, which the call-depth trap (PS_DEPTH frames) bounds anyway.
@rec(PS_DEPTH) @total fn put_keyref_d(dep: u64, op: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == NO_KEY {
        return 0;
    }
    if k == KEY_BOUND || k == KEY_BOUND2 {
        put_word(W_BOUND);
    } else if k < KEY_CONST {
        if op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        let gb2483 = op_p0[op];
        if gb2483 >= MAX_ALL_PARAMS || k >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        let gx2483 = gb2483 + k;
        if gx2483 >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        put_src(pa_s[gx2483], pa_e[gx2483]);
    } else if k < KEY_CELL {
        let ci = k - KEY_CONST;
        if ci >= MAX_CONSTS {
            fail(K_LIMIT, 0);
        }
        put_src(cn_s[ci], cn_e[ci]);
    } else if k < KEY_SCALAR {
        let st = (k - KEY_CELL) >> 3;
        if op >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        let p = op_p0[op] + ((k - KEY_CELL) & 7);
        put_src(st_s[st], st_e[st]);
        put('[');
        if p >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        put_src(pa_s[p], pa_e[p]);
        put(']');
    } else if k < KEY_NODE {
        put_src(st_s[k - KEY_SCALAR], st_e[k - KEY_SCALAR]);
    } else {
        let n = k - KEY_NODE;
        if n >= MAX_KNODES {
            fail(K_LIMIT, 0);
        }
        put_src(st_s[kn_st[n]], st_e[kn_st[n]]);
        put('[');
        put_keyref_d(dep - 1, op, kn_k0[n]);
        put(']');
        if kn_k1[n] != NO_KEY {
            put('[');
            put_keyref_d(dep - 1, op, kn_k1[n]);
            put(']');
        }
    }
    return 0;
}

// The state a cell, scalar or node key reads (the outermost), else NIL.
@total fn keyref_state(k: u64) -> u64 {
    if k == NO_KEY || k < KEY_CELL {
        return NIL;
    }
    if k < KEY_SCALAR {
        return (k - KEY_CELL) >> 3;
    }
    if k < KEY_NODE {
        return k - KEY_SCALAR;
    }
    let i = k - KEY_NODE;
    if i >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    return kn_st[i];
}

// --- The canonical dump (tempolang::ast::Program::dump) ---

@total fn sp() -> u64 {
    put(' ');
    return 0;
}

@total fn nl() -> u64 {
    put('\n');
    return 0;
}

@total fn indent(depth: u64) -> u64 {
    let i = 0;
    if depth > MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    while i < depth fuel MAX_TOKS {
        put(' ');
        put(' ');
        i = i + 1;
    }
    return 0;
}

@total fn bar(s: u64, e: u64) -> u64 {
    put(' ');
    put('|');
    put(' ');
    put_src(s, e);
    put('\n');
    return 0;
}

// A KeyRef as Rust's Display prints it: p, 255, c<i>, cell<s>.<k>; and
// scalar<s>, node<st>[k0]([k1]) and bound for the lang2 kinds.
@total fn put_key(k: u64) -> u64 {
    return put_key_d(PS_DEPTH, k);
}

// put_key with a depth budget dep, which the call-depth trap (PS_DEPTH frames) bounds anyway.
@rec(PS_DEPTH) @total fn put_key_d(dep: u64, k: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if k == KEY_BOUND || k == KEY_BOUND2 {
        put_word(W_BOUND);
    } else if k < KEY_CONST {
        put_num(k);
    } else if k < KEY_CELL {
        put('c');
        put_num(k - KEY_CONST);
    } else if k >= KEY_NODE {
        // node<st>[k0] or node<st>[k0][k1], the keys rendered recursively.
        let n = k - KEY_NODE;
        put_word(W_NODE);
        if n >= MAX_KNODES {
            fail(K_LIMIT, 0);
        }
        put_num(kn_st[n]);
        put('[');
        put_key_d(dep - 1, kn_k0[n]);
        put(']');
        if kn_k1[n] != NO_KEY {
            put('[');
            put_key_d(dep - 1, kn_k1[n]);
            put(']');
        }
    } else if k >= KEY_SCALAR {
        put_word(W_SCALAR);
        put_num(k - KEY_SCALAR);
    } else {
        put('c');
        put('e');
        put('l');
        put('l');
        put_num((k - KEY_CELL) >> 3);
        put('.');
        put_num((k - KEY_CELL) & 7);
    }
    return 0;
}

@total fn dump_atoms(a0: u64, n: u64, depth: u64) -> u64 {
    let k = a0;
    if a0 > MAX_ATOMS || n > MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    while k < a0 + n && k < MAX_ATOMS fuel MAX_ATOMS {
        indent(depth);
        if ak[k] == 0 {
            put_word(W_CMP);
        } else {
            put_word(W_ADDR);
        }
        sp();
        put_num(a_x[k]);
        sp();
        put_num(a_y[k]);
        sp();
        put_num(a_z[k]);
        nl();
        k = k + 1;
    }
    return 0;
}

@total fn dump_stmts(s: u64, depth: u64) -> u64 {
    return dump_stmts_d(PS_DEPTH, s, depth);
}

// dump_stmts with a depth budget dep, which the call-depth trap (PS_DEPTH frames) bounds anyway.
@rec(PS_DEPTH) @total fn dump_stmts_d(dep: u64, s: u64, depth: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if depth > MAX_STMTS {
        fail(K_LIMIT, 0);
    }
    let fk2571 = 0;
    while fk2571 < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        if s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        indent(depth);
        let k = sk[s];
        if k == 0 {
            put_word(W_REQUIRE);
            sp();
            put_num(s_line[s]);
            sp();
            put_src(s_c[s], s_d[s]);
            sp();
            put_num(s_b[s]);
            bar(s_ts[s], s_te[s]);
            dump_atoms(s_a[s], s_b[s], depth + 1);
        } else if k == 1 {
            put_word(W_LET);
            sp();
            put_num(s_line[s]);
            sp();
            put_num(s_a[s]);
            sp();
            put_num(s_b[s]);
            bar(s_ts[s], s_te[s]);
        } else if k == 2 {
            put_word(W_ASSIGN);
            sp();
            put_num(s_line[s]);
            sp();
            put_num(s_e[s]);
            sp();
            if s_a[s] == 0 {
                put_word(W_SCALAR);
                sp();
                put_num(s_b[s]);
            } else {
                put_word(W_MAP);
                sp();
                put_num(s_b[s]);
                sp();
                put_key(s_c[s]);
                sp();
                put_key(s_d[s]);
            }
            sp();
            put_num(s_f[s]);
            bar(s_ts[s], s_te[s]);
        } else {
            put_word(W_IF);
            sp();
            put_num(s_line[s]);
            sp();
            put_num(s_b[s]);
            bar(s_ts[s], s_te[s]);
            dump_atoms(s_a[s], s_b[s], depth + 1);
            indent(depth);
            put_word(W_THEN);
            nl();
            dump_stmts_d(dep - 1, s_c[s], depth + 1);
            indent(depth);
            put_word(W_ELSE);
            nl();
            dump_stmts_d(dep - 1, s_d[s], depth + 1);
            indent(depth);
            put_word(W_END);
            nl();
        }
        s = s_next[s];
        fk2571 = fk2571 + 1;
    }
    if fk2571 >= MAX_STMTS {
        if s < MAX_STMTS {
            fail(K_LIMIT, 0);
        }
    }
    return 0;
}

@total fn put_src_rb() -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        put(pc_rb[i]);
        i = i + 1;
    }
    return 0;
}

@total fn put_src_cost() -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        put(pc_cost[i]);
        i = i + 1;
    }
    return 0;
}

@total fn dump() -> u64 {
    put_word(W_LEDGER);
    sp();
    put_src(tk_s[1], tk_e[1]);
    nl();
    let i = 0;
    while i < n_states fuel MAX_STATES {
        put_word(W_STATE);
        sp();
        put_src(st_s[i], st_e[i]);
        sp();
        put_num(st_kind[i]);
        sp();
        put_num(st_line[i]);
        nl();
        i = i + 1;
    }
    i = 0;
    while i < n_invs fuel MAX_INVS {
        put_word(W_INV);
        sp();
        put_src(inv_s[i], inv_e[i]);
        sp();
        put_num(inv_line[i]);
        sp();
        if inv_kind[i] == 2 {
            put_word(W_KEYED);
            sp();
            put_src(inv_vs[i], inv_ve[i]);
            sp();
            put_num(inv_vty[i]);
            sp();
            put_num(inv_b[i]);
            bar(inv_ts[i], inv_te[i]);
            dump_atoms(inv_a[i], inv_b[i], 1);
        } else if inv_kind[i] == 1 {
            put_word(W_CONSERVE);
            sp();
            put_num(inv_a[i]);
            sp();
            put_num(inv_b[i]);
            bar(inv_ts[i], inv_te[i]);
        } else {
            put_word(W_SCALAR);
            sp();
            put_num(inv_b[i]);
            bar(inv_ts[i], inv_te[i]);
            dump_atoms(inv_a[i], inv_b[i], 1);
        }
        i = i + 1;
    }
    i = 0;
    while i < n_ops fuel MAX_OPS {
        put_word(W_OP);
        sp();
        put_src(op_s[i], op_e[i]);
        sp();
        put_num(op_line[i]);
        sp();
        put_num(op_np[i]);
        sp();
        put_num(op_nl[i]);
        if op_rollback(i) {
            sp();
            put_src_rb();
        }
        if op_cost[i] != NIL {
            sp();
            put_src_cost();
            sp();
            put_num(op_cost[i]);
        }
        nl();
        let k = 0;
        let fk2723 = 0;
        while fk2723 < MAX_PARAMS && k < op_np[i] fuel MAX_PARAMS {
            indent(1);
            put_word(W_PARAM);
            sp();
            let gb2804 = op_p0[i];
            if gb2804 >= MAX_ALL_PARAMS || k >= MAX_ALL_PARAMS {
                fail(K_LIMIT, 0);
            }
            let gx2804 = gb2804 + k;
            if gx2804 >= MAX_ALL_PARAMS {
                fail(K_LIMIT, 0);
            }
            put_src(pa_s[gx2804], pa_e[gx2804]);
            sp();
            let gb2806 = op_p0[i];
            if gb2806 >= MAX_ALL_PARAMS || k >= MAX_ALL_PARAMS {
                fail(K_LIMIT, 0);
            }
            let gx2806 = gb2806 + k;
            if gx2806 >= MAX_ALL_PARAMS {
                fail(K_LIMIT, 0);
            }
            put_num(pa_ty[gx2806]);
            nl();
            k = k + 1;
            fk2723 = fk2723 + 1;
        }
        if fk2723 >= MAX_PARAMS {
            if k < op_np[i] {
                fail(K_LIMIT, 0);
            }
        }
        k = 0;
        let fk2734 = 0;
        while fk2734 < MAX_LOCALS && k < op_nl[i] fuel MAX_LOCALS {
            indent(1);
            put_word(W_LOCAL);
            sp();
            let gb2822 = op_l0[i];
            if gb2822 >= MAX_ALL_LOCALS || k >= MAX_ALL_LOCALS {
                fail(K_LIMIT, 0);
            }
            let gx2822 = gb2822 + k;
            if gx2822 >= MAX_ALL_LOCALS {
                fail(K_LIMIT, 0);
            }
            put_src(la_s[gx2822], la_e[gx2822]);
            nl();
            k = k + 1;
            fk2734 = fk2734 + 1;
        }
        if fk2734 >= MAX_LOCALS {
            if k < op_nl[i] {
                fail(K_LIMIT, 0);
            }
        }
        dump_stmts(op_body[i], 1);
        i = i + 1;
    }
    i = 0;
    while i < n_exprs fuel MAX_EXPRS {
        put_word(W_EXPR);
        sp();
        put_num(i);
        sp();
        let k = ek[i];
        if k == 0 {
            put_word(W_LIT);
            sp();
            u_put(i);
        } else if k == 1 {
            put_word(W_PARAM);
            sp();
            put_num(e_a[i]);
        } else if k == 2 {
            put_word(W_LOCAL);
            sp();
            put_num(e_a[i]);
        } else if k == 3 {
            put_word(W_SCALAR);
            sp();
            put_num(e_a[i]);
        } else if k == 4 {
            put_word(W_MAP);
            sp();
            put_num(e_a[i]);
            sp();
            put_key(e_b[i]);
            sp();
            put_key(e_c[i]);
        } else if k == 7 {
            put_word(W_SUM);
            sp();
            put_num(e_a[i]);
        } else if k == 8 {
            put_word(W_KSUM);
            sp();
            put_num(e_a[i]);
            sp();
            put_key(e_b[i]);
        } else {
            if k == 5 {
                put_word(W_ADD);
            } else if k == 6 {
                put_word(W_SUB);
            } else if k == 9 || k == 11 {
                put_word(W_MUL);
            } else {
                put_word(W_DIV);
            }
            if k >= 11 {
                put('v');
            }
            sp();
            put_num(e_a[i]);
            sp();
            put_num(e_b[i]);
        }
        nl();
        i = i + 1;
    }
    return 0;
}

// --- information-flow label syntax (checked by flow.tl) ---
//
//   state NAME: TYPE secret(ZONE);     extern NAME: TYPE secret(ZONE);
//   op NAME(p: TYPE secret(ZONE), ...) zone(ZONE) { ... }
//   op NAME(...) declassifier(ZONE) { ... declassify(e) ... }
//
// The words are matched as identifiers in these positions only, so nothing
// new is reserved; the AST is the same as without them (declassify(e) is e).

var fl_words: [u8; 40] = "secretzonedeclassifierdeclassify";

// Whether token t is the identifier fl word k (0 secret, 1 zone,
// 2 declassifier, 3 declassify).
@total fn fl_word(t: u64, k: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[t] != T_IDENT {
        return 0;
    }
    let o = 0;
    let n = 6;
    if k == 1 {
        o = 6;
        n = 4;
    } else if k == 2 {
        o = 10;
        n = 12;
    } else if k == 3 {
        o = 22;
        n = 10;
    }
    if n > 16 || o > 24 {
        fail(K_LIMIT, 0);
    }
    let s = tk_s[t];
    let e = tk_e[t];
    if e < s || e > MAX_SRC || s > MAX_SRC {
        fail(K_LIMIT, 0);
    }
    if e - s != n {
        return 0;
    }
    let i = 0;
    while i < n fuel 16 {
        let a = s + i;
        if a >= MAX_SRC {
            fail(K_LIMIT, 0);
        }
        if src[a] != fl_words[o + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// "(" ZONE ")": the zone's id (1 + its index), interned on first use.
@total fn fl_zone_ref() -> u64 {
    expect(T_LPAREN);
    let nt = expect(T_IDENT);
    expect(T_RPAREN);
    fl_used = 1;
    let i = 0;
    while i < n_zones fuel MAX_ZONES {
        if src_eq(zn_s[i], zn_e[i], tk_s[nt], tk_e[nt]) {
            return i + 1;
        }
        i = i + 1;
    }
    if n_zones == MAX_ZONES {
        fail_m(K_LIMIT, tk_line[nt], 66, nt, 0);
    }
    zn_s[n_zones] = tk_s[nt];
    zn_e[n_zones] = tk_e[nt];
    n_zones = n_zones + 1;
    return n_zones;
}

// An optional "secret(ZONE)" after a state's or parameter's type: its zone
// id, else 0 (public).
@total fn fl_label() -> u64 {
    if fl_word(pos, 0) {
        let p1 = peek_at(1);
        let p = pos;
        if p1 >= MAX_TOKS || p >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        if tk_tag[p1] == T_LPAREN {
            if p >= PA_TOKS1 {
                fail(K_LIMIT, 0);
            }
            pos = p + 1;
            return fl_zone_ref();
        }
    }
    return 0;
}

// The op's optional "zone(ZONE)" and "declassifier(ZONE)" clauses (a
// declassifier is also an op of its zone; two different zones are a type
// error), then the body's first token.
@total fn fl_op_clauses() -> u64 {
    if n_ops >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    op_zone[n_ops] = 0;
    op_decl[n_ops] = 0;
    let fk2918 = 0;
    while fk2918 < 8 fuel 8 {
        let d = fl_word(pos, 2);
        if !(d || fl_word(pos, 1)) || tk_tag[peek_at(1)] != T_LPAREN {
            break;
        }
        let kt = pos;
        pa_next();
        let z = fl_zone_ref();
        if op_zone[n_ops] != 0 && op_zone[n_ops] != z {
            if kt >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            fail_m(K_TYPE, tk_line[kt], 67, kt + 2, 0);
        }
        op_zone[n_ops] = z;
        if d {
            op_decl[n_ops] = 1;
        }
        fk2918 = fk2918 + 1;
    }
    if fk2918 >= 8 {
        fail(K_LIMIT, 0);
    }
    op_bt[n_ops] = pos;
    return 0;
}

// Whether pos starts "declassify(" around a whole condition atom: the token
// after its matching ')' does not continue an expression or comparison
// (declassify(e) inside an expression is a term).
@total fn fl_wraps_atom() -> u64 {
    if !in_op || !fl_word(pos, 3) || tk_tag[peek_at(1)] != T_LPAREN {
        return 0;
    }
    let i = pos + 1;
    let depth = 0;
    if n_tok > MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    while i < n_tok fuel MAX_TOKS {
        if tk_tag[i] == T_LPAREN {
            if depth >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            depth = depth + 1;
        } else if tk_tag[i] == T_RPAREN {
            if depth == 0 {
                fail(K_LIMIT, 0);
            }
            depth = depth - 1;
            if depth == 0 {
                break;
            }
        }
        i = i + 1;
    }
    if i >= PA_TOKS1 {
        fail(K_LIMIT, 0);
    }
    let n = tk_tag[i + 1];
    if n == T_PLUS || n == T_MINUS || n == T_STAR || n == T_SLASH || n == T_LE || n == T_LT || n == T_GE || n == T_GT || n == T_EQ || n == T_NE {
        return 0;
    }
    fl_used = 1;
    return 1;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
