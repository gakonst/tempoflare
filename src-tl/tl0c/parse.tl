// tl0c declarations: token helpers, the type table and pass 1 of the tl0
// compiler (a port of src/tl0/parse.rs's item grammar and Gen::new in
// src/tl0/mod.rs).
//
// tl0c compiles in two passes over the token table and builds no AST.
// Pass 1 (decls) walks the items in order as Gen::new does: consts and
// structs (field offsets and sizes, with the consts and structs defined so
// far), functions (a label, the parameter count and where the parameter
// list starts; the body is skipped by brace matching), and vars, laid out
// afterwards in stage0's order: initialized ones first, then the rest, then
// the hidden runtime words when a body calls arena_alloc, mmap, argc or
// argv. Pass 2 (gen.tl) compiles each function body
// straight from its tokens, since stage0's code generator is
// syntax-directed.
//
// Types are nodes in ty_*: u8 and u64 (TY_U8, TY_U64), arrays with a length
// (TYK_ARR), arrays whose length names a const (TYK_ARRN, unresolved as
// stage0 keeps struct fields), and structs by symbol.

const TYK_U8 = 1;
const TYK_U64 = 2;
const TYK_ARR = 3;
const TYK_ARRN = 4;
const TYK_STRUCT = 5;
const TY_U8 = 0;
const TY_U64 = 1;

const MAX_TY = 262144;
const MAX_ST = 65536;
const MAX_FD = 262144;
const MAX_FN = 65536;
const MAX_VR = 65536;
const T0_DATA_BASE = 0x10000000;

var ty_kind: [u8; MAX_TY];
var ty_a: [u64; MAX_TY];
var ty_b: [u64; MAX_TY];
// T0_DEPTH256: guard bounds as named consts (check0 reads a const, not an expression, in a condition).
const T0_DEPTH256 = ASM_MAX_DEPTH - 256;

@capacity(MAX_TY, fatal) var n_ty: u64;

// Per symbol: const, struct (record + 1), function, global.
var cn_def: [u8; SYM_CAP];
var cn_val: [u64; SYM_CAP];
var st_of: [u64; SYM_CAP];
var fn_def: [u8; SYM_CAP];
var fn_label: [u64; SYM_CAP];
var fn_np: [u64; SYM_CAP];
var gv_def: [u8; SYM_CAP];
var gv_addr: [u64; SYM_CAP];
var gv_ty: [u64; SYM_CAP];

// Struct records and their fields.
var st_first: [u64; MAX_ST];
var st_nf: [u64; MAX_ST];
var st_size: [u64; MAX_ST];
@capacity(MAX_ST, fatal) var n_st: u64;
var fd_sym: [u64; MAX_FD];
var fd_ty: [u64; MAX_FD];
var fd_off: [u64; MAX_FD];
@capacity(MAX_FD, fatal) var n_fd: u64;

// Functions in source order: symbol and the token of "(".
var fl_sym: [u64; MAX_FN];
var fl_tok: [u64; MAX_FN];
@capacity(MAX_FN, fatal) var n_fl: u64;

// Var items in source order: symbol, type, string token + 1 (0: none).
var vr_sym: [u64; MAX_VR];
var vr_ty: [u64; MAX_VR];
var vr_init: [u64; MAX_VR];
// The line of each var's name (a duplicate is reported there).
var vr_line: [u64; MAX_VR];
@capacity(MAX_VR, fatal) var n_vr: u64;

// The RW segment's size so far, and the hidden runtime words' address.
@capacity(T0_MAX_DATA, fatal) var data_size: u64;
var rt_vars: u64;
// Whether a function body calls arena_alloc, mmap, argc or argv: only then
// do the hidden runtime words, _start's rsp save and the runtime routines
// exist (stage0's rt_used).
var rt_used: u64;
// Calls seen in bodies of the intrinsics added after the seed, one bit per
// symbol (bit s - S_ARENA_RESERVE). After pass 1 they count only where no function
// of that name exists: adc, sbb or carry make the hidden carry word cy_addr
// (cy_used); arena_reserve makes the runtime (rt_used) with a fourth hidden
// word, the arena size (rs_used).
var nw_seen: u64;
var cy_used: u64;
var cy_addr: u64;
var rs_used: u64;

// The current token.
var tp: u64;

// Parser-time consts (src/tl0/parse.rs's P::consts): each name's first
// definition, its value and the token after it, so a constant expression
// sees exactly the consts declared before it in the source.
var pc_def: [u8; SYM_CAP];
var pc_val: [u64; SYM_CAP];
var pc_tok: [u64; SYM_CAP];

// A constant expression's result: CE_VAL with its value in ce_v, or CE_NAME,
// a lone name ce_sym that is not an earlier const.
const CE_VAL = 0;
const CE_NAME = 1;
var ce_v: u64;
var ce_sym: u64;

// The line t0_fail reports when not 0 (a pass after parsing, such as
// layout_vars, names the declaration rather than the last token).
var t0_at_line: u64;

// Past fixed table k (lex.tl's lim_txt): error 45 naming it.
@total fn t0_lim(k: u64) -> ! {
    if t0_at_line != 0 {
        fail_lim(k, t0_at_line);
    }
    if tp >= MAX_TOK {
        fail_at(1, 0);
    }
    fail_lim(k, tok_line[tp]);
    return 0;
}

@total fn t0_fail(code: u64) -> ! {
    if t0_at_line != 0 {
        fail_at(code, t0_at_line);
    }
    if tp >= MAX_TOK {
        fail_at(1, 0);
    }
    fail_at(code, tok_line[tp]);
    return 0;
}

// Error 48 when the compiler's own call depth (the runtime's counter in
// r10, calldepth(), which traps past ASM_MAX_DEPTH) nears the limit: a
// program nested deeper than the recursive descent can follow (thousands
// of parentheses, ifs, loops, unary operators, nested calls or array types)
// is an error, not a trap. Called first in a function of every recursive
// cycle of the parser, the code generator and the safety checker.
@trusted("the runtime's call-depth counter: r10, which every prologue and epilogue keeps")
fn t0_depth_now() -> u64 {
    return calldepth();
}

@total fn t0_deep() -> u64 {
    if t0_depth_now() > T0_DEPTH256 {
        t0_fail(48);
    }
    return 0;
}

// ---- tokens ----

@total fn tk_is_p(c: u64) -> u64 {
    if tp >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[tp] == TK_P && tok_val[tp] == c;
}

@total fn tk_is_kw(s: u64) -> u64 {
    if tp >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[tp] == TK_IDENT && tok_val[tp] == s;
}

@total fn eat_p(c: u64) -> u64 {
    if tk_is_p(c) {
        let t = tp;
        if t >= MAX_TOK {
            fail_at(1, 0);
        }
        tp = t + 1;
        return 1;
    }
    return 0;
}

@total fn eat_kw(s: u64) -> u64 {
    if tk_is_kw(s) {
        let t = tp;
        if t >= MAX_TOK {
            fail_at(1, 0);
        }
        tp = t + 1;
        return 1;
    }
    return 0;
}

@total fn want_p(c: u64) -> u64 {
    if eat_p(c) == 0 {
        t0_fail(10);
    }
    return 0;
}

@total fn want_kw(s: u64) -> u64 {
    if eat_kw(s) == 0 {
        t0_fail(11);
    }
    return 0;
}

// An identifier that is not a keyword: its symbol.
@total fn p_ident() -> u64 {
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_IDENT && tok_val[t] > S_CONTINUE {
        tp = t + 1;
        return tok_val[t];
    }
    t0_fail(12);
    return 0;
}

@total fn p_num() -> u64 {
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        tp = t + 1;
        return tok_val[t];
    }
    t0_fail(13);
    return 0;
}

// ---- constant expressions ----
// cexpr: numbers, earlier consts, + - * / % << >> & | ^ and ( ), folded
// while parsed (P::eval): overflow, / or % by zero and shifts above 63 are
// errors, as are the expression forms a constant cannot use.

@total fn ce_value(k: u64) -> u64 {
    if k == CE_NAME {
        t0_fail(46);
    }
    return ce_v;
}

@total fn ce_fold(op: u64, a: u64, b: u64) -> u64 {
    if op == P_PLUS {
        if a > T0_U64_MAX - b {
            t0_fail(47);
        }
        return a + b;
    }
    if op == P_MINUS {
        if a < b {
            t0_fail(47);
        }
        return a - b;
    }
    if op == P_STAR {
        if b == 0 {
            return 0;
        }
        if a > T0_U64_MAX / b {
            t0_fail(47);
        }
        return a * b;
    }
    if op == P_SLASH || op == P_PCT {
        if b == 0 {
            t0_fail(47);
        }
        if op == P_SLASH {
            return a / b;
        }
        return a % b;
    }
    if op == P_SHL || op == P_SHR {
        if b > 63 {
            t0_fail(47);
        }
        if op == P_SHL {
            return a << b;
        }
        return a >> b;
    }
    if op == P_AMP {
        return a & b;
    }
    if op == P_PIPE {
        return a | b;
    }
    return a ^ b;
}

// No postfix [i], .f or call may follow a constant's operand.
@total fn ce_no_postfix() -> u64 {
    if tk_is_p(P_LS) || tk_is_p(P_DOT) || tk_is_p(P_LP) {
        t0_fail(46);
    }
    return 0;
}

@rec(T0_DEPTH256) @total fn ce_unary(dep: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        ce_v = tok_val[t];
        tp = t + 1;
        ce_no_postfix();
        return CE_VAL;
    }
    if eat_p(P_LP) {
        let k = ce_expr_d(dep - 1, 1);
        want_p(P_RP);
        ce_no_postfix();
        return k;
    }
    let n = p_ident();
    ce_no_postfix();
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if pc_def[n] && pc_tok[n] <= tp {
        ce_v = pc_val[n];
        return CE_VAL;
    }
    ce_sym = n;
    return CE_NAME;
}

// Precedence climbing as gen_expr, over gen_binop's levels; || && and the
// comparisons are not constant operators.
@total fn ce_expr(min: u64) -> u64 {
    return ce_expr_d(T0_DEPTH256, min);
}

// ce_expr at depth dep (the nesting of parentheses and operators left).
@rec(T0_DEPTH256) @total fn ce_expr_d(dep: u64, min: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_deep();
    let k = ce_unary(dep - 1);
    // Each operator takes a token, so the tokens bound the loop.
    let it = 0;
    while it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        let lv = gen_binop();
        if lv == 0 || lv < min {
            break;
        }
        if lv <= 3 {
            t0_fail(46);
        }
        let t = tp;
        if t >= MAX_TOK {
            fail_at(1, 0);
        }
        let op = tok_val[t];
        tp = t + 1;
        let a = ce_value(k);
        let b = ce_value(ce_expr_d(dep - 1, lv + 1));
        ce_v = ce_fold(op, a, b);
        k = CE_VAL;
    }
    if it >= MAX_TOK {
        fail_at(1, 0);
    }
    return k;
}

// ---- types ----

@total fn ty_new(k: u64, a: u64, b: u64) -> u64 {
    if n_ty >= MAX_TY {
        t0_lim(4);
    }
    if k > 255 {
        fail_at(1, 0);
    }
    ty_kind[n_ty] = k;
    ty_a[n_ty] = a;
    ty_b[n_ty] = b;
    n_ty = n_ty + 1;
    return n_ty - 1;
}

@total fn ty_init() -> u64 {
    ty_new(TYK_U8, 0, 0);
    ty_new(TYK_U64, 0, 0);
    return 0;
}

// type := "u64" | "u8" | "[" type ";" cexpr "]" | ident
@total fn p_ty() -> u64 {
    return p_ty_d(T0_DEPTH256);
}

// p_ty at depth dep (the array nesting left).
@rec(T0_DEPTH256) @total fn p_ty_d(dep: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_deep();
    if eat_p(P_LS) {
        let e = p_ty_d(dep - 1);
        want_p(P_SEMI);
        // A lone name that is not an earlier const is resolved later.
        let t = 0;
        if ce_expr(1) == CE_NAME {
            t = ty_new(TYK_ARRN, e, ce_sym);
        } else {
            t = ty_new(TYK_ARR, e, ce_v);
        }
        want_p(P_RS);
        return t;
    }
    let n = p_ident();
    if n == S_U64 {
        return TY_U64;
    }
    if n == S_U8 {
        return TY_U8;
    }
    // A unit or sealed type (tl0c/units.tl) is a u64.
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if un_kind[n] != 0 {
        return TY_U64;
    }
    return ty_new(TYK_STRUCT, n, 0);
}

// Array lengths named by consts replaced by their values (Gen::resolve).
@total fn ty_resolve(t: u64) -> u64 {
    return ty_resolve_d(T0_DEPTH256, t);
}

@rec(T0_DEPTH256) @total fn ty_resolve_d(dep: u64, t: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_deep();
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    let k = ty_kind[t];
    if k == TYK_ARR {
        let e = ty_resolve_d(dep - 1, ty_a[t]);
        if e == ty_a[t] {
            return t;
        }
        return ty_new(TYK_ARR, e, ty_b[t]);
    }
    if k == TYK_ARRN {
        let c = ty_b[t];
        if c >= SYM_CAP {
            fail_at(1, 0);
        }
        if cn_def[c] == 0 {
            t0_fail(23);
        }
        if c >= SYM_CAP || t >= MAX_TY {
            fail_at(1, 0);
        }
        return ty_new(TYK_ARR, ty_resolve_d(dep - 1, ty_a[t]), cn_val[c]);
    }
    return t;
}

// The most bytes a type, a struct or all the globals together take (1 TiB,
// far below the address space): a larger array is error 25, not an
// overflow further on.
const T0_MAX_DATA = 1099511627776;

@total fn ty_size(t: u64) -> u64 {
    return ty_size_d(T0_DEPTH256, t);
}

@rec(T0_DEPTH256) @total fn ty_size_d(dep: u64, t: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_deep();
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    let k = ty_kind[t];
    if k == TYK_U8 {
        return 1;
    }
    if k == TYK_U64 {
        return 8;
    }
    if k == TYK_ARR {
        let s = ty_size_d(dep - 1, ty_a[t]);
        let n = ty_b[t];
        if n == 0 {
            return 0;
        }
        if s > T0_MAX_DATA / n {
            t0_fail(25);
        }
        return s * n;
    }
    if k == TYK_ARRN {
        return ty_size_d(dep - 1, ty_resolve(t));
    }
    let a = ty_a[t];
    if a >= SYM_CAP {
        fail_at(1, 0);
    }
    let r = st_of[a];
    if r == 0 {
        t0_fail(24);
    }
    return st_size[r - 1];
}

fn ty_align(t: u64) -> u64 {
    return ty_align_d(ASM_MAX_DEPTH, t);
}

// ty_align with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn ty_align_d(dep: u64, t: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    let k = ty_kind[t];
    if k == TYK_U8 {
        return 1;
    }
    if k == TYK_ARR || k == TYK_ARRN {
        return ty_align_d(dep - 1, ty_a[t]);
    }
    return 8;
}

// Every caller's x is a data offset (at most T0_MAX_DATA) and its m an
// alignment (1 or 8).
@total fn round_up(x: u64, m: u64) -> u64 {
    if m == 0 || m > 8 || x > T0_MAX_DATA {
        fail_at(1, 0);
    }
    return (x + m - 1) / m * m;
}

// ---- pass 1 ----

fn decl_struct() -> u64 {
    let n = p_ident();
    want_p(P_LB);
    if n_st == MAX_ST {
        t0_lim(5);
    }
    let first = n_fd;
    let off = 0;
    // Each field takes a token, so the tokens bound the loop.
    let it = 0;
    while it < MAX_TOK && eat_p(P_RB) == 0 fuel MAX_TOK {
        it = it + 1;
        let f = p_ident();
        want_p(P_COLON);
        let t = p_ty();
        let sz = ty_size(t);
        off = round_up(off, ty_align(t));
        if n_fd == MAX_FD {
            t0_lim(6);
        }
        fd_sym[n_fd] = f;
        fd_ty[n_fd] = t;
        fd_off[n_fd] = off;
        n_fd = n_fd + 1;
        if sz > T0_MAX_DATA {
            t0_fail(25);
        }
        off = off + sz;
        if off > T0_MAX_DATA {
            t0_fail(25);
        }
        if eat_p(P_COMMA) == 0 {
            want_p(P_RB);
            break;
        }
    }
    if it >= MAX_TOK {
        fail_at(1, 0);
    }
    let size = round_up(off, 8);
    if size < 8 {
        size = 8;
    }
    if n_st >= MAX_ST {
        t0_lim(5);
    }
    let nf = n_fd;
    if nf < first {
        fail_at(1, 0);
    }
    st_first[n_st] = first;
    st_nf[n_st] = nf - first;
    st_size[n_st] = size;
    n_st = n_st + 1;
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    st_of[n] = n_st;
    return 0;
}

@total fn decl_fn() -> u64 {
    let name = p_ident();
    // A duplicate is reported at its name, not where its body ends.
    let t0 = tp;
    if t0 == 0 || t0 > MAX_TOK {
        fail_at(1, 0);
    }
    let nline = tok_line[t0 - 1];
    // Intrinsic names are reserved: a function of that name would silently
    // replace the intrinsic for the whole build (error 19).
    if name >= S_EXIT && name <= S_NW_LAST {
        fail_at(19, nline);
    }
    sf_attr_fn(name);
    if n_fl == MAX_FN {
        t0_lim(7);
    }
    fl_sym[n_fl] = name;
    fl_tok[n_fl] = tp;
    n_fl = n_fl + 1;
    want_p(P_LP);
    // Each parameter takes a token, so the tokens bound the loop.
    let np = 0;
    while np < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        p_ident();
        want_p(P_COLON);
        p_ty();
        np = np + 1;
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
    }
    if np >= MAX_TOK {
        fail_at(1, 0);
    }
    if eat_p(P_ARROW) {
        p_ty();
    }
    // The body, by brace matching; pass 2 parses it.
    want_p(P_LB);
    let depth = 1;
    let t = tp;
    // The tokens end at EOF (error 16), so t stays below MAX_TOK.
    while depth > 0 && t < MAX_TOK fuel MAX_TOK {
        if tok_kind[t] == TK_EOF {
            t0_fail(16);
        }
        if sf_isp(t, P_LB) {
            if depth >= MAX_TOK {
                fail_at(1, 0);
            }
            depth = depth + 1;
        } else if sf_isp(t, P_RB) {
            depth = depth - 1;
        } else if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
            // In a body an identifier before "(" is a call.
            let s = tok_val[t];
            if s == S_ARENA || s == S_MMAP || s == S_ARGC || s == S_ARGV {
                rt_used = 1;
            }
            if s >= S_ARENA_RESERVE && s <= S_NW_LAST {
                nw_seen = nw_seen | (1 << (s - S_ARENA_RESERVE));
            }
        }
        t = t + 1;
    }
    if depth > 0 {
        fail_at(1, 0);
    }
    tp = t;
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if fn_def[name] {
        fail_at(21, nline);
    }
    fn_def[name] = 1;
    fn_np[name] = np;
    fn_label[name] = asm_label();
    return 0;
}

// A global of at most GV_SMALL bytes is small. The small ones come first
// and end below GV_SMALL_END (2 GiB less 64 KiB), where gen.tl reaches a
// global with a [disp32] operand (gen_place_global, t0_gscalar, t0_index
// and the field fold need its address, or an array's end, below 2^31)
// instead of movabs and [rax]. The larger ones follow by size class,
// (GV_SMALL, 2 GiB], (2, 4], ... up to T0_MAX_DATA, so a global lands
// after only those of its own class or smaller: the code that reaches it,
// and its @insns budget, does not depend on the larger arrays the rest of
// the program declares. Small globals past GV_SMALL_END are error 45
// (lim_txt's item 24); a larger global past 2 GiB is reached through
// movabs.
const GV_SMALL = 1048576;
const GV_SMALL_END = 0x7fff0000;
// GV_SMALL_END as a data offset.
const GV_SMALL_OFF = GV_SMALL_END - T0_DATA_BASE;
// layout_vars' passes: the initialized globals, the small ones, then one
// per size class, the last's top GV_SMALL << 20 = T0_MAX_DATA.
const GV_PASSES = 22;

// Lay out the var items, each pass in declaration order: the initialized
// ones (their bytes go to elf_data), the small zeroed ones, the larger
// zeroed ones class by class; then the hidden runtime words.
@total fn layout_vars() -> u64 {
    let pass = 0;
    while pass < GV_PASSES fuel GV_PASSES {
        // The pass's size class: (lo, hi] bytes.
        let lo = 0;
        let hi = GV_SMALL;
        if pass >= 2 {
            hi = GV_SMALL << (pass - 1);
            lo = hi / 2;
        }
        let i = 0;
        while i < n_vr fuel MAX_VR {
            let init = vr_init[i];
            if (init != 0) == (pass == 0) {
                t0_at_line = vr_line[i];
                // Resolved once (ty_resolve makes a new type for an array of
                // a named length): the later passes take the small pass's.
                let t = vr_ty[i];
                if pass < 2 {
                    t = ty_resolve(t);
                    vr_ty[i] = t;
                }
                let sz = ty_size(t);
                if sz > T0_MAX_DATA {
                    t0_fail(25);
                }
                if pass == 0 || (sz > lo && sz <= hi) || (pass == 1 && sz == 0) {
                    layout_var(i, t, sz);
                }
                t0_at_line = 0;
            }
            i = i + 1;
        }
        pass = pass + 1;
    }
    if nw_intrinsic(S_ARENA_RESERVE) {
        rt_used = 1;
        rs_used = 1;
    }
    if nw_intrinsic(S_ADC) || nw_intrinsic(S_SBB) || nw_intrinsic(S_CARRY) {
        cy_used = 1;
    }
    if rt_used {
        let at = round_up(data_size, 8);
        if at > T0_MAX_DATA + 8 {
            fail_at(1, 0);
        }
        rt_vars = T0_DATA_BASE + at;
        let end = at + 24;
        if rs_used {
            end = end + 8;
        }
        if end > T0_MAX_DATA {
            t0_fail(25);
        }
        data_size = end;
    }
    if cy_used {
        let at = round_up(data_size, 8);
        if at > T0_MAX_DATA + 8 {
            fail_at(1, 0);
        }
        cy_addr = T0_DATA_BASE + at;
        let end = at + 8;
        if end > T0_MAX_DATA {
            t0_fail(25);
        }
        data_size = end;
    }
    return 0;
}

// layout_vars: var item i, of resolved type t and sz bytes, at the next
// 8-byte aligned data offset (t0_at_line is its line).
@total fn layout_var(i: u64, t: u64, sz: u64) -> u64 {
    if i >= n_vr || t >= MAX_TY || sz > T0_MAX_DATA {
        fail_at(1, 0);
    }
    let n = vr_sym[i];
    let init = vr_init[i];
    let addr = round_up(data_size, 8);
    // A rounded data offset (data_size is at most T0_MAX_DATA).
    if addr > T0_MAX_DATA + 8 {
        fail_at(1, 0);
    }
    let end = addr + sz;
    if end > T0_MAX_DATA {
        t0_fail(25);
    }
    if sz <= GV_SMALL && end > GV_SMALL_OFF {
        t0_lim(24);
    }
    data_size = end;
    t0_at_line = 0;
    if init != 0 {
        // init is a string token's index + 1.
        if init > MAX_TOK {
            fail_at(1, 0);
        }
        let s = tok_val[init - 1];
        let bl = tok_len[init - 1];
        if bl > sz {
            t0_fail(26);
        }
        // A string's bytes are in str_pool.
        if bl > STR_CAP || s > STR_CAP {
            fail_at(1, 0);
        }
        if addr + bl > ELF_DATA_CAP {
            t0_lim(8);
        }
        let k = 0;
        while k < bl fuel STR_CAP {
            let e = addr + k;
            let q = s + k;
            if e >= ELF_DATA_CAP || q >= STR_CAP {
                fail_at(1, 0);
            }
            elf_data[e] = str_pool[q];
            k = k + 1;
        }
        elf_data_len = addr + bl;
    }
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if gv_def[n] {
        fail_at(22, vr_line[i]);
    }
    gv_def[n] = 1;
    gv_addr[n] = T0_DATA_BASE + addr;
    gv_ty[n] = t;
    return 0;
}

// Whether a body calls the post-seed intrinsic s and no function named s
// exists (after pass 1, when fn_def is complete).
fn nw_intrinsic(s: u64) -> u64 {
    return ((nw_seen >> (s - S_ARENA_RESERVE)) & 1) == 1 && fn_def[s] == 0;
}

// Pass 1 over the items (program := item*), then the globals' layout.
fn decls() -> u64 {
    ty_init();
    // The depth counter: the RW segment's first word.
    elf_data_len = 8;
    data_size = 8;
    un_scan();
    gn_scan();
    // TL_WASM, the target as a const (tl0c/wasm.tl)
    w_target_const();
    tp = 0;
    // Each item takes a token, so the tokens bound the loop.
    let it = 0;
    while it < MAX_TOK && un_tk(tp) != TK_EOF fuel MAX_TOK {
        it = it + 1;
        let t = tp;
        if t >= MAX_TOK {
            fail_at(1, 0);
        }
        // unit and sealed items (tl0c/units.tl), gen items (tl0c/gens.tl).
        let len = un_item_at(t);
        if len == 0 {
            len = gn_item_at(t);
        }
        // world items (tl0c/det.tl)
        if len == 0 {
            len = dt_item_at(t);
        }
        if len == 0 {
            len = md_item_at(t);
        }
        if len != 0 {
            if len > 8 && ses_item_at(t) == 0 && gn_item_at(t) == 0 && dt_item_at(t) == 0 && md_item_at(t) == 0 {
                fail_at(1, 0);
            }
            tp = t + len;
        } else if sf_attrs() == 0 {
            // (Else sf_attrs took @attributes before a fn, tl0c/safety.tl,
            // or a module attribute, tl0c/checked.tl.)
            // priv: the item is file-private (tl0c/scope.tl renamed it).
            if scope_priv_at(tp) {
                let t = tp;
                if t >= MAX_TOK {
                    fail_at(1, 0);
                }
                tp = t + 1;
            }
            if eat_kw(S_CONST) {
                let n = p_ident();
                if n >= SYM_CAP {
                    fail_at(1, 0);
                }
                gn_attr_const(n);
                want_p(P_EQ);
                let v = ce_value(ce_expr(1));
                want_p(P_SEMI);
                if pc_def[n] == 0 {
                    pc_def[n] = 1;
                    pc_val[n] = v;
                    pc_tok[n] = tp;
                }
                if cn_def[n] {
                    t0_fail(20);
                }
                cn_def[n] = 1;
                cn_val[n] = v;
            } else if eat_kw(S_STRUCT) {
                decl_struct();
            } else if eat_kw(S_VAR) {
                let n = p_ident();
                let t = tp;
                if t == 0 || t > MAX_TOK {
                    fail_at(1, 0);
                }
                let nl = tok_line[t - 1];
                sf_attr_var(n);
                gn_attr_var(n);
                tn_attr_var(n);
                want_p(P_COLON);
                let t = p_ty();
                let init = 0;
                if eat_p(P_EQ) {
                    let t = tp;
                    if t >= MAX_TOK {
                        fail_at(1, 0);
                    }
                    if tok_kind[t] != TK_STR {
                        t0_fail(14);
                    }
                    init = t + 1;
                    tp = t + 1;
                }
                want_p(P_SEMI);
                if n_vr == MAX_VR {
                    t0_lim(9);
                }
                vr_sym[n_vr] = n;
                vr_ty[n_vr] = t;
                vr_init[n_vr] = init;
                vr_line[n_vr] = nl;
                n_vr = n_vr + 1;
            } else if eat_kw(S_FN) {
                decl_fn();
                let nf = n_fl;
                if nf == 0 || nf > MAX_FN {
                    fail_at(1, 0);
                }
                gn_attr_fn(fl_sym[nf - 1]);
                wx_attr_fn(fl_sym[nf - 1]);
                tn_attr_fn(fl_sym[nf - 1]);
            } else {
                t0_fail(15);
            }
        }
    }
    if un_tk(tp) != TK_EOF {
        fail_at(1, 0);
    }
    // the memo slots first (tl0c/gens.tl): each a disp32
    gn_layout();
    layout_vars();
    bg_final();
    if fn_def[S_MAIN] == 0 {
        t0_fail(27);
    }
    return 0;
}
// ---- the wasm backend's front-end pieces (tl0c/wasm.tl) ----

// TL_WASM: 0 in an x86-64 build, 1 in a wasm one (wasm and wasm-tf). A
// module with an x86-only path (a JIT, cpuid) selects its portable one with
// "if TL_WASM != 0 { ... }", which gen.tl folds away (t0_kfold): the x86
// ELF is the one without it. A size the wasm build's static memory cannot
// hold is chosen the same way, in its const: X - TL_WASM * (X - Y).
var w_target: u64;

fn w_target_const() -> u64 {
    let s = sym_intern(3, 0, 7);
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if cn_def[s] {
        t0_fail(20);
    }
    cn_def[s] = 1;
    cn_val[s] = w_target;
    pc_def[s] = 1;
    pc_val[s] = w_target;
    pc_tok[s] = 0;
    return 0;
}

// ---- @import and @export (tl0c/wasm.tl) ----

// @import and @export (sf_attrs words 54 and 55, wx_attr), per function
// symbol: the string tokens + 1 of the import's module and name, and of
// the export's name (0 for none)
var wx_im: [u64; SYM_CAP];
var wx_in: [u64; SYM_CAP];
var wx_ex: [u64; SYM_CAP];
var wx_pi1: u64;
var wx_pi2: u64;
var wx_pe: u64;


@total fn wx_reset_p() -> u64 {
    wx_pi1 = 0;
    wx_pi2 = 0;
    wx_pe = 0;
    return 0;
}

// The string token at tp, taken: its index + 1.
fn wx_str() -> u64 {
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_STR {
        t0_fail(60);
    }
    tp = t + 1;
    return t + 1;
}

// sf_attrs: @export("name") (w 54) or @import("module", "name") (w 55).
fn wx_attr(w: u64) -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    if w == 54 {
        wx_pe = wx_str();
    } else {
        wx_pi1 = wx_str();
        want_p(P_COMMA);
        wx_pi2 = wx_str();
    }
    want_p(P_RP);
    return 0;
}

// decls, after decl_fn: the pending @import / @export go to function s.
fn wx_attr_fn(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if wx_pi1 != 0 && wx_pi2 != 0 {
        wx_im[s] = wx_pi1;
        wx_in[s] = wx_pi2;
    }
    if wx_pe != 0 {
        wx_ex[s] = wx_pe;
    }
    wx_reset_p();
    return 0;
}

@halts("the compiler: a bad program or a full table stops it with its error code");
