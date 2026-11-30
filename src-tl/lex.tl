// The tl-ledger lexer in tl0 (needs rt.tl): lex() fills the token table
// with src/parse.rs's Tag numbers (Ident 0 .. Bang 23, Eof 24), the byte span and the
// line of each token. On a byte tl-ledger does not know it returns 1 with
// the line in lex_line, as tempolang::parse::lex returns a syntax error.

const MAX_TOKS = 1048577;

const T_IDENT = 0;
const T_NUMBER = 1;
const T_LPAREN = 2;
const T_RPAREN = 3;
const T_LBRACE = 4;
const T_RBRACE = 5;
const T_LBRACKET = 6;
const T_RBRACKET = 7;
const T_COLON = 8;
const T_SEMI = 9;
const T_COMMA = 10;
const T_ASSIGN = 11;
const T_PLUS_ASSIGN = 12;
const T_MINUS_ASSIGN = 13;
const T_PLUS = 14;
const T_MINUS = 15;
const T_EQ = 16;
const T_NE = 17;
const T_LE = 18;
const T_LT = 19;
const T_GE = 20;
const T_GT = 21;
const T_ANDAND = 22;
const T_BANG = 23;
const T_EOF = 24;
const T_STAR = 25;
const T_SLASH = 26;

var tk_tag: [u64; MAX_TOKS];
var tk_s: [u64; MAX_TOKS];
var tk_e: [u64; MAX_TOKS];
var tk_line: [u64; MAX_TOKS];
@capacity(MAX_TOKS, fatal) var n_tok: u64;
var lex_line: u64;
// 1 when lex() returned 1 because the token table is full.
var lex_full: u64;
// The byte offset of that byte.
var lex_pos: u64;

@total fn is_alpha(c: u64) -> u64 {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

@total fn is_digit(c: u64) -> u64 {
    return c >= '0' && c <= '9';
}

@total fn is_word(c: u64) -> u64 {
    return is_alpha(c) || is_digit(c) || c == '_';
}

// Two-character operators: += -= == != <= >= &&, else 99.
@total fn pair(c: u64, d: u64) -> u64 {
    if d == '=' {
        if c == '+' { return T_PLUS_ASSIGN; }
        if c == '-' { return T_MINUS_ASSIGN; }
        if c == '=' { return T_EQ; }
        if c == '!' { return T_NE; }
        if c == '<' { return T_LE; }
        if c == '>' { return T_GE; }
    }
    if c == '&' && d == '&' {
        return T_ANDAND;
    }
    return 99;
}

// One-character tokens, else 99.
@total fn single(c: u64) -> u64 {
    if c == '(' { return T_LPAREN; }
    if c == ')' { return T_RPAREN; }
    if c == '{' { return T_LBRACE; }
    if c == '}' { return T_RBRACE; }
    if c == '[' { return T_LBRACKET; }
    if c == ']' { return T_RBRACKET; }
    if c == ':' { return T_COLON; }
    if c == ';' { return T_SEMI; }
    if c == ',' { return T_COMMA; }
    if c == '=' { return T_ASSIGN; }
    if c == '+' { return T_PLUS; }
    if c == '-' { return T_MINUS; }
    if c == '<' { return T_LT; }
    if c == '>' { return T_GT; }
    if c == '!' { return T_BANG; }
    if c == '*' { return T_STAR; }
    if c == '/' { return T_SLASH; }
    return 99;
}

@total fn add_tok(tag: u64, s: u64, e: u64, line: u64) -> u64 {
    if n_tok >= MAX_TOKS {
        rt_fatal(1);
    }
    tk_tag[n_tok] = tag;
    tk_s[n_tok] = s;
    tk_e[n_tok] = e;
    tk_line[n_tok] = line;
    n_tok = n_tok + 1;
    return 0;
}

@total fn lex() -> u64 {
    // Sugar forms first (dsl_run, below): the tokens are the plain program's.
    dsl_run();
    let i = 0;
    let line = 1;
    let n = len;
    if n > MAX_SRC {
        rt_fatal(1);
    }
    // Each pass adds a token or returns, and the table holds MAX_TOKS.
    let pass = 0;
    while pass < MAX_TOKS fuel MAX_TOKS {
        // One byte per step; a // comment runs to its newline.
        let cmt = 0;
        while i < n && i < MAX_SRC fuel MAX_SRC {
            let c = src[i];
            if c == '\n' {
                if line <= MAX_SRC {
                    line = line + 1;
                }
                cmt = 0;
            } else if cmt != 0 {
                cmt = 1;
            } else if c == ' ' || c == '\t' || c == '\r' {
                cmt = 0;
            } else if c == '/' && at(i + 1) == '/' {
                cmt = 1;
            } else {
                break;
            }
            i = i + 1;
        }
        if i >= n || i >= MAX_SRC {
            add_tok(T_EOF, i, i, line);
            return 0;
        }
        let start = i;
        let c = src[i];
        let tag = 99;
        if is_alpha(c) || c == '_' {
            while i < n && i < MAX_SRC && is_word(src[i]) fuel MAX_SRC {
                i = i + 1;
            }
            tag = T_IDENT;
        } else if is_digit(c) {
            while i < n && i < MAX_SRC && is_word(src[i]) fuel MAX_SRC {
                i = i + 1;
            }
            tag = T_NUMBER;
        } else {
            tag = pair(c, at(i + 1));
            if tag != 99 {
                i = i + 2;
            } else {
                tag = single(c);
                if tag == 99 {
                    lex_line = line;
                    lex_pos = start;
                    return 1;
                }
                i = i + 1;
            }
        }
        // The table's last slot is for Eof: past it, a limit, not a trap.
        if n_tok + 2 > MAX_TOKS {
            lex_line = line;
            lex_pos = start;
            lex_full = 1;
            return 1;
        }
        add_tok(tag, start, i, line);
        pass = pass + 1;
    }
    rt_fatal(1);
    return 0;
}
// ---- sugar (docs/HILLCLIMB.md, "Implemented: sugar") ----
//
// Rust-style forms of tl-ledger, each a pure desugaring: dsl_run (called
// first by lex()) rewrites src[0..len] into the plain program it stands
// for, keeping every token on its line (a facts clause moves to its op's
// line), so everything after it sees exactly the hand-desugared program.
// A program without any of the forms is not touched. The forms (plain on
// the right):
//
//   fn f(..) { }   pub fn f(..)       op f(..) { }   (pub op too)
//   require!(C, E);  ensure!(C, E);   require C else E;
//   Map<K, V>  Map<K1, Map<K2, V>>    map[K] V  map[K1][K2] V
//   Vec<T, N>  List<T, N>             list[T; <= N]
//   Address U256 U128 U64 Bool Bytes32 (in a type)   address u256 u128 u64 bool bytes32
//   state { a: T, b: U }              state a: T; state b: U;   (extern { .. } too)
//   #[facts { .. }] #[rollback] #[cost(..)] before fn f(..)
//                                     op f(..) facts { .. } [zone] rollback cost (..) ..
//                                     (#[cost(N)]: cost N); the clause on one line
//
// A malformed form is left as written, so the parser reports it at its line.
// Checked (@total): every table read goes through an accessor that answers
// for any index (dsl_k, dsl_ts, dsl_te, dsl_mt, dsl_c), and index arithmetic
// wraps (wadd), so an index past the tables reads as the end.

const DL_ID = 0;
const DL_NUM = 1;
const DL_P = 2;
const DL_EOF = 3;
const DL_STK = 65536;
const DL_NONE = 18446744073709551615;
const DL_TDEP = 16;

// Words (dsl_is).
const DLW_FN = 0;
const DLW_PUB = 1;
const DLW_ENSURE = 2;
const DLW_REQUIRE = 3;
const DLW_STATE = 4;
const DLW_EXTERN = 5;
const DLW_MAP = 6;
const DLW_VEC = 7;
const DLW_LIST = 8;
const DLW_ADDRESS = 9;
const DLW_U256 = 10;
const DLW_U128 = 11;
const DLW_U64 = 12;
const DLW_BOOL = 13;
const DLW_BYTES32 = 14;
const DLW_FACTS = 15;
const DLW_COST = 16;
const DLW_ROLLBACK = 17;
const DLW_OP = 18;
const DLW_ENSURES = 19;
const DLW_COMPLETES = 20;
const DLW_REVERTS = 21;
const DLW_MODIFIES = 22;
var dsl_w: [u8; 256] = "fn pub ensure require state extern Map Vec List Address U256 U128 U64 Bool Bytes32 facts cost rollback op ensures completes reverts modifies ";
var dsl_wo: [u64; 32];
var dsl_wl: [u64; 32];
var dsl_lt: [u8; 128] = "op\0require \0 else\0map\0[\0]\0 \0list[\0; <= \0;\0state \0extern \0 rollback\0 cost \0";

var dsl_m: [u64; MAX_TOKS];
var dsl_out: [u8; MAX_SRC];
@capacity(MAX_SRC, fatal) var dsl_no: u64;
@capacity(MAX_TOKS, drop) var dsl_nt: u64;
var dsl_full: u64;          // the token table filled: no rewrite (lex() reports the limit)
var dsl_stk: [u64; DL_STK];
var dsl_end: u64;           // the program's end (a NUL ends it early)
var dsl_pe: u64;
var dsl_eat: u64;
var dsl_chg: u64;
var dsl_dep: u64;
var dsl_blk: u64;           // a state block's '}' + 1
var dsl_blkw: u64;          // its word: 10 state, 11 extern (dsl_lt)
var dsl_fst: u64;           // the next token starts a field
var dsl_mc: u64;            // require!'s comma + 1
var dsl_mp: u64;            // require!'s ')' + 1
var dsl_fa0: u64;           // #[facts {..}]: its '{' (0: none)
var dsl_fa1: u64;           // its '}'
var dsl_ca0: u64;           // #[cost(..)]: the token after its '(' (0: none)
var dsl_ca1: u64;           // its ')'
var dsl_rbk: u64;           // #[rollback]
var dsl_insf: u64;          // the op's ')' + 1: the facts clause goes after it
var dsl_insp: u64;          // token + 1 before which rollback and cost go
var dsl_pf0: u64;
var dsl_pf1: u64;
var dsl_pc0: u64;
var dsl_pc1: u64;
var dsl_prb: u64;
// ir_go (drivers/interp.tl): the bytes after the program up to dsl_tail
// (its commands) follow the rewritten program; dsl_tail moves with them.
var dsl_tail: u64;

@total fn dsl_init() -> u64 {
    let i = 0;
    let w = 0;
    while i < 256 && dsl_w[i] != 0 && w < 32 fuel 256 {
        let s = i;
        while i < 256 && dsl_w[i] != ' ' fuel 256 {
            i = i + 1;
        }
        dsl_wo[w] = s;
        dsl_wl[w] = wsub(i, s);
        w = w + 1;
        i = i + 1;
    }
    return 0;
}

// Byte i of src, 0 past it.
@total fn dsl_c(i: u64) -> u64 {
    if i >= MAX_SRC {
        return 0;
    }
    return src[i];
}

@total fn dsl_k(t: u64) -> u64 {
    if t >= dsl_nt {
        return DL_EOF;
    }
    return tk_tag[t];
}

@total fn dsl_ts(t: u64) -> u64 {
    if t >= dsl_nt {
        return dsl_end;
    }
    return tk_s[t];
}

@total fn dsl_te(t: u64) -> u64 {
    if t >= dsl_nt {
        return dsl_end;
    }
    return tk_e[t];
}

// Token t's bracket partner + 1, 0 none.
@total fn dsl_mt(t: u64) -> u64 {
    if t >= dsl_nt {
        return 0;
    }
    return dsl_m[t];
}

@total fn dsl_p(t: u64, c: u64) -> u64 {
    let s = dsl_ts(t);
    return dsl_k(t) == DL_P && dsl_te(t) == wadd(s, 1) && dsl_c(s) == c;
}

@total fn dsl_is(t: u64, w: u64) -> u64 {
    if dsl_k(t) != DL_ID || w >= 32 {
        return 0;
    }
    let s = dsl_ts(t);
    let n = wsub(dsl_te(t), s);
    if n != dsl_wl[w] || n > 32 {
        return 0;
    }
    let o = dsl_wo[w];
    let i = 0;
    while i < n fuel 32 {
        let q = o + i;
        if q >= 256 || dsl_c(wadd(s, i)) != dsl_w[q] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total fn dsl_push(k: u64, s: u64, e: u64, line: u64) -> u64 {
    let t = dsl_nt;
    if t >= MAX_TOKS - 1 {
        dsl_full = 1;
        return 0;
    }
    tk_tag[t] = k;
    tk_s[t] = s;
    tk_e[t] = e;
    tk_line[t] = line;
    dsl_m[t] = 0;
    dsl_nt = t + 1;
    return 0;
}

// Tokens of src[0..dsl_end] in lex()'s tables (lex() fills them again).
@total fn dsl_scan() -> u64 {
    let i = 0;
    let line = 1;
    let n = dsl_end;
    if n > MAX_SRC {
        n = MAX_SRC;
    }
    dsl_nt = 0;
    let it = 0;
    while it < MAX_SRC fuel MAX_SRC {
        it = it + 1;
        let w = 0;
        while w < MAX_SRC && i < n fuel MAX_SRC {
            w = w + 1;
            let c = src[i];
            if c == '\n' {
                if line < MAX_SRC {
                    line = line + 1;
                }
                i = i + 1;
            } else if c == ' ' || c == '\t' || c == '\r' {
                i = i + 1;
            } else if c == '/' && i + 1 < n && src[i + 1] == '/' {
                while i < n && src[i] != '\n' fuel MAX_SRC {
                    i = i + 1;
                }
            } else {
                break;
            }
        }
        if i >= n {
            dsl_push(DL_EOF, n, n, line);
            return 0;
        }
        let c = src[i];
        let s = i;
        let k = DL_P;
        if is_alpha(c) || c == '_' {
            while i < n && is_word(src[i]) fuel MAX_SRC {
                i = i + 1;
            }
            k = DL_ID;
        } else if is_digit(c) {
            while i < n && is_word(src[i]) fuel MAX_SRC {
                i = i + 1;
            }
            k = DL_NUM;
        } else {
            let d = 0;
            if i + 1 < n {
                d = src[i + 1];
            }
            if pair(c, d) != 99 && i + 1 < n {
                i = i + 2;
            } else {
                i = i + 1;
            }
        }
        dsl_push(k, s, i, line);
        if dsl_full {
            return 0;
        }
    }
    rt_fatal(1);
    return 0;
}

@total fn dsl_match() -> u64 {
    let sp = 0;
    let t = 0;
    while t < dsl_nt fuel MAX_TOKS {
        if tk_tag[t] == DL_P && dsl_te(t) == wadd(dsl_ts(t), 1) {
            let c = dsl_c(dsl_ts(t));
            if c == '(' || c == '[' || c == '{' {
                if sp >= DL_STK {
                    rt_fatal(1);
                    return 0;
                }
                dsl_stk[sp] = t;
                sp = sp + 1;
            } else if (c == ')' || c == ']' || c == '}') && sp > 0 && sp <= DL_STK {
                let o = dsl_stk[sp - 1];
                let oc = dsl_c(dsl_ts(o));
                if o < t && ((oc == '(' && c == ')') || (oc == '[' && c == ']') || (oc == '{' && c == '}')) {
                    dsl_m[o] = t + 1;
                    dsl_m[t] = o + 1;
                    sp = sp - 1;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether the program may use a form (else it is left alone).
@total fn dsl_any() -> u64 {
    let t = 0;
    while t < dsl_nt fuel MAX_TOKS {
        if dsl_p(t, '#') {
            return 1;
        }
        if dsl_k(t) == DL_ID {
            let c = dsl_c(dsl_ts(t));
            if c >= 'A' && c <= 'Z' {
                if dsl_is(t, DLW_MAP) || dsl_is(t, DLW_VEC) || dsl_is(t, DLW_LIST) || dsl_rty(t) {
                    return 1;
                }
            } else if dsl_is(t, DLW_FN) || dsl_is(t, DLW_PUB) || dsl_is(t, DLW_ENSURE) {
                return 1;
            } else if dsl_is(t, DLW_REQUIRE) && dsl_p(t + 1, '!') && dsl_p(t + 2, '(') {
                return 1;
            } else if (dsl_is(t, DLW_STATE) || dsl_is(t, DLW_EXTERN)) && dsl_p(t + 1, '{') {
                return 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// ---- output ----

@total fn dsl_put(c: u64) -> u64 {
    if dsl_no >= MAX_SRC {
        rt_fatal(3);
        return 0;
    }
    dsl_out[dsl_no] = c & 255;
    dsl_no = dsl_no + 1;
    return 0;
}

@total fn dsl_copy(a: u64, b: u64) -> u64 {
    let i = a;
    while i < b && i < MAX_SRC fuel MAX_SRC {
        dsl_put(src[i]);
        i = i + 1;
    }
    return 0;
}

@total fn dsl_lit(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 128 && n < k fuel 128 {
        if dsl_lt[i] == 0 {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 128 && dsl_lt[i] != 0 fuel 128 {
        dsl_put(dsl_lt[i]);
        i = i + 1;
    }
    dsl_chg = 1;
    return 0;
}

@total fn dsl_flatgap(a: u64, b: u64) -> u64 {
    let i = a;
    while i < b && i < MAX_SRC fuel MAX_SRC {
        if src[i] != ' ' && src[i] != '\t' {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total fn dsl_gap(t: u64) -> u64 {
    let s = dsl_ts(t);
    if dsl_eat {
        dsl_eat = 0;
        if dsl_flatgap(dsl_pe, s) {
            dsl_pe = s;
            return 0;
        }
    }
    dsl_copy(dsl_pe, s);
    dsl_pe = s;
    return 0;
}

@total fn dsl_take(t: u64) -> u64 {
    dsl_gap(t);
    dsl_copy(dsl_ts(t), dsl_te(t));
    dsl_pe = dsl_te(t);
    return 0;
}

@total fn dsl_drop(t: u64) -> u64 {
    dsl_gap(t);
    dsl_pe = dsl_te(t);
    dsl_chg = 1;
    return 0;
}

// The newlines of src[a..b], so a rewrite spanning lines keeps the next ones.
@total fn dsl_nls(a: u64, b: u64) -> u64 {
    let i = a;
    while i < b && i < MAX_SRC fuel MAX_SRC {
        if src[i] == '\n' {
            dsl_put('\n');
        }
        i = i + 1;
    }
    return 0;
}

// Tokens a..b (b included) on one line: a gap of spaces as it is, any other
// (a newline, a comment) as one space.
@total fn dsl_flat(a: u64, b: u64) -> u64 {
    let t = a;
    while t <= b && t < dsl_nt fuel MAX_TOKS {
        if t > a {
            let g0 = dsl_te(t - 1);
            let g1 = dsl_ts(t);
            if dsl_flatgap(g0, g1) {
                dsl_copy(g0, g1);
            } else {
                dsl_put(' ');
            }
        }
        dsl_copy(dsl_ts(t), dsl_te(t));
        t = t + 1;
    }
    return 0;
}

// A Rust scalar type name (Address .. Bytes32).
@total fn dsl_rty(t: u64) -> u64 {
    return dsl_is(t, DLW_ADDRESS) || dsl_is(t, DLW_U256) || dsl_is(t, DLW_U128) || dsl_is(t, DLW_U64) || dsl_is(t, DLW_BOOL) || dsl_is(t, DLW_BYTES32);
}

// Whether the type at t is well formed (Map<K, V>, Vec<T, N>, a name),
// nested at most dep deep; returns the token after it, or DL_NONE.
@rec(DL_TDEP) @total fn dsl_tyok(dep: u64, t: u64) -> u64 {
    if dep == 0 {
        return DL_NONE;
    }
    if (dsl_is(t, DLW_MAP) || dsl_is(t, DLW_VEC) || dsl_is(t, DLW_LIST)) && dsl_p(wadd(t, 1), '<') {
        let x = dsl_tyok(dep - 1, wadd(t, 2));
        if x == DL_NONE || !dsl_p(x, ',') {
            return DL_NONE;
        }
        let y = wadd(x, 1);
        if dsl_is(t, DLW_MAP) {
            y = dsl_tyok(dep - 1, wadd(x, 1));
        } else if dsl_k(y) == DL_NUM || dsl_k(y) == DL_ID {
            y = wadd(y, 1);
        } else {
            return DL_NONE;
        }
        if y == DL_NONE || !dsl_p(y, '>') {
            return DL_NONE;
        }
        return wadd(y, 1);
    }
    if dsl_k(t) == DL_ID {
        return wadd(t, 1);
    }
    return DL_NONE;
}

// Put the plain type at t (dsl_tyok said it is well formed, at most dep
// deep); returns the token after it.
@rec(DL_TDEP) @total fn dsl_ty(dep: u64, t: u64) -> u64 {
    if dep == 0 {
        return wadd(t, 1);
    }
    if dsl_is(t, DLW_MAP) && dsl_p(wadd(t, 1), '<') {
        dsl_lit(3);
        return dsl_keys(dep - 1, t);
    }
    if (dsl_is(t, DLW_VEC) || dsl_is(t, DLW_LIST)) && dsl_p(wadd(t, 1), '<') {
        dsl_lit(7);
        let x = dsl_ty(dep - 1, wadd(t, 2));
        dsl_lit(8);
        dsl_copy(dsl_ts(wadd(x, 1)), dsl_te(wadd(x, 1)));
        dsl_lit(5);
        return wadd(x, 3);
    }
    if dsl_rty(t) {
        let i = dsl_ts(t);
        let e = dsl_te(t);
        let k = 0;
        while i < e && k < 16 fuel 16 {
            let c = dsl_c(i);
            if c >= 'A' && c <= 'Z' {
                c = c + 32;
            }
            dsl_put(c);
            i = i + 1;
            k = k + 1;
        }
        dsl_chg = 1;
        return wadd(t, 1);
    }
    dsl_copy(dsl_ts(t), dsl_te(t));
    return wadd(t, 1);
}

// Map<K, V> at t: [K] then V's keys or " V"; returns the token after it.
@rec(DL_TDEP) @total fn dsl_keys(dep: u64, t: u64) -> u64 {
    if dep == 0 {
        return wadd(t, 1);
    }
    dsl_lit(4);
    let x = dsl_ty(dep - 1, wadd(t, 2));
    dsl_lit(5);
    let y = wadd(x, 1);
    let z = 0;
    if dsl_is(y, DLW_MAP) && dsl_p(wadd(y, 1), '<') {
        z = dsl_keys(dep - 1, y);
    } else {
        dsl_lit(6);
        z = dsl_ty(dep - 1, y);
    }
    return wadd(z, 1);
}

// The attribute at '#' t (depth 0): #[facts {..}], #[cost(..)], #[rollback].
// Returns the token after it, or 0 when it is none of them.
@total fn dsl_attr(t: u64) -> u64 {
    if t >= dsl_nt || !dsl_p(t + 1, '[') {
        return 0;
    }
    let mb = dsl_mt(t + 1);
    if mb <= t + 2 || mb >= dsl_nt {
        return 0;
    }
    let rb = mb - 1;
    let w = t + 2;
    if dsl_is(w, DLW_FACTS) && dsl_p(w + 1, '{') && dsl_mt(w + 1) == rb && rb > w + 2 {
        dsl_fa0 = w + 1;
        dsl_fa1 = rb - 1;
    } else if dsl_is(w, DLW_COST) && dsl_p(w + 1, '(') && dsl_mt(w + 1) == rb && rb > w + 3 {
        dsl_ca0 = w + 2;
        dsl_ca1 = rb - 1;
    } else if dsl_is(w, DLW_ROLLBACK) && rb == w + 1 {
        dsl_rbk = 1;
    } else {
        return 0;
    }
    let x = t;
    while x <= rb fuel MAX_TOKS {
        dsl_drop(x);
        x = x + 1;
    }
    return rb + 1;
}

// op or fn at t, with #[..] clauses pending: where they go.
@total fn dsl_op(t: u64) -> u64 {
    dsl_pf0 = dsl_fa0;
    dsl_pf1 = dsl_fa1;
    dsl_pc0 = dsl_ca0;
    dsl_pc1 = dsl_ca1;
    dsl_prb = dsl_rbk;
    dsl_fa0 = 0;
    dsl_ca0 = 0;
    dsl_rbk = 0;
    if t >= dsl_nt || !dsl_p(t + 2, '(') {
        return 0;
    }
    let mp = dsl_mt(t + 2);
    if mp == 0 || mp >= dsl_nt {
        return 0;
    }
    let p = mp - 1;
    if dsl_pf0 != 0 {
        dsl_insf = p + 1;
    }
    if dsl_pc0 != 0 || dsl_prb != 0 {
        let x = p + 1;
        let it = 0;
        while x < dsl_nt && it < MAX_TOKS fuel MAX_TOKS {
            it = it + 1;
            let mx = dsl_mt(x + 1);
            if dsl_is(x, DLW_FACTS) && dsl_p(x + 1, '{') && mx > x + 1 && mx <= dsl_nt {
                x = mx - 1;
            } else if dsl_p(x, '{') || dsl_is(x, DLW_ENSURES) || dsl_is(x, DLW_COMPLETES) || dsl_is(x, DLW_REVERTS) || dsl_is(x, DLW_MODIFIES) {
                dsl_insp = x + 1;
                return 0;
            }
            x = x + 1;
        }
    }
    return 0;
}

// require!(C, E) at t (in a body): its ',' and ')' + 1, or DL_NONE.
@total fn dsl_macro(t: u64) -> u64 {
    if t >= dsl_nt {
        return DL_NONE;
    }
    let mp = dsl_mt(t + 2);
    if mp <= t + 2 || mp >= dsl_nt {
        return DL_NONE;
    }
    let p = mp - 1;
    let c = DL_NONE;
    let x = t + 3;
    let it = 0;
    while x < p && it < MAX_TOKS fuel MAX_TOKS {
        it = it + 1;
        let mx = dsl_mt(x);
        if (dsl_p(x, '(') || dsl_p(x, '[')) && mx > x + 1 && mx <= p {
            x = mx - 1;
        } else if dsl_p(x, ',') {
            c = x;
        }
        x = x + 1;
    }
    if c != DL_NONE && c > t + 3 && c + 1 < p && dsl_p(p + 1, ';') {
        dsl_mc = c + 1;
        dsl_mp = p + 1;
        return c;
    }
    return DL_NONE;
}

@total fn dsl_tok(t: u64, prev: u64) -> u64 {
    if t >= dsl_nt {
        return dsl_nt;
    }
    if dsl_insp != 0 && t == dsl_insp - 1 {
        if dsl_prb {
            dsl_lit(12);
        }
        if dsl_pc0 != 0 {
            dsl_lit(13);
            if dsl_pc1 == wadd(dsl_pc0, 1) && dsl_k(dsl_pc0) == DL_NUM {
                dsl_flat(dsl_pc0, dsl_pc0);
            } else {
                dsl_flat(dsl_pc0 - 1, dsl_pc1);
            }
        }
        dsl_insp = 0;
        dsl_prb = 0;
        dsl_pc0 = 0;
    }
    if dsl_insf != 0 && t == dsl_insf - 1 {
        dsl_take(t);
        dsl_lit(6);
        if dsl_pf0 != 0 {
            dsl_flat(dsl_pf0 - 1, dsl_pf1);
        }
        dsl_insf = 0;
        return t + 1;
    }
    if dsl_mc != 0 && t == dsl_mc - 1 {
        dsl_gap(t);
        dsl_lit(2);
        dsl_pe = dsl_te(t);
        dsl_mc = 0;
        return t + 1;
    }
    if dsl_mp != 0 && t == dsl_mp - 1 {
        dsl_drop(t);
        dsl_mp = 0;
        return t + 1;
    }
    if dsl_blk != 0 {
        if t == dsl_blk - 1 {
            if !dsl_fst {
                dsl_lit(9);
            }
            dsl_drop(t);
            dsl_blk = 0;
            return t + 1;
        }
        if dsl_p(t, ',') {
            dsl_gap(t);
            dsl_lit(9);
            dsl_pe = dsl_te(t);
            dsl_fst = 1;
            return t + 1;
        }
        if dsl_p(t, ';') {
            dsl_take(t);
            dsl_fst = 1;
            return t + 1;
        }
        if dsl_fst {
            dsl_gap(t);
            dsl_lit(dsl_blkw);
            dsl_fst = 0;
        }
    }
    let k = dsl_k(t);
    if k == DL_P {
        if dsl_p(t, '{') {
            dsl_dep = wadd(dsl_dep, 1);
        } else if dsl_p(t, '}') && dsl_dep > 0 {
            dsl_dep = dsl_dep - 1;
        } else if dsl_p(t, '#') && dsl_dep == 0 {
            let r = dsl_attr(t);
            if r != 0 {
                return r;
            }
        }
        dsl_take(t);
        return t + 1;
    }
    if k == DL_ID {
        if dsl_dep == 0 && dsl_blk == 0 {
            if dsl_is(t, DLW_PUB) && (dsl_is(t + 1, DLW_FN) || dsl_is(t + 1, DLW_OP)) {
                dsl_drop(t);
                dsl_eat = 1;
                return t + 1;
            }
            if (dsl_is(t, DLW_FN) || dsl_is(t, DLW_OP)) && dsl_k(t + 1) == DL_ID && dsl_p(t + 2, '(') {
                dsl_op(t);
                if dsl_is(t, DLW_FN) {
                    dsl_gap(t);
                    dsl_lit(0);
                    dsl_pe = dsl_te(t);
                    return t + 1;
                }
            }
            if (dsl_is(t, DLW_STATE) || dsl_is(t, DLW_EXTERN)) && dsl_p(t + 1, '{') && dsl_mt(t + 1) > t + 2 {
                dsl_blkw = 10;
                if dsl_is(t, DLW_EXTERN) {
                    dsl_blkw = 11;
                }
                dsl_blk = dsl_mt(t + 1);
                dsl_fst = 1;
                dsl_drop(t);
                dsl_drop(t + 1);
                return t + 2;
            }
        }
        if dsl_dep > 0 && (dsl_is(t, DLW_REQUIRE) || dsl_is(t, DLW_ENSURE)) && dsl_p(t + 1, '!') && dsl_p(t + 2, '(') && dsl_macro(t) != DL_NONE {
            dsl_gap(t);
            dsl_lit(1);
            dsl_pe = dsl_te(t);
            dsl_drop(t + 1);
            dsl_drop(t + 2);
            dsl_eat = 1;
            return t + 3;
        }
        if (dsl_is(t, DLW_MAP) || dsl_is(t, DLW_VEC) || dsl_is(t, DLW_LIST)) && dsl_p(t + 1, '<') {
            let e = dsl_tyok(8, t);
            if e != DL_NONE && e > t + 1 && e <= dsl_nt {
                dsl_gap(t);
                dsl_ty(8, t);
                dsl_nls(dsl_ts(t), dsl_ts(e - 1));
                dsl_pe = dsl_te(e - 1);
                return e;
            }
        }
        if prev != DL_NONE && dsl_p(prev, ':') && dsl_rty(t) {
            dsl_gap(t);
            dsl_ty(1, t);
            dsl_pe = dsl_te(t);
            return t + 1;
        }
    }
    dsl_take(t);
    return t + 1;
}

@total fn dsl_pass() -> u64 {
    dsl_no = 0;
    dsl_pe = 0;
    dsl_dep = 0;
    dsl_blk = 0;
    let t = 0;
    let prev = DL_NONE;
    let it = 0;
    while t < dsl_nt && it < MAX_TOKS fuel MAX_TOKS {
        it = it + 1;
        if tk_tag[t] == DL_EOF {
            dsl_gap(t);
            return 0;
        }
        let nx = dsl_tok(t, prev);
        if nx <= t {
            nx = t + 1;
        }
        prev = nx - 1;
        t = nx;
    }
    return 0;
}

// Rewrite src[0..len] into plain tl-ledger when it uses a sugar form.
@total fn dsl_run() -> u64 {
    let n = len;
    let z = 0;
    while z < n && src[z] != 0 fuel MAX_SRC {
        z = z + 1;
    }
    dsl_end = z;
    dsl_full = 0;
    dsl_scan();
    dsl_init();
    if dsl_full || !dsl_any() {
        return 0;
    }
    dsl_match();
    dsl_chg = 0;
    dsl_pass();
    if !dsl_chg {
        return 0;
    }
    // the bytes after the program: a NUL and what follows, and ir_go's tail
    let pl = dsl_no;
    let tl = n;
    if dsl_tail > n && dsl_tail <= MAX_SRC {
        tl = dsl_tail;
    }
    dsl_copy(z, tl);
    let i = 0;
    while i < dsl_no fuel MAX_SRC {
        src[i] = dsl_out[i];
        i = i + 1;
    }
    let nl = wsub(n, z);
    if nl > MAX_SRC {
        nl = MAX_SRC;
    }
    let total = pl + nl;
    if total > MAX_SRC {
        total = MAX_SRC;
    }
    len = total;
    if dsl_tail > n {
        dsl_tail = dsl_no;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
