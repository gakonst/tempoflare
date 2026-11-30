// tl0c lexer: a port of src/tl0/lex.rs (stage0's lexer) in tl0. Built
// after rt.tl (src, len, read_all), x86.tl and elf.tl; see
// src-tl/tl0c/main.tl for the whole compiler.
//
// Tokens go into fixed tables: kind, value, length (strings) and line.
// An identifier's value is its symbol: identifiers are interned into
// sym_pool through an open-addressing hash table, so every later name
// lookup is an index into a per-symbol table. The keywords and intrinsic
// names are interned first, in kw_text order, so their symbols are the
// constants S_*. A number's value is the number, a string's value its start
// in str_pool (escapes decoded), a punctuator's value its index P_* in
// stage0's PUNCT list.

const TK_IDENT = 1;
const TK_NUM = 2;
const TK_STR = 3;
const TK_P = 4;
const TK_EOF = 5;

// stage0's PUNCT, in order (two-byte operators first).
const P_ARROW = 0;
const P_EQEQ = 1;
const P_NE = 2;
const P_LE = 3;
const P_GE = 4;
const P_SHL = 5;
const P_SHR = 6;
const P_ANDAND = 7;
const P_OROR = 8;
const P_LP = 9;
const P_RP = 10;
const P_LB = 11;
const P_RB = 12;
const P_LS = 13;
const P_RS = 14;
const P_SEMI = 15;
const P_COLON = 16;
const P_COMMA = 17;
const P_DOT = 18;
const P_PLUS = 19;
const P_MINUS = 20;
const P_STAR = 21;
const P_SLASH = 22;
const P_PCT = 23;
const P_AMP = 24;
const P_PIPE = 25;
const P_CARET = 26;
const P_BANG = 27;
const P_LT = 28;
const P_GT = 29;
const P_EQ = 30;
// "@" starts a fn attribute (tl0c/safety.tl).
const P_AT = 31;
const P_NONE = 99;

// Symbols of kw_text's words: the keywords (S_CONST..S_CONTINUE), the type
// names, main and the intrinsics (S_EXIT..S_STORE64_NT).
const S_CONST = 0;
const S_STRUCT = 1;
const S_VAR = 2;
const S_FN = 3;
const S_LET = 4;
const S_IF = 5;
const S_ELSE = 6;
const S_WHILE = 7;
const S_FUEL = 8;
const S_RETURN = 9;
const S_BREAK = 10;
const S_CONTINUE = 11;
const S_U64 = 12;
const S_U8 = 13;
const S_MAIN = 14;
const S_EXIT = 15;
const S_READ = 16;
const S_WRITE = 17;
const S_WADD = 18;
const S_WSUB = 19;
const S_WMUL = 20;
const S_SAR = 21;
const S_SLT = 22;
const S_NEG = 23;
const S_ARENA = 24;
const S_MMAP = 25;
const S_LOAD64 = 26;
const S_LOAD8 = 27;
const S_STORE64 = 28;
const S_STORE8 = 29;
const S_ARGC = 30;
const S_ARGV = 31;
const S_MPROTECT = 32;
const S_CALL2 = 33;
const S_SYSCALL6 = 34;
const S_BUFADDR = 35;
// Intrinsics added after the seed (S_ARENA_RESERVE..S_NW_LAST): a program's
// function may not take their names (error 19, like every intrinsic).
const S_ARENA_RESERVE = 36;
const S_MULHI = 37;
const S_ADC = 38;
const S_SBB = 39;
const S_CARRY = 40;
const S_ROTL = 41;
const S_ROTR = 42;
const S_NOT = 43;
const S_BSWAP = 44;       // bswap(x): x's eight bytes in reverse order
const S_PREFETCH = 45;    // prefetch(a): asks for a's cache line, never faults; 0
const S_CALLDEPTH = 46;   // calldepth(): the call depth the prologues keep in r10
// The wide memory forms (gen.tl t0_vop): n a number or const, 16 <= n <= 256,
// moved and compared in 32-byte ymm chunks (16-byte xmm below 32 bytes).
const S_VCOPY = 47;       // vcopy(d, s, n): n bytes s -> d, all read before any written; 0
const S_VZERO = 48;       // vzero(d, n): n zero bytes at d; 0
const S_VISZERO = 49;     // viszero(a, n): 1 when the n bytes at a are all zero, else 0
const S_VEQ = 50;         // veq(a, b, n): 1 when the n bytes at a equal those at b, else 0
// Shared-memory forms (docs/ARCHITECTURE.md, tl0): one instruction or a
// short fixed sequence each, inline.
const S_MFENCE = 51;      // mfence(): a full fence (no later load passes an earlier store); 0
const S_PAUSE = 52;       // pause(): one spin-wait hint; 0
const S_RDTSC = 53;       // rdtsc(): lfence; rdtsc: the time-stamp counter
const S_LOAD32 = 54;      // load32(a): the 4 bytes at a, little-endian
const S_STORE32 = 55;     // store32(a, v): v (below 2^32, else a trap) into the 4 bytes at a; v
const S_SFENCE = 56;      // sfence(): earlier stores (non-temporal ones too) before later ones; 0
const S_STORE64_NT = 57;  // store64_nt(a, v): v into the 8 bytes at a past the caches (movnti); v
const S_FENCE_SL = 58;    // fence_sl(): no later load passes an earlier store, for ordinary (write-back) memory: lock or [rsp], 0; 0
const S_NW_LAST = S_FENCE_SL;

const MAX_TOK = 2097152;
const SYM_CAP = 131072;
const SYM_HCAP = 262144;
const POOL_CAP = 1048576;
const STR_CAP = 1048576;
const T0_U64_MAX = 18446744073709551615;

var tok_kind: [u8; MAX_TOK];
var tok_val: [u64; MAX_TOK];
var tok_len: [u64; MAX_TOK];
var tok_line: [u64; MAX_TOK];
@capacity(MAX_TOK, fatal) var t0_n_tok: u64;
// Whether the checker's token tables (tl0c/safety.tl sf_tt_build) hold
// the tokens: t0_lex clears it, sf_check builds them.
var sf_tt_ok: u64;

var sym_slot: [u64; SYM_HCAP];
var sym_start: [u64; SYM_CAP];
var sym_len: [u64; SYM_CAP];
var sym_pool: [u8; POOL_CAP];
@capacity(POOL_CAP, fatal) var n_pool: u64;
@capacity(SYM_CAP, fatal) var n_sym: u64;

var str_pool: [u8; STR_CAP];
@capacity(STR_CAP, fatal) var n_str: u64;

var kw_text: [u8; 512] = "const struct var fn let if else while fuel return break continue u64 u8 main exit read write wadd wsub wmul sar slt neg arena_alloc mmap load64 load8 store64 store8 argc argv mprotect call2 syscall6 bufaddr arena_reserve mulhi adc sbb carry rotl rotr not bswap prefetch calldepth vcopy vzero viszero veq mfence pause rdtsc load32 store32 sfence store64_nt fence_sl ";

// ---- errors ----
// A compile error writes "tl0c: error <code> line <line>" to stderr and
// exits 1 (stage0 exits 1 with its message; the codes name the check).

var err_buf: [u8; 128];
var err_head: [u8; 16] = "tl0c: error ";
var err_line: [u8; 8] = " line ";
var n_err: u64;

@total fn err_put(c: u64) -> u64 {
    if n_err < 128 && c < 256 {
        err_buf[n_err] = c;
        n_err = n_err + 1;
    }
    return 0;
}

// The digits of v, most significant first, ending at err_dig[19] (err_num).
var err_dig: [u8; 20];

@total fn err_num(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 && (n == 0 || x != 0) fuel 20 {
        err_dig[19 - n] = x % 10;
        x = x / 10;
        n = n + 1;
    }
    let k = 0;
    if n <= 20 {
        k = 20 - n;
    }
    while k < 20 fuel 20 {
        err_put('0' + err_dig[k]);
        k = k + 1;
    }
    return 0;
}

@total fn err_flush() -> u64 {
    write(2, err_buf, 0, n_err);
    return 0;
}

@total fn fail_at(code: u64, line: u64) -> ! {
    let i = 0;
    while i < 12 fuel 12 {
        err_put(err_head[i]);
        i = i + 1;
    }
    err_num(code);
    i = 0;
    while i < 6 fuel 6 {
        err_put(err_line[i]);
        i = i + 1;
    }
    err_num(line);
    err_put('\n');
    err_flush();
    rt_fatal(1);
    return 0;
}

// What each of tl0c's fixed tables holds, '|'-terminated, for fail_lim.
var lim_txt: [u8; 512] = "tokens|names|string bytes|files|types|structs|struct fields|functions|initialized data bytes|globals|locals in a function|loops in a function|code bytes|enums|enum variants|enum-typed places|safety checker entries|safety checker log entries|call arguments in the safety checker|product units|unit uses|unit log entries|session transitions or uses|session snapshot entries or loops|bytes of small globals (of at most 1 MiB each, laid out below 2 GiB)|";

// A program past one of tl0c's fixed tables (k: lim_txt's item): error
// 45 naming it, "tl0c: error 45 line L: more T than tl0c holds".
@total fn fail_lim(k: u64, line: u64) -> ! {
    let i = 0;
    while i < 12 fuel 12 {
        err_put(err_head[i]);
        i = i + 1;
    }
    err_num(45);
    i = 0;
    while i < 6 fuel 6 {
        err_put(err_line[i]);
        i = i + 1;
    }
    err_num(line);
    err_put(':');
    err_put(' ');
    err_put('m');
    err_put('o');
    err_put('r');
    err_put('e');
    err_put(' ');
    i = 0;
    let n = 0;
    while i < 512 && lim_txt[i] != 0 && n < k fuel 512 {
        if lim_txt[i] == '|' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 512 && lim_txt[i] != '|' && lim_txt[i] != 0 fuel 512 {
        err_put(lim_txt[i]);
        i = i + 1;
    }
    i = 0;
    while i < 32 && lim_tail[i] != 0 fuel 32 {
        err_put(lim_tail[i]);
        i = i + 1;
    }
    err_flush();
    rt_fatal(1);
    return 0;
}

var lim_tail: [u8; 32] = " than tl0c holds\n";

// ---- symbols ----

// Byte i of the source (which 0), of kw_text (which 1), of en_nbuf (2) or
// of w_tname (3).
var w_tname: [u8; 8] = "TL_WASM";
@total fn lx_byte(which: u64, i: u64) -> u64 {
    if which == 0 {
        if i >= MAX_SRC {
            fail_at(1, 0);
        }
        return src[i];
    }
    if which == 2 {
        if i >= 512 {
            fail_at(1, 0);
        }
        return en_nbuf[i];          // a name tl0c/enum.tl spells (E.V)
    }
    if which == 3 {
        if i >= 8 {
            fail_at(1, 0);
        }
        return w_tname[i];          // TL_WASM (tl0c/wasm.tl w_target_const)
    }
    if i >= 512 {
        fail_at(1, 0);
    }
    return kw_text[i];
}

// The symbol of the bytes s..e (of the source, kw_text or en_nbuf), interned.
fn sym_intern(which: u64, s: u64, e: u64) -> u64 {
    // All three texts lie within MAX_SRC bytes (lx_byte).
    if s > e || e > MAX_SRC {
        fail_at(1, 0);
    }
    let h = 14695981039346656037;
    let i = s;
    while i < e fuel MAX_SRC {
        h = wmul(h ^ lx_byte(which, i), 1099511628211);
        i = i + 1;
    }
    let n = e - s;
    let idx = h & (SYM_HCAP - 1);
    // At most SYM_CAP slots are taken, so a free one is in reach.
    let probe = 0;
    while probe < SYM_HCAP && sym_slot[idx] != 0 fuel SYM_HCAP {
        probe = probe + 1;
        let sl = sym_slot[idx];
        if sl == 0 || sl > SYM_CAP {
            fail_at(1, 0);
        }
        let y = sl - 1;
        if sym_len[y] == n {
            let st = sym_start[y];
            if st > POOL_CAP {
                fail_at(1, 0);
            }
            let k = 0;
            let same = 1;
            while k < n fuel MAX_SRC {
                let q = st + k;
                if q >= POOL_CAP {
                    fail_at(1, 0);
                }
                if sym_pool[q] != lx_byte(which, s + k) {
                    same = 0;
                    break;
                }
                k = k + 1;
            }
            if same {
                return y;
            }
        }
        idx = (idx + 1) & (SYM_HCAP - 1);
    }
    if probe >= SYM_HCAP {
        fail_at(1, 0);
    }
    if n_sym == SYM_CAP || n_pool + n > POOL_CAP {
        fail_lim(1, 0);
    }
    if idx >= SYM_HCAP {
        fail_at(1, 0);
    }
    let y = n_sym;
    sym_start[y] = n_pool;
    sym_len[y] = n;
    sym_slot[idx] = y + 1;
    n_sym = y + 1;
    i = 0;
    if n > MAX_SRC {
        fail_at(1, 0);
    }
    while i < n fuel MAX_SRC {
        let b = lx_byte(which, s + i);
        if n_pool >= POOL_CAP {
            fail_at(1, 0);
        }
        sym_pool[n_pool] = b;
        n_pool = n_pool + 1;
        i = i + 1;
    }
    return y;
}

// Intern kw_text's words, so the S_* constants are their symbols.
@total fn lx_init() -> u64 {
    let i = 0;
    // Each word takes a byte at least, so w <= i.
    let w = 0;
    while w < 512 && i < 512 && kw_text[i] != 0 fuel 512 {
        w = w + 1;
        let s = i;
        while i < 512 && kw_text[i] != ' ' fuel 512 {
            i = i + 1;
        }
        sym_intern(1, s, i);
        i = i + 1;
    }
    return 0;
}

// ---- the lexer ----

@total fn t0_is_alpha(c: u64) -> u64 {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

@total fn t0_is_digit(c: u64) -> u64 {
    return c >= '0' && c <= '9';
}

@total fn t0_is_word(c: u64) -> u64 {
    return t0_is_alpha(c) || t0_is_digit(c) || c == '_';
}

// The source byte at i, or 256 past the end (Rust's b.get(i) == None).
@total fn lx_get(i: u64) -> u64 {
    if i < len {
        if i >= MAX_SRC {
            fail_at(1, 0);
        }
        return src[i];
    }
    return 256;
}

@total fn lx_escape(c: u64, line: u64) -> u64 {
    if c == 'n' {
        return 10;
    }
    if c == 't' {
        return 9;
    }
    if c == 'r' {
        return 13;
    }
    if c == '0' {
        return 0;
    }
    if c == '\\' || c == '\'' || c == '"' {
        return c;
    }
    fail_at(3, line);
    return 0;
}

fn lx_push(kind: u64, val: u64, n: u64, line: u64) -> u64 {
    if t0_n_tok == MAX_TOK {
        fail_lim(0, line);
    }
    tok_kind[t0_n_tok] = kind;
    tok_val[t0_n_tok] = val;
    tok_len[t0_n_tok] = n;
    tok_line[t0_n_tok] = line;
    t0_n_tok = t0_n_tok + 1;
    return 0;
}

@total fn str_push(c: u64, line: u64) -> u64 {
    if n_str == STR_CAP {
        fail_lim(2, line);
    }
    if c > 255 {
        fail_at(1, 0);
    }
    str_pool[n_str] = c;
    n_str = n_str + 1;
    return 0;
}

// A digit's value in base, or P_NONE.
@total fn lx_digit(c: u64, base: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if base == 16 && c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if base == 16 && c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return P_NONE;
}

// The number src[s..e]: underscores dropped, then 0x hex or decimal, as
// stage0 parses it (an overflow or a stray letter is an error).
fn lx_number(s: u64, e: u64, line: u64) -> u64 {
    // A token of src.
    if s > e || e > MAX_SRC {
        fail_at(1, 0);
    }
    let p0 = e;
    let p1 = e;
    let i = s;
    while i < e fuel MAX_SRC {
        if src[i] != '_' {
            if p0 == e {
                p0 = i;
            } else {
                p1 = i;
                break;
            }
        }
        i = i + 1;
    }
    let base = 10;
    let j = s;
    if p1 < e {
        if p0 >= MAX_SRC || p1 >= MAX_SRC {
            // p0 < p1 once p1 is set.
            fail_at(1, 0);
        }
        if src[p0] == '0' && src[p1] == 'x' {
            base = 16;
            j = p1 + 1;
        }
    }
    let v = 0;
    let nd = 0;
    while j < e fuel MAX_SRC {
        let c = src[j];
        if c != '_' {
            let d = lx_digit(c, base);
            if d == P_NONE {
                fail_at(2, line);
            }
            // v * base + d past the u64 range is 2, checked as two steps.
            if v > T0_U64_MAX / base {
                fail_at(2, line);
            }
            let m = v * base;
            if m > T0_U64_MAX - d {
                fail_at(2, line);
            }
            v = m + d;
            if nd >= MAX_SRC {
                fail_at(1, 0);
            }
            nd = nd + 1;
        }
        j = j + 1;
    }
    if nd == 0 {
        fail_at(2, line);
    }
    return v;
}

@total fn lx_punct2(c: u64, d: u64) -> u64 {
    if c == '-' && d == '>' {
        return P_ARROW;
    }
    if c == '=' && d == '=' {
        return P_EQEQ;
    }
    if c == '!' && d == '=' {
        return P_NE;
    }
    if c == '<' && d == '=' {
        return P_LE;
    }
    if c == '>' && d == '=' {
        return P_GE;
    }
    if c == '<' && d == '<' {
        return P_SHL;
    }
    if c == '>' && d == '>' {
        return P_SHR;
    }
    if c == '&' && d == '&' {
        return P_ANDAND;
    }
    if c == '|' && d == '|' {
        return P_OROR;
    }
    return P_NONE;
}

@total fn lx_punct1(c: u64) -> u64 {
    if c == '(' {
        return P_LP;
    }
    if c == ')' {
        return P_RP;
    }
    if c == '{' {
        return P_LB;
    }
    if c == '}' {
        return P_RB;
    }
    if c == '[' {
        return P_LS;
    }
    if c == ']' {
        return P_RS;
    }
    if c == ';' {
        return P_SEMI;
    }
    if c == ':' {
        return P_COLON;
    }
    if c == ',' {
        return P_COMMA;
    }
    if c == '.' {
        return P_DOT;
    }
    if c == '+' {
        return P_PLUS;
    }
    if c == '-' {
        return P_MINUS;
    }
    if c == '*' {
        return P_STAR;
    }
    if c == '/' {
        return P_SLASH;
    }
    if c == '%' {
        return P_PCT;
    }
    if c == '&' {
        return P_AMP;
    }
    if c == '|' {
        return P_PIPE;
    }
    if c == '^' {
        return P_CARET;
    }
    if c == '!' {
        return P_BANG;
    }
    if c == '<' {
        return P_LT;
    }
    if c == '>' {
        return P_GT;
    }
    if c == '=' {
        return P_EQ;
    }
    if c == '@' {
        return P_AT;
    }
    return P_NONE;
}

// Lex src[0..len] into the token table, ending with TK_EOF.
fn t0_lex() -> u64 {
    // Sugar forms first (ds0_run, below): the tokens are the plain program's.
    ds0_run();
    sf_tt_ok = 0;
    let i = 0;
    let line = 1;
    // src holds the source.
    let n = len;
    if n > MAX_SRC {
        fail_at(1, 0);
    }
    // Each token takes a byte, and lx_push stops at MAX_TOK tokens.
    let it = 0;
    while it < MAX_SRC fuel MAX_SRC {
        it = it + 1;
        // Each step takes a byte at least, so w stays below n.
        let w = 0;
        while w < MAX_SRC && i < n fuel MAX_SRC {
            w = w + 1;
            let c = src[i];
            if c == '\n' {
                if line > MAX_SRC {
                    fail_at(1, 0);
                }
                line = line + 1;
                i = i + 1;
            } else if c == ' ' || c == '\t' || c == '\r' {
                i = i + 1;
            } else if c == 28 {
                // A file separator (tl0c/scope.tl): the next token starts
                // a file.
                scope_file_break();
                i = i + 1;
            } else if c == '/' && lx_get(i + 1) == '/' {
                while i < n && src[i] != '\n' fuel MAX_SRC {
                    i = i + 1;
                }
            } else {
                break;
            }
        }
        if i >= n {
            lx_push(TK_EOF, 0, 0, line);
            return 0;
        }
        let c = src[i];
        let start = i;
        if t0_is_alpha(c) || c == '_' {
            while i < n && t0_is_word(src[i]) fuel MAX_SRC {
                i = i + 1;
            }
            lx_push(TK_IDENT, sym_intern(0, start, i), 0, line);
        } else if t0_is_digit(c) {
            while i < n && t0_is_word(src[i]) fuel MAX_SRC {
                i = i + 1;
            }
            // tok_len of a number: its source offset + 1 (@budget prints
            // numbers as written, tl0c/effects.tl)
            lx_push(TK_NUM, lx_number(start, i, line), start + 1, line);
        } else if c == '\'' {
            let b1 = lx_get(i + 1);
            let b2 = lx_get(i + 2);
            let b3 = lx_get(i + 3);
            if b1 == '\\' && b2 != 256 && b3 == '\'' {
                lx_push(TK_NUM, lx_escape(b2, line), 0, line);
                i = i + 4;
            } else if b1 != 256 && b2 == '\'' {
                lx_push(TK_NUM, b1, 0, line);
                i = i + 3;
                // a newline written as itself ends a line too
                if b1 == '\n' {
                    if line > MAX_SRC {
                        fail_at(1, 0);
                    }
                    line = line + 1;
                }
            } else {
                fail_at(4, line);
            }
        } else if c == '"' {
            i = i + 1;
            let s0 = n_str;
            // Each byte of the string takes a step.
            let k = 0;
            let done = 0;
            while k < MAX_SRC fuel MAX_SRC {
                k = k + 1;
                let b = lx_get(i);
                if b == 256 || b == '\n' {
                    fail_at(5, line);
                }
                // b is src[i], so i < n.
                if i >= MAX_SRC {
                    fail_at(1, 0);
                }
                if b == '"' {
                    done = 1;
                    break;
                }
                if b == '\\' {
                    let e = lx_get(i + 1);
                    if e == 256 {
                        e = ' ';
                    }
                    str_push(lx_escape(e, line), line);
                    i = i + 2;
                } else {
                    str_push(b, line);
                    i = i + 1;
                }
            }
            if done == 0 || i >= MAX_SRC {
                fail_at(1, 0);
            }
            i = i + 1;
            let ns = n_str;
            if ns < s0 {
                fail_at(1, 0);
            }
            lx_push(TK_STR, s0, ns - s0, line);
        } else {
            let p = lx_punct2(c, lx_get(i + 1));
            if p != P_NONE {
                i = i + 2;
            } else {
                p = lx_punct1(c);
                if p == P_NONE {
                    fail_at(6, line);
                }
                i = i + 1;
            }
            lx_push(TK_P, p, 0, line);
        }
    }
    fail_at(1, 0);
    return 0;
}
// ---- sugar (docs/HILLCLIMB.md, "Implemented: sugar") ----
//
// Rust-style forms, each a pure desugaring: ds0_run (called first by
// t0_lex) rewrites ds0_c(0..len) into the plain tl0 it stands for and keeps
// every token on its line, so everything after it sees exactly the
// hand-desugared program. A source without any of the forms is not
// touched. The forms (plain tl0 on the right):
//
//   #[name(args)]  #[name]            @name(args)  @name
//   #![name(args)]  #![name]          @name(args);  @name;
//   #![mut_checked]                   (nothing: the file's lets are checked, 182)
//   unit U<'G>;                       unit U@G;
//   U<'G> in a type                   U (U must be a unit of generation G, 184)
//   gen 'G ...  @pure_in('G)  #[cache('G)]   gen G ...  @pure_in(G)  @cache(G)
//   for V in A..B { S }               let V = A; while V < B fuel F { S V = V + 1; }
//   for V in A..=B { S }              ... while V <= B ...; continue runs V = V + 1 first
//                                     F: B when A is 0 and B one token, else the
//                                     count B - A (+ 1), or N of "fuel N" (180)
//   let x = E?;                       let x = E; if x == 0 { return 0; }
//   x = E?;   E?;                     x = E; if x == 0 { .. }   if E == 0 { .. }
//                                     (return; in a function without a result, 181)
//   let mut x = E;  fn f(mut a: u64)  let x = E;  fn f(a: u64)
//   42u64  42u8  1_000                42  42  1_000
//   u64::MAX  u8::MAX                 18446744073709551615  255
//   P op= E  (+ - * & | ^ << >>)      P = P op E, or P = P op (E) when E binds looser
//   fn f() -> !                       fn f() -> u64, checked never to return (183, capck.tl)

const DS_ID = 1;
const DS_NUM = 2;
const DS_STR = 3;
const DS_CHR = 4;
const DS_P = 5;
const DS_LT = 6;
const DS_FS = 7;
const DS_EOF = 8;
const DS_STK = 65536;
const DS_HCAP = 65536;
const DS_LETS = 4096;
const DS_LOOPS = 1024;
const DS_NV = 1024;
const DS_NVB = 65536;
const DS_NONE = 18446744073709551615;
const DS_EDEP = 64;

// Words (ds0_is): for in mut fn let while continue return gen unit const
// struct var fuel u64 u8 MAX mut_checked break if
const DW_FOR = 0;
const DW_IN = 1;
const DW_MUT = 2;
const DW_FN = 3;
const DW_LET = 4;
const DW_WHILE = 5;
const DW_CONTINUE = 6;
const DW_RETURN = 7;
const DW_GEN = 8;
const DW_UNIT = 9;
const DW_CONST = 10;
const DW_STRUCT = 11;
const DW_VAR = 12;
const DW_FUEL = 13;
const DW_U64 = 14;
const DW_U8 = 15;
const DW_MAX = 16;
const DW_MUTCK = 17;
const DW_BREAK = 18;
const DW_IF = 19;
var ds0_w: [u8; 256] = "for in mut fn let while continue return gen unit const struct var fuel u64 u8 MAX mut_checked break if ";
var ds0_wo: [u64; 32];
var ds0_wl: [u64; 32];

// Text the rewrites put (ds0_lit k: the k-th string).
var ds0_lt: [u8; 256] = "let \0 = \0; while \0 < \0 <= \0 fuel \0 + 1; \0if \0 == 0 { return 0; }\0 == 0 { return; }\0(\0)\0@\0;\0u64\018446744073709551615\0255\0 \0=\0";

// The sugar errors' messages (ds0_fail).
var ds0_msg: [u8; 1024] = "for: write for NAME in A..B { or for NAME in A..=B {\0for: the bound is not a constant (a literal, a const or u64::MAX); write for NAME in A..B fuel N\0?: the function's result is neither u64 (or a unit) nor nothing\0?: only at the end of a let, an assignment or an expression statement\0assignment to a let that is not mut (#![mut_checked])\0attribute: write #[name], #[name(..)], #![name] or #![name(..)]\0a lifetime 'G only in unit U<'G>, T<'G>, gen 'G or an attribute's arguments\0T<'G>: T is not a unit of generation G\0compound assignment: the place is a name or an element, with no call\0only u64::MAX and u8::MAX\0";

var ds0_m: [u64; MAX_TOK];        // a bracket's partner + 1, 0 none
var ds0_out: [u8; MAX_SRC];
@capacity(MAX_SRC, fatal) var ds0_no: u64;
@capacity(MAX_TOK, drop) var ds0_nt: u64;
var ds0_full: u64;          // the token table filled: no rewrite (t0_lex reports the limit)
var ds0_any: u64;
var ds0_hasq: u64;
var ds0_stk: [u64; DS_STK];
var ds0_hs: [u64; DS_HCAP];       // name token + 1
var ds0_hk: [u8; DS_HCAP];        // 1 const, 2 unit of a generation, 3 struct, 4 another unit
var ds0_hv: [u64; DS_HCAP];       // const: its first value token; unit: the generation's token
var ds0_he: [u64; DS_HCAP];       // const: its ';'
var ds0_pe: u64;
var ds0_eat: u64;
var ds0_chg: u64;
var ds0_dep: u64;
var ds0_infn: u64;
var ds0_fend: u64;
var ds0_fstart: u64;
var ds0_fret: u64;
var ds0_bang: u64;
var ds0_ltend: u64;
var ds0_rb: u64;
var ds0_rbsemi: u64;
var ds0_mutck: u64;
var ds0_q: u64;
var ds0_qsemi: u64;
var ds0_qname: u64;
var ds0_qpar: u64;
var ds0_ccop: u64;
var ds0_cst: u64;
var ds0_cpar: u64;
var ds0_lk: [u8; DS_LOOPS];
var ds0_lv: [u64; DS_LOOPS];
var ds0_lc: [u64; DS_LOOPS];
@capacity(DS_LOOPS, fatal) var ds0_nl: u64;
var ds0_lname: [u64; DS_LETS];
var ds0_lmut: [u8; DS_LETS];
var ds0_ldep: [u64; DS_LETS];
@capacity(DS_LETS, fatal) var ds0_nlet: u64;
// Functions declared "-> !": their names (in ds0_nvb) and lines, for
// capck.tl's check that each never returns (183).
var ds0_nvb: [u8; DS_NVB];
var ds0_nvo: [u64; DS_NV];
var ds0_nvl: [u64; DS_NV];
var ds0_nvline: [u64; DS_NV];
@capacity(DS_NV, fatal) var ds0_nnv: u64;
@capacity(DS_NVB, fatal) var ds0_nvbn: u64;
var ds0_ep: u64;
var ds0_ee: u64;
var ds0_eok: u64;

// Table reads for any index (the checks prove these, not each use).
@total fn ds0_s(t: u64) -> u64 {
    if t >= ds0_nt {
        return len;
    }
    let v = tok_val[t];
    if v > MAX_SRC {
        return MAX_SRC;
    }
    return v;
}

@total fn ds0_e(t: u64) -> u64 {
    if t >= ds0_nt {
        return len;
    }
    let v = tok_len[t];
    if v > MAX_SRC {
        return MAX_SRC;
    }
    return v;
}

@total fn ds0_ln(t: u64) -> u64 {
    if t >= ds0_nt {
        return 0;
    }
    return tok_line[t];
}

@total fn ds0_mt(t: u64) -> u64 {
    if t >= ds0_nt {
        return 0;
    }
    let v = ds0_m[t];
    if v > MAX_TOK {
        return MAX_TOK;
    }
    return v;
}

@total fn ds0_c(i: u64) -> u64 {
    if i >= MAX_SRC {
        return 0;
    }
    return src[i];
}

@total fn ds0_fail(code: u64, line: u64, k: u64) -> ! {
    let i = 0;
    while i < 12 fuel 12 {
        err_put(err_head[i]);
        i = i + 1;
    }
    err_num(code);
    i = 0;
    while i < 6 fuel 6 {
        err_put(err_line[i]);
        i = i + 1;
    }
    err_num(line);
    err_put(':');
    err_put(' ');
    err_flush();
    n_err = 0;
    i = 0;
    let n = 0;
    while i < 1024 && n < k fuel 1024 {
        if ds0_msg[i] == 0 {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 1024 && ds0_msg[i] != 0 fuel 1024 {
        err_put(ds0_msg[i]);
        if n_err >= 120 {
            err_flush();
            n_err = 0;
        }
        i = i + 1;
    }
    err_put('\n');
    err_flush();
    rt_fatal(1);
    return 0;
}

@total fn ds0_init() -> u64 {
    let i = 0;
    let w = 0;
    while i < 256 && ds0_w[i] != 0 && w < 32 fuel 256 {
        let s = i;
        while i < 256 && ds0_w[i] != ' ' fuel 256 {
            i = i + 1;
        }
        ds0_wo[w] = s;
        ds0_wl[w] = wsub(i, s);
        w = w + 1;
        i = i + 1;
    }
    return 0;
}

@total fn ds0_k(t: u64) -> u64 {
    if t >= ds0_nt {
        return DS_EOF;
    }
    return tok_kind[t];
}

@total fn ds0_p(t: u64, c: u64) -> u64 {
    return ds0_k(t) == DS_P && ds0_e(t) == ds0_s(t) + 1 && ds0_c(ds0_s(t)) == c;
}

@total fn ds0_p2(t: u64, c: u64, d: u64) -> u64 {
    return ds0_k(t) == DS_P && ds0_e(t) == ds0_s(t) + 2 && ds0_c(ds0_s(t)) == c && ds0_c(ds0_s(t) + 1) == d;
}

@total fn ds0_p3(t: u64, c: u64, d: u64, f: u64) -> u64 {
    return ds0_k(t) == DS_P && ds0_e(t) == ds0_s(t) + 3 && ds0_c(ds0_s(t)) == c && ds0_c(ds0_s(t) + 1) == d && ds0_c(ds0_s(t) + 2) == f;
}

@total fn ds0_is(t: u64, w: u64) -> u64 {
    if ds0_k(t) != DS_ID || w >= 32 {
        return 0;
    }
    let s = ds0_s(t);
    let n = wsub(ds0_e(t), s);
    if n != ds0_wl[w] || n > 32 {
        return 0;
    }
    let o = ds0_wo[w];
    let i = 0;
    while i < n fuel 32 {
        let q = wadd(o, i);
        if q >= 256 || ds0_c(wadd(s, i)) != ds0_w[q] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Whether tokens a and b spell the same, a lifetime's quote left out.
@total fn ds0_same(a: u64, b: u64) -> u64 {
    let sa = ds0_s(a);
    let sb = ds0_s(b);
    if ds0_k(a) == DS_LT {
        sa = wadd(sa, 1);
    }
    if ds0_k(b) == DS_LT {
        sb = wadd(sb, 1);
    }
    let n = wsub(ds0_e(a), sa);
    if wsub(ds0_e(b), sb) != n || n > MAX_SRC {
        return 0;
    }
    let i = 0;
    while i < n fuel MAX_SRC {
        if ds0_c(wadd(sa, i)) != ds0_c(wadd(sb, i)) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The length of the punctuator at c d f.
@total fn ds0_plen(c: u64, d: u64, f: u64) -> u64 {
    if (c == '<' && d == '<' && f == '=') || (c == '>' && d == '>' && f == '=') || (c == '.' && d == '.' && f == '=') {
        return 3;
    }
    if lx_punct2(c, d) != P_NONE {
        return 2;
    }
    if d == '=' && (c == '+' || c == '-' || c == '*' || c == '&' || c == '|' || c == '^') {
        return 2;
    }
    if (c == '.' && d == '.') || (c == ':' && d == ':') {
        return 2;
    }
    return 1;
}

// A number's u64/u8 suffix (with the underscores before it): the bytes to drop.
@total fn ds0_sfx_at(s: u64, e: u64) -> u64 {
    let n = wsub(e, s);
    if n > MAX_SRC {
        return 0;
    }
    let k = 0;
    if n > 3 && ds0_c(wsub(e, 3)) == 'u' && ds0_c(wsub(e, 2)) == '6' && ds0_c(wsub(e, 1)) == '4' {
        k = 3;
    } else if n > 2 && ds0_c(wsub(e, 2)) == 'u' && ds0_c(wsub(e, 1)) == '8' {
        k = 2;
    } else {
        return 0;
    }
    while k < MAX_SRC && wadd(k, 1) < n && ds0_c(wsub(wsub(e, k), 1)) == '_' fuel MAX_SRC {
        k = k + 1;
    }
    return k;
}

@total fn ds0_push(k: u64, s: u64, e: u64, line: u64) -> u64 {
    let t = ds0_nt;
    if t >= MAX_TOK - 1 {
        ds0_full = 1;
        return 0;
    }
    if k == DS_P && e == wadd(s, 1) && ds0_c(s) == '!' && t > 0 && ds0_p2(t - 1, '-', '>') {
        ds0_any = 1;
    }
    tok_kind[t] = k & 255;
    tok_val[t] = s;
    tok_len[t] = e;
    tok_line[t] = line;
    ds0_m[t] = 0;
    ds0_nt = t + 1;
    return 0;
}

// Tokens of src[0..len] (identifiers, numbers, strings, characters,
// punctuators, lifetimes 'G, file separators) with their spans and lines,
// in tl0c's token tables (t0_lex fills them again afterwards). Sets
// ds0_any when a sugar form may be present.
@total fn ds0_scan() -> u64 {
    let i = 0;
    let line = 1;
    let n = len;
    ds0_nt = 0;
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
            } else if c == '/' && lx_get(i + 1) == '/' {
                while i < n && src[i] != '\n' fuel MAX_SRC {
                    i = i + 1;
                }
            } else {
                break;
            }
        }
        if i >= n {
            ds0_push(DS_EOF, n, n, line);
            return 0;
        }
        let c = src[i];
        let s = i;
        let k = DS_P;
        let nl = 0;
        if t0_is_alpha(c) || c == '_' {
            while i < n && t0_is_word(src[i]) fuel MAX_SRC {
                i = i + 1;
            }
            k = DS_ID;
            let c1 = ds0_c(wadd(s, 1));
            let c2 = ds0_c(wadd(s, 2));
            if wsub(i, s) == 3 && ((c == 'f' && c1 == 'o' && c2 == 'r') || (c == 'm' && c1 == 'u' && c2 == 't')) {
                ds0_any = 1;
            }
        } else if t0_is_digit(c) {
            while i < n && t0_is_word(src[i]) fuel MAX_SRC {
                i = i + 1;
            }
            k = DS_NUM;
            if ds0_sfx_at(s, i) != 0 {
                ds0_any = 1;
            }
        } else if c == 28 {
            i = i + 1;
            k = DS_FS;
        } else if c == '\'' {
            let b1 = lx_get(i + 1);
            let b2 = lx_get(i + 2);
            let b3 = lx_get(i + 3);
            if b1 == '\\' && b2 != 256 && b3 == '\'' {
                i = i + 4;
                k = DS_CHR;
            } else if b1 != 256 && b2 == '\'' {
                i = i + 3;
                k = DS_CHR;
                if b1 == '\n' {
                    nl = 1;
                }
            } else if b1 != 256 && (t0_is_alpha(b1) || b1 == '_') {
                i = i + 1;
                while i < n && t0_is_word(src[i]) fuel MAX_SRC {
                    i = i + 1;
                }
                k = DS_LT;
                ds0_any = 1;
            } else {
                i = i + 1;
            }
        } else if c == '"' {
            i = i + 1;
            let w2 = 0;
            while i < n && w2 < MAX_SRC && ds0_c(i) != '"' && ds0_c(i) != '\n' fuel MAX_SRC {
                w2 = w2 + 1;
                if ds0_c(i) == '\\' && i + 1 < n && ds0_c(i + 1) != '\n' {
                    i = i + 1;
                }
                i = i + 1;
            }
            if i < n && ds0_c(i) == '"' {
                i = i + 1;
            }
            k = DS_STR;
        } else {
            let pl = ds0_plen(c, lx_get(i + 1), lx_get(i + 2));
            i = i + pl;
            if c == '#' || c == '?' {
                ds0_any = 1;
                ds0_hasq = 1;
            } else if pl >= 2 && ((ds0_c(wadd(s, 1)) == '=' && c != '=' && c != '!' && c != '<' && c != '>') || pl == 3 || c == '.' || c == ':') {
                ds0_any = 1;
                ds0_hasq = 1;
            }
        }
        ds0_push(k, s, i, line);
        if ds0_full {
            return 0;
        }
        if nl && line < MAX_SRC {
            line = line + 1;
        }
    }
    fail_at(1, 0);
    return 0;
}

// Pair the brackets: ds0_m of each holds the other + 1.
@total fn ds0_match() -> u64 {
    let sp = 0;
    let t = 0;
    while t < ds0_nt fuel MAX_TOK {
        let k = tok_kind[t];
        if k == DS_FS {
            sp = 0;
        } else if k == DS_P && ds0_e(t) == wadd(ds0_s(t), 1) {
            let c = ds0_c(ds0_s(t));
            if c == '(' || c == '[' || c == '{' {
                if sp >= DS_STK {
                    fail_lim(0, tok_line[t]);
                }
                ds0_stk[sp] = t;
                sp = sp + 1;
            } else if (c == ')' || c == ']' || c == '}') && sp > 0 {
                let o = ds0_stk[sp - 1];
                let oc = ds0_c(ds0_s(o));
                if o < t && ((oc == '(' && c == ')') || (oc == '[' && c == ']') || (oc == '{' && c == '}')) {
                    ds0_m[o] = t + 1;
                    ds0_m[t] = o + 1;
                    sp = sp - 1;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// ---- names: consts, units of a generation, structs ----

@total fn ds0_hash(t: u64) -> u64 {
    let s = ds0_s(t);
    let e = ds0_e(t);
    let h = 14695981039346656037;
    let i = s;
    while i < e fuel MAX_SRC {
        h = wmul(h ^ ds0_c(i), 1099511628211);
        i = i + 1;
    }
    return h & (DS_HCAP - 1);
}

// Name t's slot, or DS_HCAP + a free slot.
@total fn ds0_find(t: u64) -> u64 {
    let h = ds0_hash(t);
    let p = 0;
    while p < DS_HCAP fuel DS_HCAP {
        let x = ds0_hs[h];
        if x == 0 {
            return DS_HCAP + h;
        }
        if ds0_same(x - 1, t) {
            return h;
        }
        h = (h + 1) & (DS_HCAP - 1);
        p = p + 1;
    }
    fail_lim(1, 0);
    return 0;
}

@total fn ds0_add(t: u64, k: u64, v: u64, e: u64) -> u64 {
    let h = ds0_find(t);
    if h >= DS_HCAP {
        h = wsub(h, DS_HCAP);
    }
    if h >= DS_HCAP {
        return 0;
    }
    ds0_hs[h] = wadd(t, 1);
    ds0_hk[h] = k & 255;
    ds0_hv[h] = v;
    ds0_he[h] = e;
    return 0;
}

@total fn ds0_kind(t: u64) -> u64 {
    if ds0_k(t) != DS_ID {
        return 0;
    }
    let h = ds0_find(t);
    if h >= DS_HCAP {
        return 0;
    }
    return ds0_hk[h];
}

@total fn ds0_pre() -> u64 {
    let t = 0;
    let d = 0;
    while t < ds0_nt fuel MAX_TOK {
        if ds0_k(t) == DS_FS {
            d = 0;
        } else if ds0_p(t, '{') {
            d = wadd(d, 1);
        } else if ds0_p(t, '}') {
            if d > 0 {
                d = d - 1;
            }
        } else if d == 0 && ds0_is(t, DW_CONST) && ds0_k(t + 1) == DS_ID && ds0_p(t + 2, '=') {
            let e = t + 3;
            while e < ds0_nt && !ds0_p(e, ';') && !ds0_p(e, '{') && !ds0_p(e, '}') && ds0_k(e) != DS_EOF && ds0_k(e) != DS_FS fuel MAX_TOK {
                e = e + 1;
            }
            ds0_add(t + 1, 1, t + 3, e);
        } else if d == 0 && ds0_is(t, DW_UNIT) && ds0_k(t + 1) == DS_ID {
            if ds0_p(t + 2, '@') && ds0_k(t + 3) == DS_ID {
                ds0_add(t + 1, 2, t + 3, 0);
            } else if ds0_p(t + 2, '<') && ds0_k(t + 3) == DS_LT && ds0_p(t + 4, '>') {
                ds0_add(t + 1, 2, t + 3, 0);
            } else {
                ds0_add(t + 1, 4, 0, 0);
            }
        } else if d == 0 && ds0_is(t, DW_STRUCT) && ds0_k(t + 1) == DS_ID {
            ds0_add(t + 1, 3, 0, 0);
        }
        t = t + 1;
    }
    return 0;
}

// ---- constant expressions (a for loop's bounds) ----

@total fn ds0_prec(t: u64) -> u64 {
    if ds0_k(t) != DS_P {
        return 0;
    }
    if ds0_p2(t, '|', '|') {
        return 1;
    }
    if ds0_p2(t, '&', '&') {
        return 2;
    }
    if ds0_p2(t, '=', '=') || ds0_p2(t, '!', '=') || ds0_p(t, '<') || ds0_p2(t, '<', '=') || ds0_p(t, '>') || ds0_p2(t, '>', '=') {
        return 3;
    }
    if ds0_p(t, '|') {
        return 4;
    }
    if ds0_p(t, '^') {
        return 5;
    }
    if ds0_p(t, '&') {
        return 6;
    }
    if ds0_p2(t, '<', '<') || ds0_p2(t, '>', '>') {
        return 7;
    }
    if ds0_p(t, '+') || ds0_p(t, '-') {
        return 8;
    }
    if ds0_p(t, '*') || ds0_p(t, '/') || ds0_p(t, '%') {
        return 9;
    }
    return 0;
}

// Whether tokens a..b hold, outside brackets, an operator binding at most as
// tightly as level p.
@total fn ds0_loose(a: u64, b: u64, p: u64) -> u64 {
    let t = a;
    let it = 0;
    while t < b && it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        let m = ds0_mt(t);
        if (ds0_p(t, '(') || ds0_p(t, '[')) && m > wadd(t, 1) {
            t = m - 1;
        } else {
            let q = ds0_prec(t);
            if q != 0 && q <= p && t > a {
                return 1;
            }
        }
        t = wadd(t, 1);
    }
    return 0;
}

@total fn ds0_numval(t: u64) -> u64 {
    let s = ds0_s(t);
    let e = wsub(ds0_e(t), ds0_sfx_at(ds0_s(t), ds0_e(t)));
    let base = 10;
    let j = s;
    if e > wadd(s, 2) && ds0_c(s) == '0' && ds0_c(wadd(s, 1)) == 'x' {
        base = 16;
        j = wadd(s, 2);
    }
    let v = 0;
    let nd = 0;
    while j < e && j < MAX_SRC fuel MAX_SRC {
        let c = ds0_c(j);
        if c != '_' {
            let d = lx_digit(c, base);
            if d == P_NONE || v > T0_U64_MAX / base {
                ds0_eok = 0;
                return 0;
            }
            let m = v * base;
            if m > T0_U64_MAX - d {
                ds0_eok = 0;
                return 0;
            }
            v = m + d;
            nd = 1;
        }
        j = j + 1;
    }
    if nd == 0 {
        ds0_eok = 0;
    }
    return v;
}

@total fn ds0_fold(t: u64, a: u64, b: u64) -> u64 {
    if ds0_p(t, '+') {
        if a > T0_U64_MAX - b {
            ds0_eok = 0;
            return 0;
        }
        return a + b;
    }
    if ds0_p(t, '-') {
        if a < b {
            ds0_eok = 0;
            return 0;
        }
        return a - b;
    }
    if ds0_p(t, '*') {
        if b == 0 {
            return 0;
        }
        if a > T0_U64_MAX / b {
            ds0_eok = 0;
            return 0;
        }
        return a * b;
    }
    if ds0_p(t, '/') || ds0_p(t, '%') {
        if b == 0 {
            ds0_eok = 0;
            return 0;
        }
        if ds0_p(t, '/') {
            return a / b;
        }
        return a % b;
    }
    if ds0_p2(t, '<', '<') || ds0_p2(t, '>', '>') {
        if b > 63 {
            ds0_eok = 0;
            return 0;
        }
        if ds0_p2(t, '<', '<') {
            return a << b;
        }
        return a >> b;
    }
    if ds0_p(t, '&') {
        return a & b;
    }
    if ds0_p(t, '|') {
        return a | b;
    }
    return a ^ b;
}

@rec(DS_EDEP) @total fn ds0_evu(dep: u64) -> u64 {
    let t = ds0_ep;
    if t >= ds0_ee || dep == 0 {
        ds0_eok = 0;
        return 0;
    }
    if ds0_k(t) == DS_NUM {
        ds0_ep = wadd(t, 1);
        return ds0_numval(t);
    }
    if (ds0_is(t, DW_U64) || ds0_is(t, DW_U8)) && ds0_p2(wadd(t, 1), ':', ':') && ds0_is(wadd(t, 2), DW_MAX) && wadd(t, 2) < ds0_ee {
        ds0_ep = wadd(t, 3);
        if ds0_is(t, DW_U64) {
            return T0_U64_MAX;
        }
        return 255;
    }
    if ds0_p(t, '(') {
        ds0_ep = wadd(t, 1);
        let v = ds0_ev(dep - 1, 1);
        if !ds0_p(ds0_ep, ')') {
            ds0_eok = 0;
            return 0;
        }
        ds0_ep = wadd(ds0_ep, 1);
        return v;
    }
    if ds0_k(t) == DS_ID {
        let h = ds0_find(t);
        if h < DS_HCAP && ds0_hk[h] == 1 {
            let se = ds0_ee;
            ds0_ep = ds0_hv[h];
            ds0_ee = ds0_he[h];
            let v = ds0_ev(dep - 1, 1);
            if ds0_ep != ds0_ee {
                ds0_eok = 0;
            }
            ds0_ep = wadd(t, 1);
            ds0_ee = se;
            return v;
        }
    }
    ds0_eok = 0;
    return 0;
}

@rec(DS_EDEP) @total fn ds0_ev(dep: u64, min: u64) -> u64 {
    if dep == 0 {
        ds0_eok = 0;
        return 0;
    }
    let v = ds0_evu(dep - 1);
    let it = 0;
    while ds0_eok && ds0_ep < ds0_ee && it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        let p = ds0_prec(ds0_ep);
        if p == 0 || p < min {
            break;
        }
        if p <= 3 {
            ds0_eok = 0;
            break;
        }
        let op = ds0_ep;
        ds0_ep = wadd(op, 1);
        let r = ds0_ev(dep - 1, p + 1);
        if ds0_eok {
            v = ds0_fold(op, v, r);
        }
    }
    return v;
}

// The value of tokens a..b as a constant expression; ds0_eok 0 if it is not one.
@total fn ds0_eval(a: u64, b: u64) -> u64 {
    ds0_ep = a;
    ds0_ee = b;
    ds0_eok = 1;
    let v = ds0_ev(DS_EDEP, 1);
    if ds0_ep != b {
        ds0_eok = 0;
    }
    return v;
}

// ---- output ----

@total fn ds0_put(c: u64) -> u64 {
    if ds0_no >= MAX_SRC {
        fail_lim(2, 0);
    }
    ds0_out[ds0_no] = c & 255;
    ds0_no = ds0_no + 1;
    return 0;
}

@total fn ds0_copy(a: u64, b: u64) -> u64 {
    let i = a;
    while i < b && i < MAX_SRC fuel MAX_SRC {
        ds0_put(src[i]);
        i = i + 1;
    }
    return 0;
}

@total fn ds0_lit(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 256 && n < k fuel 256 {
        if ds0_lt[i] == 0 {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 256 && ds0_lt[i] != 0 fuel 256 {
        ds0_put(ds0_lt[i]);
        i = i + 1;
    }
    ds0_chg = 1;
    return 0;
}

@total fn ds0_num(v: u64) -> u64 {
    let d = 1;
    let k = 0;
    while d > 0 && v / d >= 10 && k < 19 fuel 20 {
        d = wmul(d, 10);
        k = k + 1;
    }
    k = 0;
    while d > 0 && k < 20 fuel 20 {
        ds0_put('0' + (v / d) % 10);
        d = d / 10;
        k = k + 1;
    }
    return 0;
}

// Whether src[a..b] is spaces and tabs only.
@total fn ds0_flatgap(a: u64, b: u64) -> u64 {
    let i = a;
    while i < b && i < MAX_SRC fuel MAX_SRC {
        if ds0_c(i) != ' ' && ds0_c(i) != '\t' {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Copy the bytes before token t (the gap since the last token put).
@total fn ds0_gap(t: u64) -> u64 {
    let s = ds0_s(t);
    if ds0_eat {
        ds0_eat = 0;
        if ds0_flatgap(ds0_pe, s) {
            ds0_pe = s;
            return 0;
        }
    }
    ds0_copy(ds0_pe, s);
    ds0_pe = s;
    return 0;
}

@total fn ds0_take(t: u64) -> u64 {
    ds0_gap(t);
    ds0_copy(ds0_s(t), ds0_e(t));
    ds0_pe = ds0_e(t);
    return 0;
}

@total fn ds0_drop(t: u64) -> u64 {
    ds0_gap(t);
    ds0_pe = ds0_e(t);
    ds0_chg = 1;
    return 0;
}

// Put token t's plain text (no suffix, no quote, u64::MAX as its value);
// returns the token after it.
@total fn ds0_text(t: u64) -> u64 {
    let k = ds0_k(t);
    if (ds0_is(t, DW_U64) || ds0_is(t, DW_U8)) && ds0_p2(wadd(t, 1), ':', ':') {
        if !ds0_is(wadd(t, 2), DW_MAX) {
            ds0_fail(184, ds0_ln(t), 9);
        }
        if ds0_is(t, DW_U64) {
            ds0_lit(15);
        } else {
            ds0_lit(16);
        }
        return wadd(t, 3);
    }
    if k == DS_NUM {
        ds0_copy(ds0_s(t), wsub(ds0_e(t), ds0_sfx_at(ds0_s(t), ds0_e(t))));
        if ds0_sfx_at(ds0_s(t), ds0_e(t)) != 0 {
            ds0_chg = 1;
        }
        return wadd(t, 1);
    }
    if k == DS_LT {
        ds0_copy(wadd(ds0_s(t), 1), ds0_e(t));
        ds0_chg = 1;
        return wadd(t, 1);
    }
    ds0_copy(ds0_s(t), ds0_e(t));
    return wadd(t, 1);
}

// Put tokens a..b on one line: a gap of spaces as it is, any other as one space.
@total fn ds0_flat(a: u64, b: u64) -> u64 {
    let t = a;
    let it = 0;
    while t < b && it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        if t > a {
            let g0 = ds0_e(t - 1);
            let g1 = ds0_s(t);
            if ds0_flatgap(g0, g1) {
                ds0_copy(g0, g1);
            } else {
                ds0_put(' ');
            }
        }
        let nx = ds0_text(t);
        if nx <= t {
            return 0;
        }
        t = nx;
    }
    return 0;
}

// ---- the forms ----

// The return a ? takes: return 0; or return;
@total fn ds0_qret() -> u64 {
    if ds0_fret == 0 {
        ds0_lit(9);
    } else {
        ds0_lit(8);
    }
    return 0;
}

// The first token at bracket level 0 from t on that is ';' (or, with
// brace 1, '{'), or DS_NONE at a brace, the end or a file's end.
@total fn ds0_end(t: u64, brace: u64) -> u64 {
    let x = t;
    let it = 0;
    while x < ds0_nt && it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        let k = ds0_k(x);
        if k == DS_EOF || k == DS_FS {
            return DS_NONE;
        }
        if ds0_p(x, ';') {
            return x;
        }
        if ds0_p(x, '{') {
            if brace {
                return x;
            }
            return DS_NONE;
        }
        if ds0_p(x, '}') {
            return DS_NONE;
        }
        let m = ds0_mt(x);
        if (ds0_p(x, '(') || ds0_p(x, '[')) && m > x + 1 {
            x = m - 1;
        }
        x = x + 1;
    }
    return DS_NONE;
}

@total fn ds0_cop(t: u64) -> u64 {
    if ds0_k(t) != DS_P {
        return 0;
    }
    let s = ds0_s(t);
    let n = wsub(ds0_e(t), s);
    if n == 2 && ds0_c(wadd(s, 1)) == '=' {
        let c = ds0_c(s);
        if c == '+' || c == '-' || c == '*' || c == '&' || c == '|' || c == '^' {
            return 1;
        }
    }
    if n == 3 && ds0_c(wadd(s, 2)) == '=' && ((ds0_c(s) == '<' && ds0_c(wadd(s, 1)) == '<') || (ds0_c(s) == '>' && ds0_c(wadd(s, 1)) == '>')) {
        return 1;
    }
    return 0;
}

// The binding level of a compound operator's operator.
@total fn ds0_coprec(t: u64) -> u64 {
    let c = ds0_c(ds0_s(t));
    if c == '+' || c == '-' {
        return 8;
    }
    if c == '*' {
        return 9;
    }
    if c == '&' {
        return 6;
    }
    if c == '|' {
        return 4;
    }
    if c == '^' {
        return 5;
    }
    return 7;
}

@total fn ds0_letpush(nm: u64, m: u64, d: u64) -> u64 {
    if ds0_nlet >= DS_LETS {
        fail_lim(10, ds0_ln(nm));
    }
    ds0_lname[ds0_nlet] = nm;
    ds0_lmut[ds0_nlet] = m & 255;
    ds0_ldep[ds0_nlet] = d;
    ds0_nlet = ds0_nlet + 1;
    return 0;
}

// #![mut_checked]: an assignment to name t is 182 when t is a let
// without mut (the innermost let of that name in scope).
@total fn ds0_mutchk(t: u64) -> u64 {
    let i = ds0_nlet;
    while i > 0 fuel DS_LETS {
        i = i - 1;
        if ds0_same(ds0_lname[i], t) {
            if ds0_lmut[i] == 0 {
                ds0_fail(182, ds0_ln(t), 4);
            }
            return 0;
        }
    }
    return 0;
}

@total fn ds0_loop(k: u64, v: u64, close: u64) -> u64 {
    if ds0_nl >= DS_LOOPS {
        fail_lim(11, ds0_ln(v));
    }
    ds0_lk[ds0_nl] = k & 255;
    ds0_lv[ds0_nl] = v;
    ds0_lc[ds0_nl] = close;
    ds0_nl = ds0_nl + 1;
    return 0;
}

// V = V + 1; (a for loop's step)
@total fn ds0_step(v: u64) -> u64 {
    ds0_flat(v, wadd(v, 1));
    ds0_lit(1);
    ds0_flat(v, wadd(v, 1));
    ds0_lit(6);
    return 0;
}

// Whether name b is a parameter or a let of the function being read, before token t.
@total fn ds0_local(b: u64, t: u64) -> u64 {
    let x = ds0_fstart;
    while x < t && x < ds0_nt fuel MAX_TOK {
        if ds0_same(x, b) && ds0_k(x) == DS_ID && x > 0 && (ds0_is(x - 1, DW_LET) || ds0_is(x - 1, DW_MUT) || ds0_p(x + 1, ':')) {
            return 1;
        }
        x = x + 1;
    }
    return 0;
}

// for V in A..B [fuel F] { at t; returns the body's '{'.
@total fn ds0_for(t: u64) -> u64 {
    let line = ds0_ln(t);
    let v = wadd(t, 1);
    let a = wadd(t, 3);
    let x = a;
    let it1 = 0;
    while x < ds0_nt && it1 < MAX_TOK fuel MAX_TOK {
        it1 = it1 + 1;
        if ds0_p2(x, '.', '.') || ds0_p3(x, '.', '.', '=') {
            break;
        }
        if ds0_k(x) == DS_EOF || ds0_k(x) == DS_FS || ds0_p(x, ';') || ds0_p(x, '{') || ds0_p(x, '}') {
            ds0_fail(180, line, 0);
        }
        if (ds0_p(x, '(') || ds0_p(x, '[')) && ds0_mt(x) != 0 {
            x = wsub(ds0_mt(x), 1);
        }
        x = wadd(x, 1);
    }
    let incl = ds0_p3(x, '.', '.', '=');
    let ae = x;
    let b = wadd(x, 1);
    let y = b;
    let it2 = 0;
    while y < ds0_nt && it2 < MAX_TOK fuel MAX_TOK {
        it2 = it2 + 1;
        if ds0_is(y, DW_FUEL) || ds0_p(y, '{') {
            break;
        }
        if ds0_k(y) == DS_EOF || ds0_k(y) == DS_FS || ds0_p(y, ';') || ds0_p(y, '}') {
            ds0_fail(180, line, 0);
        }
        if (ds0_p(y, '(') || ds0_p(y, '[')) && ds0_mt(y) != 0 {
            y = wsub(ds0_mt(y), 1);
        }
        y = wadd(y, 1);
    }
    let be = y;
    let f = 0;
    let fe = 0;
    if ds0_is(y, DW_FUEL) {
        f = wadd(y, 1);
        let z = f;
        let itz = 0;
        while z < ds0_nt && itz < MAX_TOK && !ds0_p(z, '{') fuel MAX_TOK {
            itz = itz + 1;
            if ds0_k(z) == DS_EOF || ds0_k(z) == DS_FS || ds0_p(z, ';') || ds0_p(z, '}') {
                ds0_fail(180, line, 0);
            }
            z = wadd(z, 1);
        }
        fe = z;
        y = z;
    }
    let bi = y;
    if ae == a || be == b || !ds0_p(bi, '{') || ds0_mt(bi) == 0 || (f != 0 && fe == f) {
        ds0_fail(180, line, 0);
    }
    // The fuel: F, or B itself (0..B), or the count.
    let fv = 0;
    let fb = 0;
    if f == 0 {
        if !incl && ae == wadd(a, 1) && ds0_e(a) == wadd(ds0_s(a), 1) && ds0_c(ds0_s(a)) == '0' && be == wadd(b, 1) && (ds0_k(b) == DS_NUM || ds0_kind(b) == 1) {
            fb = 1;
        } else if !incl && be == wadd(b, 1) && ds0_k(b) == DS_ID && ds0_kind(b) == 0 && !ds0_local(b, t) {
            // a name this source does not declare: a const of another file
            // (tlc meter0 reads a file alone), whose value bounds B - A
            fb = 1;
        } else {
            let vb = ds0_eval(b, be);
            if !ds0_eok {
                ds0_fail(180, line, 1);
            }
            let va = ds0_eval(a, ae);
            if ds0_eok {
                if vb >= va {
                    fv = vb - va;
                }
            } else {
                fv = vb;
            }
            if incl {
                if fv == T0_U64_MAX {
                    ds0_fail(180, line, 1);
                }
                fv = fv + 1;
            }
        }
    }
    ds0_gap(t);
    ds0_lit(0);
    ds0_flat(v, wadd(v, 1));
    ds0_lit(1);
    ds0_flat(a, ae);
    ds0_lit(2);
    ds0_flat(v, wadd(v, 1));
    if incl {
        ds0_lit(4);
    } else {
        ds0_lit(3);
    }
    let par = ds0_loose(b, be, 3);
    if par {
        ds0_lit(10);
    }
    ds0_flat(b, be);
    if par {
        ds0_lit(11);
    }
    ds0_lit(5);
    if f != 0 {
        ds0_flat(f, fe);
    } else if fb {
        ds0_flat(b, be);
    } else {
        ds0_num(fv);
    }
    // keep the lines the header spanned
    let i = ds0_e(t);
    let hend = ds0_e(wsub(bi, 1));
    while i < hend && i < MAX_SRC fuel MAX_SRC {
        if ds0_c(i) == '\n' {
            ds0_put('\n');
        }
        i = i + 1;
    }
    ds0_pe = ds0_e(wsub(bi, 1));
    ds0_loop(1, v, wsub(ds0_mt(bi), 1));
    if ds0_mutck {
        ds0_letpush(v, 0, wadd(ds0_dep, 1));
    }
    return bi;
}

// A statement's first token t: the for, ?, let mut, compound assignment
// and #![mut_checked] forms. Returns the next token when it put t, else 0.
@total fn ds0_stmt(t: u64) -> u64 {
    if ds0_q != 0 || ds0_ccop != 0 {
        return 0;
    }
    if ds0_is(t, DW_FOR) && ds0_k(wadd(t, 1)) == DS_ID && ds0_is(wadd(t, 2), DW_IN) {
        return ds0_for(t);
    }
    if ds0_is(t, DW_WHILE) {
        let bi = ds0_end(wadd(t, 1), 1);
        if bi != DS_NONE && ds0_p(bi, '{') && ds0_mt(bi) != 0 {
            ds0_loop(2, t, wsub(ds0_mt(bi), 1));
        }
        return 0;
    }
    let lt = ds0_is(t, DW_LET);
    let nm = t;
    let mf = 0;
    if lt {
        nm = wadd(t, 1);
        if ds0_is(wadd(t, 1), DW_MUT) && ds0_k(wadd(t, 2)) == DS_ID {
            mf = 1;
            nm = wadd(t, 2);
        }
        if ds0_mutck {
            ds0_letpush(nm, mf, ds0_dep);
        }
    }
    if !ds0_hasq && !ds0_mutck && !mf {
        return 0;
    }
    if ds0_k(t) != DS_ID {
        return 0;
    }
    let semi = ds0_end(t, 0);
    if semi == DS_NONE {
        if mf {
            ds0_take(t);
            ds0_drop(wadd(t, 1));
            ds0_eat = 1;
            return wadd(t, 2);
        }
        return 0;
    }
    // the first compound operator at level 0
    let c = DS_NONE;
    let x = t;
    let it3 = 0;
    while x < semi && it3 < MAX_TOK fuel MAX_TOK {
        it3 = it3 + 1;
        if (ds0_p(x, '(') || ds0_p(x, '[')) && ds0_mt(x) != 0 {
            x = wsub(ds0_mt(x), 1);
        } else if ds0_cop(x) {
            c = x;
            break;
        }
        x = wadd(x, 1);
    }
    let q = ds0_p(wsub(semi, 1), '?');
    if c != DS_NONE && !lt {
        if q {
            ds0_fail(181, ds0_ln(t), 3);
        }
        let y = t;
        let it4 = 0;
        while y < c && it4 < MAX_TOK fuel MAX_TOK {
            it4 = it4 + 1;
            if ds0_p(y, '(') {
                ds0_fail(184, ds0_ln(t), 8);
            }
            y = wadd(y, 1);
        }
        if ds0_mutck && c == wadd(t, 1) {
            ds0_mutchk(t);
        }
        ds0_ccop = wadd(c, 1);
        ds0_cst = t;
        if ds0_loose(wadd(c, 1), semi, ds0_coprec(c)) {
            ds0_cpar = wadd(semi, 1);
        }
        return 0;
    }
    if !lt && ds0_mutck && ds0_p(wadd(t, 1), '=') {
        ds0_mutchk(t);
    }
    if q {
        if ds0_fret == 2 {
            ds0_fail(181, ds0_ln(wsub(semi, 1)), 2);
        }
        if lt {
            ds0_q = semi;
            ds0_qsemi = wadd(semi, 1);
            ds0_qname = wadd(nm, 1);
        } else if ds0_p(wadd(t, 1), '=') {
            ds0_q = semi;
            ds0_qsemi = wadd(semi, 1);
            ds0_qname = wadd(t, 1);
        } else if ds0_is(t, DW_RETURN) || ds0_is(t, DW_IF) || ds0_is(t, DW_BREAK) || ds0_is(t, DW_CONTINUE) {
            ds0_fail(181, ds0_ln(wsub(semi, 1)), 3);
        } else {
            ds0_q = semi;
            ds0_qsemi = wadd(semi, 1);
            ds0_qname = 0;
            ds0_qpar = ds0_loose(t, wsub(semi, 1), 3);
            ds0_gap(t);
            ds0_lit(7);
            if ds0_qpar {
                ds0_lit(10);
            }
        }
    }
    if mf {
        ds0_take(t);
        ds0_drop(wadd(t, 1));
        ds0_eat = 1;
        return wadd(t, 2);
    }
    return 0;
}

// fn NAME(..) [-> T] at depth 0: the result kind, "-> !", the body's end.
@total fn ds0_fn(t: u64) -> u64 {
    if ds0_k(wadd(t, 1)) != DS_ID || !ds0_p(wadd(t, 2), '(') || ds0_mt(wadd(t, 2)) == 0 {
        return 0;
    }
    let p = wsub(ds0_mt(wadd(t, 2)), 1);
    ds0_fret = 0;
    ds0_fstart = t;
    if ds0_p2(wadd(p, 1), '-', '>') {
        let r = wadd(p, 2);
        if ds0_p(r, '!') {
            ds0_bang = wadd(r, 1);
            ds0_fret = 1;
            let s = ds0_s(wadd(t, 1));
            let n = wsub(ds0_e(wadd(t, 1)), s);
            if ds0_nnv >= DS_NV || n > DS_NVB || ds0_nvbn > DS_NVB - n {
                fail_lim(7, ds0_ln(t));
            }
            ds0_nvo[ds0_nnv] = ds0_nvbn;
            ds0_nvl[ds0_nnv] = n;
            ds0_nvline[ds0_nnv] = ds0_ln(wadd(t, 1));
            ds0_nnv = ds0_nnv + 1;
            let i = 0;
            while i < n && i < MAX_SRC fuel MAX_SRC {
                if ds0_nvbn >= DS_NVB {
                    fail_lim(7, ds0_ln(t));
                }
                ds0_nvb[ds0_nvbn] = ds0_c(s + i);
                ds0_nvbn = ds0_nvbn + 1;
                i = i + 1;
            }
        } else if ds0_is(r, DW_U8) || ds0_p(r, '[') || ds0_k(r) != DS_ID || ds0_kind(r) == 3 {
            ds0_fret = 2;
        } else {
            ds0_fret = 1;
        }
    }
    let bi = ds0_end(wadd(p, 1), 1);
    ds0_nlet = 0;
    ds0_nl = 0;
    if bi != DS_NONE && ds0_p(bi, '{') && ds0_mt(bi) != 0 {
        ds0_fend = wsub(ds0_mt(bi), 1);
        ds0_infn = 1;
    }
    return 0;
}

// # at t: an attribute.
@total fn ds0_attr(t: u64) -> u64 {
    let line = ds0_ln(t);
    let inner = ds0_p(wadd(t, 1), '!');
    let lb = wadd(t, 1);
    if inner {
        lb = wadd(t, 2);
    }
    if !ds0_p(lb, '[') || ds0_mt(lb) == 0 || ds0_k(wadd(lb, 1)) != DS_ID {
        ds0_fail(184, line, 5);
    }
    let rb = wsub(ds0_mt(lb), 1);
    let nm = wadd(lb, 1);
    if rb != wadd(nm, 1) && !(ds0_p(wadd(nm, 1), '(') && ds0_mt(wadd(nm, 1)) == rb) {
        ds0_fail(184, line, 5);
    }
    if inner && rb == wadd(nm, 1) && ds0_is(nm, DW_MUTCK) {
        let x = t;
        let it5 = 0;
        while x <= rb && it5 < MAX_TOK fuel MAX_TOK {
            it5 = it5 + 1;
            ds0_drop(x);
            x = wadd(x, 1);
        }
        ds0_mutck = 1;
        return wadd(rb, 1);
    }
    ds0_gap(t);
    ds0_lit(12);
    ds0_pe = ds0_e(t);
    ds0_drop(wadd(t, 1));
    if inner {
        ds0_drop(wadd(t, 2));
    }
    ds0_rb = wadd(rb, 1);
    ds0_rbsemi = inner;
    if rb != wadd(nm, 1) {
        ds0_ltend = rb;
    }
    return nm;
}

// U<'G> at t (the '<' after it): unit U<'G> is unit U@G; elsewhere U.
@total fn ds0_tyarg(t: u64, prev: u64) -> u64 {
    if prev != DS_NONE && ds0_is(prev, DW_UNIT) {
        ds0_take(t);
        ds0_drop(wadd(t, 1));
        ds0_gap(wadd(t, 2));
        ds0_lit(12);
        ds0_text(wadd(t, 2));
        ds0_pe = ds0_e(wadd(t, 2));
        ds0_drop(wadd(t, 3));
        return wadd(t, 4);
    }
    // A unit of another generation, or one of none (unit U;), is 184; a
    // name this source does not declare (a file read alone, as tlc meter0
    // reads it) is taken as written.
    let h = ds0_find(t);
    if h < DS_HCAP && (ds0_hk[h] != 2 || !ds0_same(ds0_hv[h], wadd(t, 2))) {
        ds0_fail(184, ds0_ln(t), 7);
    }
    ds0_take(t);
    ds0_drop(wadd(t, 1));
    ds0_drop(wadd(t, 2));
    ds0_drop(wadd(t, 3));
    return wadd(t, 4);
}

@total fn ds0_close(t: u64) -> u64 {
    let it = 0;
    while it < DS_LOOPS fuel DS_LOOPS {
        it = it + 1;
        let q = ds0_nl;
        if q == 0 || q > DS_LOOPS || ds0_lc[q - 1] != t {
            break;
        }
        ds0_nl = q - 1;
        if ds0_lk[q - 1] == 1 {
            ds0_gap(t);
            ds0_step(ds0_lv[q - 1]);
        }
    }
    ds0_take(t);
    if ds0_dep > 0 {
        ds0_dep = ds0_dep - 1;
    }
    while ds0_nlet > 0 && ds0_ldep[ds0_nlet - 1] > ds0_dep fuel DS_LETS {
        ds0_nlet = ds0_nlet - 1;
    }
    if ds0_infn && t == ds0_fend {
        ds0_infn = 0;
        ds0_nlet = 0;
        ds0_nl = 0;
    }
    return wadd(t, 1);
}

// Token t of the main pass (prev: the token before it, or DS_NONE); returns the next.
@total fn ds0_tok(t: u64, prev: u64) -> u64 {
    let k = ds0_k(t);
    let line = ds0_ln(t);
    if ds0_q != 0 && t == wsub(ds0_q, 1) {
        ds0_drop(t);
        if ds0_qname == 0 {
            if ds0_qpar {
                ds0_lit(11);
            }
            ds0_qret();
        }
        return wadd(t, 1);
    }
    if ds0_qsemi != 0 && t == wsub(ds0_qsemi, 1) {
        if ds0_qname == 0 {
            ds0_drop(t);
        } else {
            ds0_take(t);
            ds0_lit(17);
            ds0_lit(7);
            ds0_flat(wsub(ds0_qname, 1), ds0_qname);
            ds0_qret();
        }
        ds0_q = 0;
        ds0_qsemi = 0;
        return wadd(t, 1);
    }
    if ds0_ccop != 0 && t == wsub(ds0_ccop, 1) {
        // P op= E: P = P op E
        ds0_gap(t);
        ds0_lit(18);
        ds0_lit(17);
        ds0_flat(ds0_cst, t);
        ds0_lit(17);
        ds0_copy(ds0_s(t), wsub(ds0_e(t), 1));
        ds0_pe = ds0_e(t);
        if ds0_cpar != 0 {
            ds0_lit(17);
            ds0_lit(10);
            ds0_eat = 1;
        }
        ds0_ccop = 0;
        return wadd(t, 1);
    }
    if ds0_cpar != 0 && t == wsub(ds0_cpar, 1) {
        ds0_gap(t);
        ds0_lit(11);
        ds0_cpar = 0;
        ds0_take(t);
        return wadd(t, 1);
    }
    if ds0_rb != 0 && t == wsub(ds0_rb, 1) {
        ds0_gap(t);
        if ds0_rbsemi {
            ds0_lit(13);
        }
        ds0_pe = ds0_e(t);
        ds0_rb = 0;
        ds0_chg = 1;
        return wadd(t, 1);
    }
    if ds0_bang != 0 && t == wsub(ds0_bang, 1) {
        ds0_gap(t);
        ds0_lit(14);
        ds0_pe = ds0_e(t);
        ds0_bang = 0;
        return wadd(t, 1);
    }
    if k == DS_FS {
        ds0_take(t);
        ds0_mutck = 0;
        ds0_infn = 0;
        ds0_dep = 0;
        ds0_nl = 0;
        ds0_nlet = 0;
        return wadd(t, 1);
    }
    let st = ds0_infn && ds0_dep > 0 && prev != DS_NONE && (ds0_p(prev, ';') || ds0_p(prev, '{') || ds0_p(prev, '}'));
    if k == DS_ID && st {
        let r = ds0_stmt(t);
        if r != 0 {
            return r;
        }
    }
    if k == DS_P {
        if ds0_p(t, '{') {
            ds0_take(t);
            ds0_dep = wadd(ds0_dep, 1);
            return wadd(t, 1);
        }
        if ds0_p(t, '}') {
            return ds0_close(t);
        }
        if ds0_p(t, '#') {
            return ds0_attr(t);
        }
        if ds0_p(t, '?') {
            ds0_fail(181, line, 3);
        }
        if ds0_p(t, '@') && ds0_k(wadd(t, 1)) == DS_ID && ds0_p(wadd(t, 2), '(') && ds0_mt(wadd(t, 2)) != 0 {
            ds0_ltend = wsub(ds0_mt(wadd(t, 2)), 1);
        }
        ds0_take(t);
        return wadd(t, 1);
    }
    if k == DS_LT {
        if t < ds0_ltend || (prev != DS_NONE && ds0_is(prev, DW_GEN)) {
            ds0_gap(t);
            ds0_text(t);
            ds0_pe = ds0_e(t);
            return wadd(t, 1);
        }
        ds0_fail(184, line, 6);
    }
    if k == DS_NUM {
        ds0_gap(t);
        let r = ds0_text(t);
        ds0_pe = ds0_e(t);
        return r;
    }
    if k == DS_ID {
        if ds0_dep == 0 && ds0_is(t, DW_FN) {
            ds0_fn(t);
        }
        if (ds0_is(t, DW_U64) || ds0_is(t, DW_U8)) && ds0_p2(wadd(t, 1), ':', ':') {
            ds0_gap(t);
            let r = ds0_text(t);
            ds0_pe = ds0_e(wsub(r, 1));
            return r;
        }
        if ds0_p(wadd(t, 1), '<') && ds0_k(wadd(t, 2)) == DS_LT && ds0_p(wadd(t, 3), '>') {
            return ds0_tyarg(t, prev);
        }
        if ds0_is(t, DW_MUT) && prev != DS_NONE && (ds0_p(prev, '(') || ds0_p(prev, ',')) && ds0_k(wadd(t, 1)) == DS_ID && ds0_p(wadd(t, 2), ':') {
            ds0_drop(t);
            ds0_eat = 1;
            return wadd(t, 1);
        }
        let q = ds0_nl;
        if ds0_is(t, DW_CONTINUE) && q > 0 && q <= DS_LOOPS && ds0_lk[q - 1] == 1 {
            ds0_gap(t);
            ds0_step(ds0_lv[q - 1]);
        }
    }
    ds0_take(t);
    return wadd(t, 1);
}

@total fn ds0_pass() -> u64 {
    ds0_no = 0;
    ds0_pe = 0;
    let t = 0;
    let prev = DS_NONE;
    let it = 0;
    while t < ds0_nt && it < MAX_TOK fuel MAX_TOK {
        it = it + 1;
        if ds0_k(t) == DS_EOF {
            ds0_gap(t);
            return 0;
        }
        let nx = ds0_tok(t, prev);
        if nx <= t {
            nx = t + 1;
        }
        prev = nx - 1;
        t = nx;
    }
    return 0;
}

// Rewrite ds0_c(0..len) into plain tl0 when it uses a sugar form.
@total fn ds0_run() -> u64 {
    ds0_any = 0;
    ds0_hasq = 0;
    ds0_full = 0;
    ds0_scan();
    if ds0_any == 0 || ds0_full {
        return 0;
    }
    ds0_init();
    ds0_match();
    ds0_pre();
    ds0_pass();
    if ds0_chg {
        let i = 0;
        while i < ds0_no fuel MAX_SRC {
            src[i] = ds0_out[i];
            i = i + 1;
        }
        len = ds0_no;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
