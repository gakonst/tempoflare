// JSON in tl0, shared by tl-exec (state tests) and tl-store (vectors,
// genesis). One strict RFC 8259 lexer (js_*) and a node tree over it (j_*).
// Build after rt.tl and exec/span.tl (it prints with put, reads through rt's
// src and reaches its buffers through span.tl's checked accessors).
//
// ---- lexer (js_*) ----
// Input: stdin into an mmap'd buffer of up to JS_CAP (256 MiB) bytes.
//
// Use: js_init() reads stdin to EOF and loads the first token. js_next()
// moves to the next token and sets js_tok (JS_*), js_t0 (first byte of the
// raw token, the opening quote for a string) and js_s..js_e (the raw bytes;
// for a string, inside the quotes). Value helpers (js_skip_value, js_want)
// take js_tok at a value's first token and leave it at the token after.
// Malformed input is rejected as soon as it is seen: js_fail prints
// "json: error at byte N" on stderr and exits 1. Strict means: no comments,
// no trailing commas, no NaN/Infinity, no leading zeros or '+', control
// bytes below 0x20 must be escaped, strings must be valid UTF-8 (no
// overlongs, no surrogates) and \u escapes may not leave lone surrogates.
//
// Checked: js_in and js_scratch are JS_CAP-byte mappings, read and written
// through span.tl's accessors with (base, JS_CAP); the input is shorter than
// JS_CAP (js_read_chunk), so every token offset is at most js_len < JS_CAP
// and a decoded string (no longer than its raw bytes) at most JS_SMAX. The
// guards that say so in the code never fire on any input.

// input bytes (mmap'd), and decoded-string scratch; 64 MiB in wasm's
// static memory (tl0c/parse.tl TL_WASM)
const JS_CAP = 268435456 - TL_WASM * (268435456 - 67108864);
const JS_STEPS = 268435457;
const JS_DEPTH = 512;
const JS_PMAX = 268435472;    // JS_CAP + 16: offsets a lookahead may form
const JS_SMAX = JS_CAP - 4;   // longest decoded string

enum JsTok {
    Eof,
    LBrace,
    RBrace,
    LBrack,
    RBrack,
    Colon,
    Comma,
    Str,
    Num,
    True,
    False,
    Null,
    Err,
}

@range(140737488355328) var js_in: u64;     // input bytes (mmap'd, JS_CAP)
@range(JS_CAP) var js_len: u64;
@range(JS_CAP) var js_pos: u64;
var js_tok: u64;
@range(JS_CAP) var js_t0: u64;
@range(JS_CAP) var js_s: u64;
@range(JS_CAP) var js_e: u64;
// 1 when the current string token holds a backslash escape.
var js_esc: u64;
// JS_CAP bytes of mmap'd memory for decoded strings (decoded <= raw length).
@range(140737488355328) var js_scratch: u64;
var js_msg: [u8; 64];

@total @pre(n <= 64) fn js_ewrite(n: u64) -> u64 {
    if n > 64 {
        return 0;
    }
    write(2, js_msg, 0, n);
    return 0;
}

// "json: error at byte p" on stderr, then exit 1.
fn js_fail_at(p: u64) -> ! {
    flush();
    js_msg[0] = 'j';
    js_msg[1] = 's';
    js_msg[2] = 'o';
    js_msg[3] = 'n';
    js_msg[4] = ':';
    js_msg[5] = ' ';
    js_msg[6] = 'e';
    js_msg[7] = 'r';
    js_msg[8] = 'r';
    js_msg[9] = 'o';
    js_msg[10] = 'r';
    js_msg[11] = ' ';
    js_msg[12] = 'a';
    js_msg[13] = 't';
    js_msg[14] = ' ';
    js_msg[15] = 'b';
    js_msg[16] = 'y';
    js_msg[17] = 't';
    js_msg[18] = 'e';
    js_msg[19] = ' ';
    // n = the decimal digits of p (at most 20), written last digit first.
    let n = 1;
    let t = p / 10;
    while n < 20 && t > 0 fuel 20 {
        t = t / 10;
        n = n + 1;
    }
    let v = p;
    let j = 0;
    while j < n fuel 20 {
        js_msg[19 + (n - j)] = '0' + v % 10;
        v = v / 10;
        j = j + 1;
    }
    js_msg[20 + n] = 10;
    js_ewrite(21 + n);
    return rt_fatal(1);
}

fn js_fail() -> ! {
    return js_fail_at(js_pos);
}

// One read(2) of stdin into rt.tl's src, appended to js_in; returns its
// length, 0 at EOF.
@trusted("raw read(2) into rt.tl's src, copied to js_in[js_len..js_len + r] with js_len + r < JS_CAP checked") fn js_read_chunk() -> u64 {
    let r = read(0, src, 0, MAX_SRC);
    if r == 0 {
        return 0;
    }
    if r > MAX_SRC {
        exit(2);
    }
    // r >= JS_CAP - js_len: full, the input may be longer than the buffer.
    let nl = js_len + r;
    if nl >= JS_CAP {
        exit(3);
    }
    let p = js_in + js_len;
    let i = 0;
    while i < r fuel MAX_SRC {
        store8(p + i, src[i]);
        i = i + 1;
    }
    js_len = nl;
    return r;
}

// All of stdin into js_in, through rt.tl's src as the read buffer.
fn js_read_all() -> u64 {
    if js_in == 0 {
        js_in = rt_mmap(JS_CAP);
    }
    js_len = 0;
    // Each chunk is at least a byte and js_len stays below JS_CAP.
    let k = 0;
    while k < JS_STEPS fuel JS_STEPS {
        if js_read_chunk() == 0 {
            break;
        }
        k = k + 1;
    }
    return 0;
}

@trusted("js_in is 0 or the JS_CAP-byte mapping js_read_all made (its only assignment); halts on 0") @span(return, JS_CAP) fn js_ib() -> u64 {
    if js_in == 0 { rt_fatal(2); return 0; }
    return js_in;
}

// The byte at i, or 256 past the end.
fn js_at(i: u64) -> u64 {
    if i < js_len {
        return span_ld8(js_ib(), JS_CAP, i);
    }
    return 256;
}

@total fn js_digit(c: u64) -> u64 {
    return c >= '0' && c <= '9';
}

// 0..15 for a hex digit, 16 otherwise.
@total fn js_hexval(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

// The 4 hex digits at i as a value, or 65536 if one is not a hex digit.
@pre(i <= JS_PMAX) fn js_hex4(i: u64) -> u64 {
    let a = js_hexval(js_at(i));
    let b = js_hexval(js_at(i + 1));
    let c = js_hexval(js_at(i + 2));
    let d = js_hexval(js_at(i + 3));
    if a == 16 || b == 16 || c == 16 || d == 16 {
        return 65536;
    }
    return a * 4096 + b * 256 + c * 16 + d;
}

fn js_cont(i: u64, lo: u64, hi: u64) -> u64 {
    let c = js_at(i);
    return c >= lo && c <= hi;
}

// Length of the well-formed UTF-8 sequence at i (lead byte >= 0x80), or 0.
@pre(i <= JS_PMAX) fn js_utf8_len(i: u64) -> u64 {
    let c = js_at(i);
    if c >= 194 && c <= 223 {
        if js_cont(i + 1, 128, 191) {
            return 2;
        }
        return 0;
    }
    if c >= 224 && c <= 239 {
        let lo = 128;
        let hi = 191;
        if c == 224 {
            lo = 160;
        }
        if c == 237 {
            hi = 159;
        }
        if js_cont(i + 1, lo, hi) && js_cont(i + 2, 128, 191) {
            return 3;
        }
        return 0;
    }
    if c >= 240 && c <= 244 {
        let lo = 128;
        let hi = 191;
        if c == 240 {
            lo = 144;
        }
        if c == 244 {
            hi = 143;
        }
        if js_cont(i + 1, lo, hi) && js_cont(i + 2, 128, 191) && js_cont(i + 3, 128, 191) {
            return 4;
        }
        return 0;
    }
    return 0;
}

fn js_lex_str() -> u64 {
    // js_pos is at the opening quote, inside the input.
    if js_pos >= js_len {
        js_fail();
    }
    let s = js_pos + 1;
    let i = s;
    js_esc = 0;
    // Each step moves i forward, and i < js_len < JS_CAP inside.
    let st = 0;
    while st < JS_STEPS fuel JS_STEPS {
        st = st + 1;
        if i >= js_len {
            js_fail_at(i);
        }
        let c = js_at(i);
        if c < 32 {
            js_fail_at(i);
        }
        if c == 34 {
            break;
        }
        if c == 92 {
            js_esc = 1;
            let e = js_at(i + 1);
            if e == 34 || e == 92 || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't' {
                i = i + 2;
            } else if e == 'u' {
                let u = js_hex4(i + 2);
                if u == 65536 || (u >= 56320 && u <= 57343) {
                    js_fail_at(i);
                }
                if u >= 55296 && u <= 56319 {
                    let w = js_hex4(i + 8);
                    if js_at(i + 6) != 92 || js_at(i + 7) != 'u' || w < 56320 || w > 57343 {
                        js_fail_at(i);
                    }
                    i = i + 12;
                } else {
                    i = i + 6;
                }
            } else {
                js_fail_at(i);
            }
        } else if c < 128 {
            i = i + 1;
        } else {
            let n = js_utf8_len(i);
            if n == 0 {
                js_fail_at(i);
            }
            i = i + n;
        }
    }
    if i >= js_len {
        js_fail_at(i);
    }
    js_s = s;
    js_e = i;
    js_pos = i + 1;
    js_tok = JsTok.Str;
    return 0;
}

fn js_lex_num() -> u64 {
    // js_at is 256 past the end, so i < js_len before each step changes
    // nothing.
    let i = js_pos;
    if i < js_len && js_at(i) == '-' {
        i = i + 1;
    }
    if i < js_len && js_at(i) == '0' {
        i = i + 1;
    } else if i < js_len && js_at(i) >= '1' && js_at(i) <= '9' {
        while i < js_len && js_digit(js_at(i)) fuel JS_STEPS {
            i = i + 1;
        }
    } else {
        js_fail_at(i);
    }
    if i < js_len && js_at(i) == '.' {
        i = i + 1;
        if !js_digit(js_at(i)) {
            js_fail_at(i);
        }
        while i < js_len && js_digit(js_at(i)) fuel JS_STEPS {
            i = i + 1;
        }
    }
    if i < js_len && (js_at(i) == 'e' || js_at(i) == 'E') {
        i = i + 1;
        if i < js_len && (js_at(i) == '+' || js_at(i) == '-') {
            i = i + 1;
        }
        if !js_digit(js_at(i)) {
            js_fail_at(i);
        }
        while i < js_len && js_digit(js_at(i)) fuel JS_STEPS {
            i = i + 1;
        }
    }
    // Every byte i moved past matched, so i <= js_len.
    if i > js_len {
        js_fail_at(i);
    }
    js_s = js_pos;
    js_e = i;
    js_pos = i;
    js_tok = JsTok.Num;
    return 0;
}

// The literal of n (4 or 5) bytes a b c d e at js_pos, as token t.
@pre(n <= 5) fn js_lex_lit(t: u64, n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    let p = js_pos;
    if js_at(p) != a || js_at(p + 1) != b || js_at(p + 2) != c || js_at(p + 3) != d {
        js_fail();
    }
    if n == 5 && js_at(p + 4) != e {
        js_fail();
    }
    // The n bytes matched, so they lie inside the input.
    let q = p + n;
    if q > js_len {
        js_fail();
    }
    js_s = p;
    js_e = q;
    js_pos = q;
    js_tok = t;
    return 0;
}

fn js_punct(t: u64) -> u64 {
    let p = js_pos;
    if p >= js_len {
        js_fail();
    }
    js_s = p;
    js_e = p + 1;
    js_pos = p + 1;
    js_tok = t;
    return 0;
}

fn js_next() -> u64 {
    let p = js_pos;
    while p < js_len fuel JS_STEPS {
        let w = span_ld8(js_ib(), JS_CAP, p);
        if w != 32 && w != 9 && w != 10 && w != 13 {
            break;
        }
        p = p + 1;
    }
    js_pos = p;
    js_t0 = p;
    if p >= js_len {
        js_s = p;
        js_e = p;
        js_tok = JsTok.Eof;
        return 0;
    }
    let c = span_ld8(js_ib(), JS_CAP, p);
    if c == '{' {
        return js_punct(JsTok.LBrace);
    }
    if c == '}' {
        return js_punct(JsTok.RBrace);
    }
    if c == '[' {
        return js_punct(JsTok.LBrack);
    }
    if c == ']' {
        return js_punct(JsTok.RBrack);
    }
    if c == ':' {
        return js_punct(JsTok.Colon);
    }
    if c == ',' {
        return js_punct(JsTok.Comma);
    }
    if c == 34 {
        return js_lex_str();
    }
    if c == '-' || js_digit(c) {
        return js_lex_num();
    }
    if c == 't' {
        return js_lex_lit(JsTok.True, 4, 't', 'r', 'u', 'e', 0);
    }
    if c == 'f' {
        return js_lex_lit(JsTok.False, 5, 'f', 'a', 'l', 's', 'e');
    }
    if c == 'n' {
        return js_lex_lit(JsTok.Null, 4, 'n', 'u', 'l', 'l', 0);
    }
    js_tok = JsTok.Err;
    js_fail();
    return 0;
}

// Reads stdin and loads the first token.
fn js_init() -> u64 {
    js_read_all();
    if js_scratch == 0 {
        js_scratch = rt_mmap(JS_CAP);
    }
    js_pos = 0;
    js_next();
    return 0;
}

@span(return, JS_CAP) fn js_sb() -> u64 {
    if js_scratch == 0 { rt_fatal(2); return 0; }
    return js_scratch;
}

// Re-lexes from byte p (a js_t0 saved earlier).
@pre(p <= JS_CAP) fn js_seek(p: u64) -> u64 {
    js_pos = p;
    js_next();
    return 0;
}

// Requires token t and moves past it.
fn js_want(t: u64) -> u64 {
    if js_tok != t {
        js_fail_at(js_t0);
    }
    js_next();
    return 0;
}

// cp as UTF-8 at js_scratch[o..]; returns its length.
@pre(o <= JS_SMAX) fn js_put_utf8(o: u64, cp: u64) -> u64 {
    if cp < 128 {
        span_st8(js_sb(), JS_CAP, o, cp);
        return 1;
    }
    if cp < 2048 {
        span_st8(js_sb(), JS_CAP, o, (192 | (cp >> 6)) & 255);
        span_st8(js_sb(), JS_CAP, o + 1, 128 | (cp & 63));
        return 2;
    }
    if cp < 65536 {
        span_st8(js_sb(), JS_CAP, o, (224 | (cp >> 12)) & 255);
        span_st8(js_sb(), JS_CAP, o + 1, 128 | ((cp >> 6) & 63));
        span_st8(js_sb(), JS_CAP, o + 2, 128 | (cp & 63));
        return 3;
    }
    span_st8(js_sb(), JS_CAP, o, (240 | (cp >> 18)) & 255);
    span_st8(js_sb(), JS_CAP, o + 1, 128 | ((cp >> 12) & 63));
    span_st8(js_sb(), JS_CAP, o + 2, 128 | ((cp >> 6) & 63));
    span_st8(js_sb(), JS_CAP, o + 3, 128 | (cp & 63));
    return 4;
}

// Decodes the current string token (already validated by js_lex_str) into
// js_scratch; returns the decoded length in bytes.
fn js_str_decode() -> u64 {
    let i = js_s;
    let n = 0;
    // Each step moves i forward; n <= i - js_s, so n stays below JS_SMAX.
    let st = 0;
    while st < JS_STEPS && i < js_e fuel JS_STEPS {
        st = st + 1;
        if n > JS_SMAX {
            js_fail_at(i);
        }
        let c = js_at(i) & 255;
        if c != 92 {
            span_st8(js_sb(), JS_CAP, n, c);
            n = n + 1;
            i = i + 1;
        } else {
            let e = js_at(i + 1) & 255;
            if e == 'u' {
                let cp = js_hex4(i + 2);
                i = i + 6;
                if cp >= 55296 && cp <= 56319 {
                    let lo = js_hex4(i + 2);
                    i = i + 6;
                    if lo < 56320 {
                        js_fail_at(i);
                    }
                    cp = 65536 + ((cp - 55296) << 10) + (lo - 56320);
                }
                n = n + js_put_utf8(n, cp);
            } else {
                let b = e;
                if e == 'b' {
                    b = 8;
                } else if e == 'f' {
                    b = 12;
                } else if e == 'n' {
                    b = 10;
                } else if e == 'r' {
                    b = 13;
                } else if e == 't' {
                    b = 9;
                }
                span_st8(js_sb(), JS_CAP, n, b & 255);
                n = n + 1;
                i = i + 2;
            }
        }
    }
    return n;
}

// Decodes the current string into js_scratch; returns its length.
fn js_str() -> u64 {
    let n = js_str_decode();
    if n > JS_SMAX {
        js_fail();
    }
    return n;
}

// 1 if the current string token decodes to the n (<= 8) bytes packed
// little-endian in w.
@pre(n <= 8) fn js_str_is(n: u64, w: u64) -> u64 {
    if js_tok != JsTok.Str {
        return 0;
    }
    if js_esc == 0 && js_e != js_s + n {
        return 0;
    }
    let m = js_str();
    if m != n {
        return 0;
    }
    let k = 0;
    while k < n fuel 8 {
        if span_ld8(js_sb(), JS_CAP, k) != (w >> (8 * k)) & 255 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Packs up to 8 ASCII bytes little-endian, for js_str_is.
@total fn js_w(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 {
    return a | (b << 8) | (c << 16) | (d << 24) | (e << 32) | (f << 40) | (g << 48) | (h << 56);
}

// The frames js_skip_value has open: JsTok.LBrack or JsTok.LBrace, one per level.
var js_fk: [u8; 520];

// Skips the whole value starting at the current token: the walk of the
// old recursive skip with its open containers in js_fk, so a value more
// than JS_DEPTH deep fails at the same token.
fn js_skip_value() -> u64 {
    // d = containers open around the value at js_tok.
    let d = 0;
    let st = 0;
    while st < JS_STEPS fuel JS_STEPS {
        st = st + 1;
        if d > JS_DEPTH {
            js_fail_at(js_t0);
        }
        let t = js_tok;
        let done = 0;
        if t == JsTok.Str || t == JsTok.Num || t == JsTok.True || t == JsTok.False || t == JsTok.Null {
            js_next();
            done = 1;
        } else if t == JsTok.LBrack {
            js_next();
            if js_tok == JsTok.RBrack {
                js_next();
                done = 1;
            } else {
                js_fk[d] = JsTok.LBrack;
                d = d + 1;
            }
        } else if t == JsTok.LBrace {
            js_next();
            if js_tok == JsTok.RBrace {
                js_next();
                done = 1;
            } else {
                js_fk[d] = JsTok.LBrace;
                d = d + 1;
                js_want(JsTok.Str);
                js_want(JsTok.Colon);
            }
        } else {
            js_fail_at(js_t0);
        }
        // A value ended: a comma starts the next one in its container, else
        // the container closes and has ended too.
        let k = 0;
        while done == 1 && k < 600 fuel 600 {
            k = k + 1;
            if d == 0 {
                return 0;
            }
            if d > 513 {
                js_fail_at(js_t0);
            }
            let pk = js_fk[d - 1];
            if js_tok == JsTok.Comma {
                js_next();
                if pk == JsTok.LBrace {
                    js_want(JsTok.Str);
                    js_want(JsTok.Colon);
                }
                done = 0;
            } else {
                if pk == JsTok.LBrace {
                    js_want(JsTok.RBrace);
                } else {
                    js_want(JsTok.RBrack);
                }
                d = d - 1;
            }
        }
    }
    return 0;
}

// Requires the end of input after the top-level value.
fn js_end() -> u64 {
    return js_want(JsTok.Eof);
}

// Prints the raw bytes s..e of the input.
@pre(e <= JS_CAP) fn js_put_raw(s: u64, e: u64) -> u64 {
    let i = s;
    while i < e fuel JS_STEPS {
        put(span_ld8(js_ib(), JS_CAP, i));
        i = i + 1;
    }
    return 0;
}

@total fn js_put_hex(b: u64) -> u64 {
    let h = b >> 4;
    let l = b & 15;
    if h < 10 {
        put('0' + h);
    } else {
        put('a' + h - 10);
    }
    if l < 10 {
        put('0' + l);
    } else {
        put('a' + l - 10);
    }
    return 0;
}

// Converter helpers (used by store/drivers/*_vec.tl): print byte strings as
// lowercase hex, '-' for the empty string.

// A number below 2^512 as 64 big-endian bytes, for decimal input (RLPTests
// encode 2^256 itself).
const JS_NUMB = 64;
var js_num: [u8; JS_NUMB];

// js_num = the n decimal digits at js_scratch[o..]; fails on a non-digit or
// on a value of 2^256 or more.
@pre(o <= 2 && n <= JS_SMAX) fn js_dec(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < JS_NUMB fuel JS_NUMB {
        js_num[i] = 0;
        i = i + 1;
    }
    if n == 0 {
        js_fail_at(js_t0);
    }
    let k = 0;
    while k < n fuel JS_STEPS {
        let c = span_ld8(js_sb(), JS_CAP, o + k);
        if c < '0' || c > '9' {
            js_fail_at(js_t0);
        }
        // js_num = js_num * 10 + c, from the last byte up; a carry is at most 10.
        let carry = (c - '0') & 15;
        let q = 0;
        while q < JS_NUMB fuel JS_NUMB {
            let j = JS_NUMB - 1 - q;
            let v = js_num[j] * 10 + carry;
            js_num[j] = v & 255;
            carry = (v >> 8) & 15;
            q = q + 1;
        }
        if carry != 0 {
            js_fail_at(js_t0);
        }
        k = k + 1;
    }
    return 0;
}

// js_num with leading zero bytes dropped, or '-' for zero.
@total fn js_put_num() -> u64 {
    let i = 0;
    while i < JS_NUMB && js_num[i] == 0 fuel JS_NUMB {
        i = i + 1;
    }
    if i == JS_NUMB {
        put('-');
    }
    while i < JS_NUMB fuel JS_NUMB {
        js_put_hex(js_num[i]);
        i = i + 1;
    }
    return 0;
}

// The n bytes at addr as hex, '-' when n is 0.
@span(addr, n) @pre(n <= JS_CAP) fn js_put_bytes(addr: u64, n: u64) -> u64 {
    if n == 0 {
        put('-');
    }
    let k = 0;
    while k < n fuel JS_STEPS {
        js_put_hex(load8(addr + k));
        k = k + 1;
    }
    return 0;
}

// js_scratch[0..n] as hex, '-' when n is 0.
@pre(n <= JS_CAP) fn js_put_scratch(n: u64) -> u64 {
    if n == 0 {
        put('-');
    }
    let k = 0;
    while k < n fuel JS_STEPS {
        js_put_hex(span_ld8(js_sb(), JS_CAP, k));
        k = k + 1;
    }
    return 0;
}

// Checks that the n bytes at js_scratch[o..] are hex digits.
@pre(o <= 2 && n <= JS_SMAX) fn js_check_hex(o: u64, n: u64) -> u64 {
    let k = 0;
    while k < n fuel JS_STEPS {
        if js_hexval(span_ld8(js_sb(), JS_CAP, o + k)) == 16 {
            js_fail_at(js_t0);
        }
        k = k + 1;
    }
    return 0;
}

// Prints the n hex digits at js_scratch[o..] in lowercase; with pad > 0,
// left-padded with zeros to pad digits (failing if longer, after dropping
// leading zeros); with min = 1, leading zero bytes dropped. An odd count
// gets a leading 0. Prints '-' for an empty result.
@pre(o <= 2 && n <= JS_SMAX && pad <= JS_CAP) fn js_put_hexdigits(o: u64, n: u64, pad: u64, min: u64) -> u64 {
    js_check_hex(o, n);
    // The digits left are k..n, m = n - k of them.
    let k = 0;
    let m = n;
    if pad > 0 || min == 1 {
        while k < n && m > 0 && span_ld8(js_sb(), JS_CAP, o + k) == '0' fuel JS_STEPS {
            k = k + 1;
            m = m - 1;
        }
    }
    if pad > 0 {
        if m > pad {
            js_fail_at(js_t0);
        }
        let z = pad - m;
        let q = 0;
        while q < z fuel JS_STEPS {
            put('0');
            q = q + 1;
        }
    } else if m == 0 {
        put('-');
        return 0;
    } else if m % 2 == 1 {
        put('0');
    }
    let j = k;
    while j < n fuel JS_STEPS {
        let h = js_hexval(span_ld8(js_sb(), JS_CAP, o + j));
        if h < 10 {
            put('0' + h);
        } else {
            put('a' + h - 10);
        }
        j = j + 1;
    }
    return 0;
}

// 1 if the decoded string at js_scratch (length n) starts with 0x or 0X.
fn js_has_0x(n: u64) -> u64 {
    return n >= 2 && span_ld8(js_sb(), JS_CAP, 0) == '0' && (span_ld8(js_sb(), JS_CAP, 1) == 'x' || span_ld8(js_sb(), JS_CAP, 1) == 'X');
}

// The current string token as bytes in hex: a 0x-prefixed string is hex
// (odd length left-padded), any other string is its own bytes.
fn js_put_data() -> u64 {
    if js_tok != JsTok.Str {
        js_fail_at(js_t0);
    }
    let n = js_str();
    if n >= 2 && js_has_0x(n) {
        return js_put_hexdigits(2, n - 2, 0, 0);
    }
    return js_put_scratch(n);
}

// The current string token as hex digits (0x optional), left-padded to pad
// digits (pad > 0) or minimal (pad = 0).
@pre(pad <= JS_CAP) fn js_put_hexfield(pad: u64) -> u64 {
    if js_tok != JsTok.Str {
        js_fail_at(js_t0);
    }
    let n = js_str();
    if n >= 2 && js_has_0x(n) {
        return js_put_hexdigits(2, n - 2, pad, 1);
    }
    return js_put_hexdigits(0, n, pad, 1);
}

// Copies the raw bytes of the current token into js_scratch; returns n.
fn js_raw_to_scratch() -> u64 {
    let s = js_s;
    let e = js_e;
    if s > e {
        js_fail();
    }
    let n = e - s;
    let k = 0;
    while k < n fuel JS_STEPS {
        span_st8(js_sb(), JS_CAP, k, js_at(s + k) & 255);
        k = k + 1;
    }
    return n;
}

// A quantity (a JSON integer, a "0x" hex string or a decimal string; skip
// leading chars with off, e.g. 1 for RLPTests' "#123") as minimal
// big-endian hex, '-' for zero.
@pre(off <= 2) fn js_put_quantity(off: u64) -> u64 {
    if js_tok == JsTok.Num {
        let n = js_raw_to_scratch();
        if n > JS_SMAX {
            js_fail();
        }
        js_dec(0, n);
        return js_put_num();
    }
    if js_tok != JsTok.Str {
        js_fail_at(js_t0);
    }
    let n = js_str();
    if n < off {
        js_fail_at(js_t0);
    }
    if n >= 2 && js_has_0x(n) {
        return js_put_hexdigits(2, n - 2, 0, 1);
    }
    js_dec(off, n - off);
    return js_put_num();
}

// The current string token as hex digits (0x optional) kept whole: no
// leading bytes dropped, an odd count left-padded, '-' when empty.
fn js_put_hexstr() -> u64 {
    if js_tok != JsTok.Str {
        js_fail_at(js_t0);
    }
    let n = js_str();
    if n >= 2 && js_has_0x(n) {
        return js_put_hexdigits(2, n - 2, 0, 0);
    }
    return js_put_hexdigits(0, n, 0, 0);
}

// The current string token decoded, as text.
fn js_put_text() -> u64 {
    let n = js_str();
    let k = 0;
    while k < n fuel JS_STEPS {
        put(span_ld8(js_sb(), JS_CAP, k));
        k = k + 1;
    }
    return 0;
}

const JS_NONE = 18446744073709551615;

// ---- tree (j_*) ----
// j_read_stdin() reads all of stdin (js_read_all), j_parse() lexes it with
// js_next (strict: malformed input is a js_fail, "json: error at byte N",
// exit 1) into a node table and returns the root node. Node 0 is "none", so a
// lookup that finds nothing returns 0. Every node is 4 words in the arena:
//   kind (J_x), a, b, c
//   JNode.Obj: a = pair count, b = children (2 words per pair: key node, value node)
//   JNode.Arr: a = element count, b = children (1 word per element)
//   JNode.Str: a, b = input offsets of the bytes between the quotes (escapes are
//          kept as written: the test files hold none in the fields we read),
//          c = 0 (j_hex_bytes caches in its private table j_hexc)
//   JNode.Num: a, b = input offsets of the number's text
//   JNode.True, JNode.False, JNode.Null: no payload
// Keys are matched against byte buffers: j_get_buf(obj, buf, n), or a
// registered name: j_name_add(buf, n) -> k once, then j_get(obj, k).
// Table overflow prints "error json <what> at <offset>" and exits 2; a
// non-hex string where hex is wanted prints "error hex ..." and exits 2.

enum JNode {
    Obj = 1,
    Arr,
    Str,
    Num,
    True,
    False,
    Null,
}

const J_STEPS = 268435456;       // fuel for loops over the input
// nodes and child ids pending in open containers: 4M each in wasm
const J_NODE_CAP = 16777216 - TL_WASM * (16777216 - 4194304);
const J_STACK_CAP = 16777216 - TL_WASM * (16777216 - 4194304);
const J_STK_BYTES = J_STACK_CAP * 8;
const J_DEPTH = 512;
const J_NAMES = 256;

@range(140737488355328) var j_in: u64;      // input bytes (js_in once read)
@range(JS_CAP) var j_n: u64;       // input length
@range(140737488355328) var j_nodes: u64;   // node table (address)
@capacity(J_NODE_CAP, fatal) var j_count: u64;
@range(140737488355328) var j_stk: u64;     // pending child ids (address)
@range(140737488355328) var j_kids: u64;    // containers' child id arrays (address)
@range(140737488355328) var j_hexc: u64;    // j_hex_bytes cache: (buffer, length) per node id
var j_kpos: u64;                            // bytes of j_kids used (j_pop_to keeps it at most J_STK_BYTES)
@capacity(J_STACK_CAP, fatal) var j_sp: u64;
var j_kaddr: [u64; J_NAMES];
var j_klen: [u64; J_NAMES];
@capacity(J_NAMES, fatal) var j_nk: u64;
var j_msgs: [u8; 256] = "unexpected end|unexpected byte|bad string|bad number|bad literal|too deep|too many nodes|input too large|read failed|trailing bytes|not hex|too long|not a node";

const JE_EOF = 0;
const JE_BYTE = 1;
const JE_STRING = 2;
const JE_NUMBER = 3;
const JE_LITERAL = 4;
const JE_DEEP = 5;
const JE_NODES = 6;
const JE_LARGE = 7;
const JE_READ = 8;
const JE_TRAILING = 9;
const JE_HEX = 10;
const JE_LONG = 11;
const JE_NODE = 12;

// The k-th '|'-separated message of j_msgs.
fn j_put_msg(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 256 fuel 300 {
        let c = j_msgs[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            // At most 12 separators.
            if n < 256 {
                n = n + 1;
            }
        } else if n == k {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

fn j_fail(what: u64, at: u64) -> ! {
    put('e'); put('r'); put('r'); put('o'); put('r'); put(' ');
    if what == JE_HEX || what == JE_LONG {
        put('h'); put('e'); put('x');
    } else {
        put('j'); put('s'); put('o'); put('n');
    }
    put(' ');
    j_put_msg(what);
    put(' '); put('a'); put('t'); put(' ');
    put_num(at);
    put('\n');
    flush();
    return rt_fatal(2);
}


fn j_init() -> u64 {
    j_nodes = rt_mmap(J_NODE_CAP * 32);
    j_stk = rt_mmap(J_STACK_CAP * 8);
    j_kids = rt_mmap(J_STK_BYTES);
    j_hexc = rt_mmap(J_NODE_CAP * 16);
    j_kpos = 0;
    j_count = 1;
    j_sp = 0;
    j_nk = 0;
    return 0;
}

@span(return, J_STK_BYTES) fn j_sk() -> u64 {
    if j_stk == 0 { rt_fatal(2); return 0; }
    return j_stk;
}

// Every container's child ids, at the byte offset its record's field 2
// holds: a node is the child of at most one container, so all of them fit
// in J_NODE_CAP words.
@span(return, J_STK_BYTES) fn j_kd() -> u64 {
    if j_kids == 0 { rt_fatal(2); return 0; }
    return j_kids;
}

@trusted("j_in is 0 or js_in (j_read_stdin, its only assignment), the JS_CAP-byte input mapping; halts on 0") @span(return, JS_CAP) fn j_ib() -> u64 {
    if j_in == 0 { rt_fatal(2); return 0; }
    return j_in;
}

// Node n's 32-byte record (fails on 0 and on ids not yet made).
@trusted("j_nodes is the J_NODE_CAP * 32-byte mapping j_init made, and 0 < n < j_count <= J_NODE_CAP (j_count is 0 before j_init, so the check halts then)") @span(return, 32) fn j_node(n: u64) -> u64 {
    if n == 0 || n >= j_count {
        j_fail(JE_NODE, n);
        return rt_fatal(2);
    }
    return j_nodes + n * 32;
}

// All of stdin, read by the lexer (js_read_all).
fn j_read_stdin() -> u64 {
    js_read_all();
    j_in = js_in;
    j_n = js_len;
    return 0;
}

// Node id's hex cache entry (j_hexc, private to this file) back to empty.
fn j_hexc_clr(id: u64) -> u64 {
    if j_hexc == 0 || id >= J_NODE_CAP { rt_fatal(2); return 0; }
    store64(j_hexc + id * 16, 0);
    store64(j_hexc + id * 16 + 8, 0);
    return 0;
}

fn j_new(kind: u64, a: u64, b: u64) -> u64 {
    if j_count == J_NODE_CAP {
        j_fail(JE_NODES, js_pos);
        return 0;
    }
    let id = j_count;
    j_count = j_count + 1;
    let p = j_node(id);
    span_st64(p, 4, 0, kind);
    span_st64(p, 4, 1, a);
    span_st64(p, 4, 2, b);
    span_st64(p, 4, 3, 0);
    j_hexc_clr(id);
    return id;
}

fn j_push(id: u64) -> u64 {
    if j_sp == J_STACK_CAP {
        j_fail(JE_NODES, js_pos);
    }
    span_st64(j_sk(), J_STACK_CAP, j_sp, id);
    j_sp = j_sp + 1;
    return 0;
}

// Pops the ids pushed since base into a fresh arena array.
fn j_pop_to(base: u64) -> u64 {
    if base > j_sp {
        j_fail(JE_NODES, js_pos);
        return 0;
    }
    let n = j_sp - base;
    let at = j_kpos;
    if n > J_STACK_CAP || at > J_STK_BYTES || 8 * n > J_STK_BYTES - at {
        j_fail(JE_NODES, js_pos);
        return rt_fatal(2);
    }
    if at % 8 != 0 { return rt_fatal(2); }
    let w0 = at / 8;
    let i = 0;
    while i < n fuel J_STACK_CAP {
        let q = base + i;
        if q >= J_STACK_CAP { return rt_fatal(2); }
        let w = w0 + i;
        if w >= J_STK_BYTES / 8 { return rt_fatal(2); }
        span_st64(j_kd(), J_STK_BYTES / 8, w, span_ld64(j_sk(), J_STACK_CAP, q));
        i = i + 1;
    }
    j_kpos = at + 8 * n;
    j_sp = base;
    return at;
}

// The containers j_value has open: kind (JNode.Obj or JNode.Arr) and the j_sp of
// their first child, one per level.
const J_FRAMES = 513;
var j_fk: [u8; J_FRAMES];
var j_fb: [u64; J_FRAMES];

// A container of kind closed: its children pushed since base, popped into
// its node.
fn j_close(kind: u64, base: u64) -> u64 {
    if base > j_sp {
        j_fail(JE_NODES, js_pos);
    }
    let n = j_sp - base;
    let arr = j_pop_to(base);
    if kind == JNode.Obj {
        n = n / 2;
    }
    return j_new(kind, n, arr);
}

// An object member's key and colon, pushed as a JNode.Str node.
fn j_key_start() -> u64 {
    if js_tok != JsTok.Str {
        js_fail_at(js_t0);
    }
    j_push(j_new(JNode.Str, js_s, js_e));
    js_next();
    js_want(JsTok.Colon);
    return 0;
}

// The value at the lexer's current token (js_tok); leaves the lexer at the
// token after it. Strings keep their raw bytes (escapes as written). The
// walk of the old recursive reader with its open containers in j_fk/j_fb:
// nodes are made in the same order, and a value deeper than J_DEPTH fails
// at the same token.
fn j_value() -> u64 {
    // d = containers open around the value at js_tok.
    let d = 0;
    let st = 0;
    while st < J_STEPS fuel J_STEPS {
        st = st + 1;
        if d > J_DEPTH {
            j_fail(JE_DEEP, js_t0);
        }
        let t = js_tok;
        let id = 0;
        if t == JsTok.Str {
            id = j_new(JNode.Str, js_s, js_e);
        } else if t == JsTok.Num {
            id = j_new(JNode.Num, js_s, js_e);
        } else if t == JsTok.True {
            id = j_new(JNode.True, 0, 0);
        } else if t == JsTok.False {
            id = j_new(JNode.False, 0, 0);
        } else if t == JsTok.Null {
            id = j_new(JNode.Null, 0, 0);
        }
        if id != 0 {
            js_next();
        } else {
            if t != JsTok.LBrace && t != JsTok.LBrack {
                js_fail_at(js_t0);
            }
            let kind = JNode.Obj;
            let close = JsTok.RBrace;
            if t == JsTok.LBrack {
                kind = JNode.Arr;
                close = JsTok.RBrack;
            }
            js_next();
            let base = j_sp;
            if js_tok == close {
                js_next();
                id = j_close(kind, base);
            } else {
                j_fk[d] = kind & 255;
                j_fb[d] = base;
                d = d + 1;
                if kind == JNode.Obj {
                    j_key_start();
                }
            }
        }
        // Value id ended: it is the root, or a child of the innermost open
        // container, after which a comma starts the next child, else the
        // container closes and has ended too.
        let k = 0;
        while id != 0 && k < 600 fuel 600 {
            k = k + 1;
            if d == 0 {
                return id;
            }
            if d > J_FRAMES {
                j_fail(JE_DEEP, js_t0);
            }
            j_push(id);
            let pk = j_fk[d - 1];
            if js_tok == JsTok.Comma {
                js_next();
                if pk == JNode.Obj {
                    j_key_start();
                }
                id = 0;
            } else {
                if pk == JNode.Obj {
                    js_want(JsTok.RBrace);
                } else {
                    js_want(JsTok.RBrack);
                }
                d = d - 1;
                id = j_close(pk, j_fb[d]);
            }
        }
    }
    return 0;
}

// Parses all of the input (j_read_stdin first); returns the root node.
fn j_parse() -> u64 {
    if js_scratch == 0 {
        js_scratch = rt_mmap(JS_CAP);
    }
    js_pos = 0;
    js_next();
    let root = j_value();
    js_end();
    return root;
}

// The address of node n's 4 words; halts through j_fail on an id outside
// the table.

fn j_kind(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return span_ld64(j_node(n), 4, 0);
}

// Elements of an array, pairs of an object, bytes of a string; else 0.
// (A string lies inside the input and a container's children on the
// stack, so the guards never fire.)
fn j_len(n: u64) -> u64 {
    let k = j_kind(n);
    if k == JNode.Obj || k == JNode.Arr {
        let c = span_ld64(j_node(n), 4, 1);
        if c > J_STACK_CAP {
            j_fail(JE_NODE, n);
        }
        return c;
    }
    if k == JNode.Str {
        let p = j_node(n);
        let s = span_ld64(p, 4, 1);
        let e = span_ld64(p, 4, 2);
        if s > e || e > JS_CAP {
            j_fail(JE_NODE, n);
        }
        return e - s;
    }
    return 0;
}

// Child id i of container node id: field 2 of its record is the byte
// offset of its ids in j_kids (j_pop_to). Halts unless id is an array or
// object and i is below its child count (field 1, doubled for an object's
// key and value), and past the mapping, so a forged field 2 reads only j_kids.
fn j_kid(id: u64, i: u64) -> u64 {
    let k = j_kind(id);
    let c = span_ld64(j_node(id), 4, 1);
    if (k != JNode.Arr && k != JNode.Obj) || c > J_STACK_CAP {
        return rt_fatal(2);
    }
    let w = c;
    if k == JNode.Obj {
        w = 2 * c;
    }
    if i >= w {
        return rt_fatal(2);
    }
    let at = span_ld64(j_node(id), 4, 2);
    if at > J_STK_BYTES || i >= J_STACK_CAP {
        return rt_fatal(2);
    }
    let o = at + 8 * i;
    if o > J_STK_BYTES - 8 {
        return rt_fatal(2);
    }
    return load64(j_kd() + o);
}

// Bytes off.. of string or number node n's input bytes, l of them.
@trusted("a string or number node's bytes lie in the JS_CAP-byte input from j_start(n); halts unless off + l fits below JS_CAP") @span(return, l) fn j_sptr(n: u64, off: u64, l: u64) -> u64 {
    let s = j_start(n);
    if off > JS_CAP || l > JS_CAP - off || s > JS_CAP - off - l { return rt_fatal(2); }
    return j_ib() + s + off;
}

fn j_at(arr: u64, i: u64) -> u64 {
    if j_kind(arr) != JNode.Arr {
        return 0;
    }
    let p = j_node(arr);
    let m = span_ld64(p, 4, 1);
    if i >= m {
        return 0;
    }
    return j_kid(arr, i);
}

// Word q of object obj's children (2 per pair: key, value), 0 past them.
fn j_pair(obj: u64, i: u64, f: u64) -> u64 {
    if j_kind(obj) != JNode.Obj {
        return 0;
    }
    let p = j_node(obj);
    let m = span_ld64(p, 4, 1);
    if i >= m || m > J_STACK_CAP || f > 1 {
        return 0;
    }
    let w = m * 2;
    let q = i * 2 + f;
    if q >= w {
        return 0;
    }
    return j_kid(obj, q);
}

fn j_key(obj: u64, i: u64) -> u64 {
    return j_pair(obj, i, 0);
}

fn j_val(obj: u64, i: u64) -> u64 {
    return j_pair(obj, i, 1);
}

// Input offset of a string's (or number's) first byte (inside the input).
fn j_start(n: u64) -> u64 {
    let s = span_ld64(j_node(n), 4, 1);
    if s > JS_CAP {
        j_fail(JE_NODE, n);
    }
    return s;
}

// 1 when string node s holds exactly buf[0..n].
@span(buf, n) fn j_str_eq(s: u64, buf: u64, n: u64) -> u64 {
    if j_kind(s) != JNode.Str {
        return 0;
    }
    let l = j_len(s);
    if l != n {
        return 0;
    }
    let p = j_sptr(s, 0, l);
    let i = 0;
    while i < l && i < n fuel J_STEPS {
        if span_ld8(p, l, i) != span_ld8(buf, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total @span(buf, n) fn j_get_buf(obj: u64, buf: u64, n: u64) -> u64 {
    if j_kind(obj) != JNode.Obj {
        return 0;
    }
    let m = j_len(obj);
    if m > J_STEPS {
        return 0;
    }
    let i = 0;
    while i < m fuel J_STEPS {
        if j_str_eq(j_key(obj, i), buf, n) {
            return j_val(obj, i);
        }
        i = i + 1;
    }
    return 0;
}

// Registers buf[0..n] as a key name; returns its id for j_get.
@span(buf, n) fn j_name_add(buf: u64, n: u64) -> u64 {
    if j_nk == J_NAMES {
        j_fail(JE_NODES, j_nk);
    }
    let k = j_nk;
    j_kaddr[k] = buf;
    j_klen[k] = n;
    j_nk = j_nk + 1;
    return k;
}

// Registered name k's bytes (l = j_klen[k]).
@trusted("j_name_add stores only buffers its @span proves to map n bytes; k < J_NAMES and l == j_klen[k] checked") @span(return, l) fn j_kbuf(k: u64, l: u64) -> u64 {
    if k >= J_NAMES || l != j_klen[k] { return rt_fatal(2); }
    return j_kaddr[k];
}

@total fn j_get(obj: u64, k: u64) -> u64 {
    if k >= J_NAMES {
        return 0;
    }
    let l = j_klen[k];
    return j_get_buf(obj, j_kbuf(k, l), l);
}

// Decimal value of a non-negative integer number node (at most 32 digits,
// failing on a value of 2^64 or more).
fn j_num(n: u64) -> u64 {
    if j_kind(n) != JNode.Num {
        j_fail(JE_NUMBER, n);
    }
    let p = j_node(n);
    let i = span_ld64(p, 4, 1);
    let e = span_ld64(p, 4, 2);
    if e > JS_CAP {
        j_fail(JE_NODE, n);
    }
    let v = 0;
    let k = 0;
    while k < 32 && i < e fuel 32 {
        let c = span_ld8(j_ib(), JS_CAP, i);
        if c < '0' || c > '9' {
            j_fail(JE_NUMBER, i);
        }
        if v > 1844674407370955161 {
            j_fail(JE_NUMBER, i);
        }
        let w = v * 10;
        let t = wadd(w, c - '0');
        if t < w {
            j_fail(JE_NUMBER, i);
        }
        v = t;
        i = i + 1;
        k = k + 1;
    }
    if i < e {
        j_fail(JE_NUMBER, i);
    }
    return v;
}

// Number of hex digits of a "0x.." string node (fails on anything else).
fn j_hex_digits(n: u64) -> u64 {
    if j_kind(n) != JNode.Str {
        j_fail(JE_HEX, n);
    }
    let l = j_len(n);
    let s = j_start(n);
    let p = j_sptr(n, 0, l);
    if l < 2 || span_ld8(p, l, 0) != '0' || (span_ld8(p, l, 1) != 'x' && span_ld8(p, l, 1) != 'X') {
        j_fail(JE_HEX, s);
    }
    let i = 2;
    while i < l fuel J_STEPS {
        if js_hexval(span_ld8(p, l, i)) == 16 {
            j_fail(JE_HEX, s + i);
        }
        i = i + 1;
    }
    return l - 2;
}

// The "0x.." string node as a WORD at w (at most 64 digits, any count).
@trusted("raw stores of a 32-byte word cell from at most 64 hex digits") fn j_hex_word(n: u64, w: u64) -> u64 {
    let d = j_hex_digits(n);
    if d > 64 {
        j_fail(JE_LONG, j_start(n));
    }
    store64(w, 0);
    store64(w + 8, 0);
    store64(w + 16, 0);
    store64(w + 24, 0);
    let p = j_in + j_start(n) + 2;
    let k = 0;
    while k < d fuel 64 {
        // digit k from the right: limb k / 16, nibble k % 16.
        let v = js_hexval(load8(p + d - 1 - k));
        let a = w + (k / 16) * 8;
        store64(a, load64(a) | (v << ((k % 16) * 4)));
        k = k + 1;
    }
    return 0;
}

// The "0x.." node as a u64 (fails above 16 significant digits).
fn j_hex_u64(n: u64) -> u64 {
    let d = j_hex_digits(n);
    let s = j_start(n);
    let p = j_sptr(n, 2, d);
    let v = 0;
    let i = 0;
    while i < d fuel J_STEPS {
        if v >> 60 != 0 {
            j_fail(JE_LONG, s);
        }
        v = (v << 4) | js_hexval(span_ld8(p, d, i));
        i = i + 1;
    }
    return v;
}

// Byte length of a "0x.." node's bytes (an odd digit count gets a leading 0).
@total fn j_hex_len(n: u64) -> u64 {
    return wadd(j_hex_digits(n), 1) / 2;
}

// The "0x.." node's bytes in an arena buffer of j_hex_len(n) bytes, decoded
// once and cached in j_hexc (only this function fills an entry; j_new
// clears it), its length checked on every cached return.
@trusted("decodes into an arena buffer of j_hex_len bytes; the cache j_hexc (J_NODE_CAP * 16 bytes, private) holds (buffer, length) per node id < J_NODE_CAP, filled only here, and a cached buffer is returned only when its length equals j_hex_len(n); raw loads of the node's digits") fn j_hex_bytes(n: u64) -> u64 {
    let d = j_hex_digits(n);
    let m = (d + 1) / 2;
    if j_hexc == 0 || n >= J_NODE_CAP { rt_fatal(2); return 0; }
    let e = j_hexc + n * 16;
    let c = load64(e);
    if c != 0 {
        if load64(e + 8) != m { rt_fatal(99); return 0; }
        return c;
    }
    let buf = arena_alloc(m + 8);
    let s = j_in + j_start(n) + 2;
    let i = 0;
    let o = 0;
    if d % 2 == 1 {
        store8(buf, js_hexval(load8(s)));
        i = 1;
        o = 1;
    }
    while i < d fuel J_STEPS {
        store8(buf + o, js_hexval(load8(s + i)) * 16 + js_hexval(load8(s + i + 1)));
        i = i + 2;
        o = o + 1;
    }
    store64(e, buf);
    store64(e + 8, m);
    return buf;
}

// Prints string node s's bytes.
fn j_put_str(s: u64) -> u64 {
    let l = j_len(s);
    let p = j_sptr(s, 0, l);
    let i = 0;
    while i < l fuel J_STEPS {
        put(span_ld8(p, l, i));
        i = i + 1;
    }
    return 0;
}
@kinds("outside the node: compares its JE_ kinds as numbers");
