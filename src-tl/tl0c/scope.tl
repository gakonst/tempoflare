// tl0c file scopes: file-private items ("priv"), a token rewrite between
// the lexer and pass 1.
//
// A program is several files concatenated (scripts/build0.sh and
// scripts/test.sh put an ASCII file separator, byte 0x1c, after each
// file's text; the lexer records where each file's tokens start in
// fs_tok). An item may start with the contextual word priv:
//
//     priv fn helper(x: u64) -> u64 { ... }
//     priv var buf: [u8; 4096];
//     priv const N = 8;
//     priv struct Cell { a: u64, }
//
// and its name then means that item only inside its own file: every
// identifier token of the file that spells the name becomes a fresh
// symbol, unique to the file, so two concatenated libraries can both have
// a priv helper, and a public helper elsewhere stays public. Locals of the
// file that reuse the name are renamed with it (consistently, so nothing
// changes for them). Field names are left alone: a token after "." and a
// field's name in a struct body. Without separators the whole input is one
// file and priv changes nothing. priv main is an error (code 17).
//
// Pass 1 (decls) skips the priv word (scope_priv_at); nothing after it
// sees a difference.

const MAX_FILES = 65536;
const MAX_FILES1 = MAX_FILES + 1;

// Token index where file i + 1 starts (file 0 starts at token 0).
var fs_tok: [u64; MAX_FILES];
// SC_POOL4: guard bounds as named consts (check0 reads a const, not an expression, in a condition).
const SC_POOL4 = POOL_CAP - 4;

@capacity(MAX_FILES, fatal) var n_fs: u64;
// The symbol of "priv" + 1, or 0 when the source never spells it.
var priv_sym: u64;
// Per symbol: the file (+ 1) whose priv item it names, and its new symbol.
var sc_file: [u64; SYM_CAP];
var sc_new: [u64; SYM_CAP];
var priv_text: [u8; 8] = "priv";

// The lexer saw a file separator: the next token starts a file.
@total fn scope_file_break() -> u64 {
    if n_fs == MAX_FILES {
        fail_lim(3, 0);
    }
    fs_tok[n_fs] = t0_n_tok;
    n_fs = n_fs + 1;
    return 0;
}

// Whether token t is the item word const, struct, var or fn.
@total fn scope_item_kw(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[t] == TK_IDENT && tok_val[t] <= S_FN;
}

// Whether token t is a priv that starts an item (priv then an item word).
@total fn scope_priv_at(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return priv_sym != 0 && tok_kind[t] == TK_IDENT && tok_val[t] == priv_sym - 1 && scope_item_kw(t + 1);
}

@total fn scope_find_priv() -> u64 {
    let y = 0;
    while y < n_sym fuel SYM_CAP {
        if sym_len[y] == 4 {
            let b = sym_start[y];
            if b > SC_POOL4 {
                fail_at(1, 0);
            }
            let k = 0;
            while k < 4 && sym_pool[b + k] == priv_text[k] fuel 4 {
                k = k + 1;
            }
            if k == 4 {
                priv_sym = y + 1;
                return 0;
            }
        }
        y = y + 1;
    }
    return 0;
}

// A fresh symbol with no spelling (names are only reported by line).
@total fn scope_new_sym() -> u64 {
    if n_sym == SYM_CAP {
        fail_lim(1, 0);
    }
    sym_start[n_sym] = n_pool;
    sym_len[n_sym] = 0;
    n_sym = n_sym + 1;
    return n_sym - 1;
}

// File f is tokens s..e: give its priv names their own symbols.
fn scope_file(f: u64, s: u64, e: u64) -> u64 {
    // t0_scope passes a file index and a range of the tokens.
    if f > MAX_FILES || e > MAX_TOK {
        fail_at(1, 0);
    }
    // Collect the priv items' names: at brace depth 0, priv, an item word,
    // then the name.
    let depth = 0;
    let n = 0;
    let t = s;
    while t < e fuel MAX_TOK {
        if tok_kind[t] == TK_P {
            if tok_val[t] == P_LB {
                if depth >= MAX_TOK {
                    fail_at(1, 0);
                }
                depth = depth + 1;
            } else if tok_val[t] == P_RB && depth > 0 {
                depth = depth - 1;
            }
        } else if depth == 0 && scope_priv_at(t) && t + 2 < e && un_tk(t + 2) == TK_IDENT {
            let y = un_tv(t + 2);
            if y == S_MAIN {
                fail_at(17, tok_line[t]);
            }
            if y >= S_EXIT && y <= S_NW_LAST && un_tv(t + 1) == S_FN {
                fail_at(19, tok_line[t]);
            }
            // An identifier's value is a symbol.
            if y >= SYM_CAP {
                fail_at(1, 0);
            }
            if y > S_CONTINUE && sc_file[y] != f + 1 {
                sc_file[y] = f + 1;
                let ny = scope_new_sym();
                if ny >= SYM_CAP || n >= MAX_TOK {
                    fail_at(1, 0);
                }
                sc_new[y] = ny;
                sf_orig[ny] = y + 1;
                n = n + 1;
            }
        }
        t = t + 1;
    }
    if n == 0 {
        return 0;
    }
    // Rename them, except field names and attribute words: after "." or "@", and a name followed by
    // ":" right after "{" or "," inside a struct item's braces.
    let in_struct = 0;
    t = s;
    while t < e fuel MAX_TOK {
        let k = tok_kind[t];
        if k == TK_IDENT && tok_val[t] == S_STRUCT {
            in_struct = 1;
        } else if k == TK_P && tok_val[t] == P_RB && in_struct {
            in_struct = 0;
        } else if k == TK_IDENT {
            // An identifier's value is a symbol.
            let y = tok_val[t];
            if y >= SYM_CAP {
                fail_at(1, 0);
            }
            if sc_file[y] == f + 1 {
                let field = 0;
                if t > s && (un_tp(t - 1, P_DOT) || un_tp(t - 1, P_AT)) {
                    field = 1;
                }
                if in_struct && t > s && (un_tp(t - 1, P_LB) || un_tp(t - 1, P_COMMA)) && un_tp(t + 1, P_COLON) {
                    field = 1;
                }
                if field == 0 {
                    tok_val[t] = sc_new[y];
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// After t0_lex: rename every file's priv names.
fn t0_scope() -> u64 {
    scope_find_priv();
    if priv_sym == 0 {
        return 0;
    }
    let f = 0;
    let s = 0;
    while f <= n_fs fuel MAX_FILES1 {
        let e = t0_n_tok;
        if f < n_fs {
            e = fs_tok[f];
        }
        scope_file(f, s, e);
        s = e;
        f = f + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
