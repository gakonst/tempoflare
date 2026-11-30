// The tl-ledger lexer driver (built from rt.tl lex.tl lexer.tl): reads a .tl
// file on stdin and prints one line per token, "tag start end line". On a
// byte tl-ledger does not know it prints "error <line>" and exits 1.
// tests/selfhost.rs compares its output with tempolang::parse::lex.

fn main() -> u64 {
    read_all();
    if lex() != 0 {
        put('e');
        put('r');
        put('r');
        put('o');
        put('r');
        put(' ');
        put_num(lex_line);
        put('\n');
        flush();
        exit(1);
    }
    let k = 0;
    while k < n_tok fuel MAX_TOKS {
        put_num(tk_tag[k]);
        put(' ');
        put_num(tk_s[k]);
        put(' ');
        put_num(tk_e[k]);
        put(' ');
        put_num(tk_line[k]);
        put('\n');
        k = k + 1;
    }
    flush();
    return 0;
}
