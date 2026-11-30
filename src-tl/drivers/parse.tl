// The tl-ledger parser driver (built from rt.tl u256.tl lex.tl parse.tl
// drivers/parse.tl): prints the canonical AST dump of stdin.

fn main() -> u64 {
    init_words();
    read_all();
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    program();
    dump();
    flush();
    return 0;
}
