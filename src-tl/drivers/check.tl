// The tl-ledger checker driver (built from rt.tl u256.tl lex.tl parse.tl
// num.tl prover.tl check.tl drivers/check.tl): parses the program on stdin
// like drivers/parse.tl, then prints check()'s diagnostics and stats.

fn main() -> u64 {
    init_words();
    read_all();
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    program();
    check();
    flush();
    return 0;
}
