// A guard whose failure function ends in return f(...) of a function that
// never returns (parse.tl's fail_m returning fail): the wrapper never
// returns either, so the guard still bounds the counter and push checks.
// Runs: exit 0.
const CAP = 8;
var n_q: u64;
var q_v: [u64; CAP];

@trusted("halts the program") fn halt(code: u64) -> ! {
    exit(code);
    return 0;
}

@halts("stops the process") fn fail_with(code: u64) -> ! {
    return halt(code);
}

@halts("stops the process") fn push(v: u64) -> u64 {
    if n_q == 8 { // a literal: a const would make n_q a fill counter (76)
        fail_with(45);
    }
    q_v[n_q] = v;
    n_q = n_q + 1;
    return 0;
}

fn main() -> u64 {
    push(1);
    push(2);
    return 0;
}
