// @once (tl0c/safety.tl, error 73): a local named like the guard var
// shadows it only to its block's closing brace. Here r clears the global
// G after the block of its local G, so f's region runs again.
// Expected: tl0c: error 73 line 12 (G = 0 outside f's region)
var G: u64;
var N: u64;

fn r() -> u64 {
    if 1 == 1 {
        let G = 5;
    }
    G = 0; // <- error
    return 0;
}

@once fn f(x: u64) -> u64 {
    if G == 0 {
        N = N + 1;
        G = 1;
    }
    return N;
}

@run fn e(x: u64) -> u64 {
    return f(x);
}

fn main() -> u64 {
    e(1);
    r();
    return e(3);
}
@legacy;
