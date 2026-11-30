// A loop counter a callee can store is not proven bounded: reset() puts
// g_i back to 0, so the fuel runs out.
// Expected: tl0c: error 65 line 15 (the loop's fuel is not proven)
var g_i: u64;
var g_hit: u64;

fn reset() -> u64 {
    g_i = 0;
    g_hit = 1;
    return 0;
}

fn count() -> u64 {
    g_i = 0;
    while g_i < 5 fuel 5 { // <- error
        g_i = g_i + 1;
        if g_i == 4 && g_hit == 0 {
            reset();
        }
    }
    return g_i;
}

fn main() -> u64 {
    return count();
}
