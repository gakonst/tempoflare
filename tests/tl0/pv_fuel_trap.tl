// expect: trap
// Fuel the checker does not prove keeps its counter (tl0c/safety.tl
// sf_while_d, gen.tl gen_while): n reaches 9 at one call, more than the
// fuel 8, so the loop traps there, and the call with 3 shares the counter.
// pv_fuel.tl has the loops whose counter is left out.
@trusted("test: a loop whose fuel the checker does not prove") fn upto(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 8 {
        s = wadd(s, i);
        i = i + 1;
    }
    return s;
}

@trusted("test: a caller passing past the fuel") fn main() -> u64 {
    let a = upto(3);
    let b = upto(argc() + 8);
    return a + b;
}
