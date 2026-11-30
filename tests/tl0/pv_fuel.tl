// expect: exit 42
// Proven fuel (tl0c/safety.tl sf_while_d, gen.tl gen_while): a while loop
// whose trip bound the checker proves at most its fuel on every real walk
// compiles without its fuel counter (tlc build0 sums: "loops proven P
// counter K"). Proven: a loop up to a parameter its callers bound, a
// countdown from a known start, a step of 8 under a @capacity counter.
// pv_fuel_trap.tl keeps the counter where the fuel is not proven.
const CAP = 16;
var col: [u64; CAP];
@capacity(CAP, drop) var col_n: u64;

fn push(x: u64) -> u64 {
    if col_n < CAP {
        col[col_n] = x;
        col_n = col_n + 1;
    }
    return 0;
}

// n <= 12 at both calls: at most 12 trips under fuel 12.
fn upto(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 12 {
        s = wadd(s, i);
        i = i + 1;
    }
    return s;
}

// k starts at 4 and steps down to 0: 4 trips.
fn down() -> u64 {
    let k = 4;
    let s = 0;
    while k > 0 fuel 4 {
        k = k - 1;
        s = wadd(s, k);
    }
    return s;
}

// i steps by 2 under col_n <= CAP: at most 8 trips (fuel CAP, units.tl 119).
fn evens() -> u64 {
    let s = 0;
    let i = 0;
    while i < col_n fuel CAP {
        s = wadd(s, col[i]);
        i = i + 2;
    }
    return s;
}

fn main() -> u64 {
    let j = 0;
    while j < 10 fuel 10 {
        push(j);
        j = j + 1;
    }
    // upto(12) 66 + upto(3) 3 + down 6 + evens 0+2+4+6+8 = 20: 95
    let a = wadd(wadd(upto(12), upto(3)), wadd(down(), evens()));
    if a == 95 {
        return 42;
    }
    return a;
}
