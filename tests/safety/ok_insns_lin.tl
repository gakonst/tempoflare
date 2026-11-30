// Linear @insns budgets (tl0c/cost.tl): a loop whose trip bound is a
// parameter (i < n, i stepping up, n never assigned) counts its body times
// n, so copy's bound is a linear form C + K * n, checked coefficient by
// coefficient against its stated @insns(C + K * n). Each call site
// substitutes its argument: two(...) passes 20 and 3, each costing
// C + K * 20 and C + K * 3 rather than C + K * 64 (@pre's bound, the
// constant one). total's form adds the sizes of both loops it runs (n
// twice, m once); fill's @cost(4 + 2 * k) is taken on trust per call.
// Runs: exit 42.
var buf: [u64; 64];

@pre(n <= 64)
@insns(40 + 12 * n)
fn copy(n: u64) -> u64 {
    let i = 0;
    let s = 0;
    while i < n fuel 64 {
        s = wadd(s, buf[i]);
        i = i + 1;
    }
    return s;
}

@cost(4 + 2 * k, "aara: one store per word")
fn fill(k: u64) -> u64 {
    return k;
}

@pre(n <= 64 && m <= 64)
@insns(100 + 30 * n + m * 15)
fn total(n: u64, m: u64) -> u64 {
    let a = copy(n);
    let b = copy(m);
    let c = copy(n);
    let d = fill(n);
    return wadd(wadd(a, b), wadd(c, d));
}

@insns(1200)
fn two() -> u64 {
    return wadd(copy(20), copy(3));
}

fn main() -> u64 {
    buf[0] = 30;
    buf[1] = 12;
    let t = total(2, 1);
    if t != 116 {
        return t;
    }
    if two() != 84 {
        return 1;
    }
    return 42;
}
