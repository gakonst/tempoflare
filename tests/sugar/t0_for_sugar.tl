// sugar: for V in A..B / A..=B, over a literal, a const, a const
// expression or with fuel N; continue steps V first; break leaves. Runs: exit 0.
const N = 6;
const K = N / 2;
fn sum_to(n: u64) -> u64 {
    let s = 0;
    for i in 0..n fuel 64 {
        s = s + i;
    }
    return s;
}
fn main() -> u64 {
    let s = 0;
    for i in 0..N {
        if i == 2 {
            continue;
        }
        if i == 5 {
            break;
        }
        s = s + i;
    }
    if s != 0 + 1 + 3 + 4 {
        return 1;
    }
    let t = 0;
    for j in 1..=K {
        for k in 0..2 {
            let w = 0;
            while w < 3 fuel 3 {
                w = w + 1;
                if w == 2 {
                    continue;
                }
                t = t + 1;
            }
            t = t + k;
        }
        t = t + j;
    }
    if t != 3 * (2 * 2 + 1) + 6 {
        return 2;
    }
    let u = 0;
    for a in K + 1..(N * 2 - 1) {
        u = u + a;
    }
    for b in 3..=3 { u = u + b; }
    for c in 9..4 { u = u + 100; }
    if u != 4 + 5 + 6 + 7 + 8 + 9 + 10 + 3 {
        return 3;
    }
    if sum_to(5) != 10 {
        return 4;
    }
    return 0;
}
#![legacy]
