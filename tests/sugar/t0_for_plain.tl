// sugar: for V in A..B / A..=B, over a literal, a const, a const
// expression or with fuel N; continue steps V first; break leaves. Runs: exit 0.
const N = 6;
const K = N / 2;
fn sum_to(n: u64) -> u64 {
    let s = 0;
    let i = 0; while i < n fuel 64 {
        s = s + i;
    i = i + 1; }
    return s;
}
fn main() -> u64 {
    let s = 0;
    let i = 0; while i < N fuel N {
        if i == 2 {
            i = i + 1; continue;
        }
        if i == 5 {
            break;
        }
        s = s + i;
    i = i + 1; }
    if s != 0 + 1 + 3 + 4 {
        return 1;
    }
    let t = 0;
    let j = 1; while j <= K fuel 3 {
        let k = 0; while k < 2 fuel 2 {
            let w = 0;
            while w < 3 fuel 3 {
                w = w + 1;
                if w == 2 {
                    continue;
                }
                t = t + 1;
            }
            t = t + k;
        k = k + 1; }
        t = t + j;
    j = j + 1; }
    if t != 3 * (2 * 2 + 1) + 6 {
        return 2;
    }
    let u = 0;
    let a = K + 1; while a < (N * 2 - 1) fuel 7 {
        u = u + a;
    a = a + 1; }
    let b = 3; while b <= 3 fuel 1 { u = u + b; b = b + 1; }
    let c = 9; while c < 4 fuel 0 { u = u + 100; c = c + 1; }
    if u != 4 + 5 + 6 + 7 + 8 + 9 + 10 + 3 {
        return 3;
    }
    if sum_to(5) != 10 {
        return 4;
    }
    return 0;
}
@legacy;
