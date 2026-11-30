// Fuel caps for a sum of steps (sf_gain_ok): a local the body changes only
// by statements "c = c + K;", under an if or around a continue too, gains
// at most the sum of their K per pass, and the head sees at most fuel + 1
// passes, so c stays at most its entry + fuel * sum. Widening thresholds
// also take the loop's fuel and the constants of == and != comparisons:
// a last index (last = i + 1) and a batch fill reset at 8 keep a bound.
// Every function checks.
// Runs: exit 0
const N = 16;
var fk: [u64; N];
var cnt: [u64; N + 1];
var two: [u64; 4 * N + 1];
@range(N) var prev: [u64; N];
@range(N) var batch: [u64; 8];
// Counts the set entries: c <= N.
@total fn count() -> u64 {
    let i = 0;
    let c = 0;
    while i < N fuel N {
        if fk[i] != 0 {
            c = c + 1;
        }
        i = i + 1;
    }
    return cnt[c];
}
// Every step counts, exclusive branches too: 1 + 1 + 2 per pass, c <= 4 N.
@total fn weigh() -> u64 {
    let i = 0;
    let c = 0;
    while i < N fuel N {
        if fk[i] == 1 {
            c = c + 1;
        } else if fk[i] == 2 {
            c = c + 1;
            c = c + 2;
        }
        i = i + 1;
    }
    return two[c];
}
// The previous set entry + 1 and the fill of an 8-entry batch.
@total fn link(n: u64) -> u64 {
    if n > N {
        n = N;
    }
    let last = 0;
    let nv = 0;
    let i = 0;
    while i < n fuel N {
        if fk[i] != 0 {
            prev[i] = last;
            last = i + 1;
            batch[nv] = i;
            nv = nv + 1;
            if nv == 8 {
                nv = 0;
            }
        }
        i = i + 1;
    }
    if last == 0 {
        return 0;
    }
    return prev[last - 1] + batch[nv];
}
fn main() -> u64 {
    fk[3] = 1;
    if count() != 0 {
        return 1;
    }
    if weigh() != 0 {
        return 2;
    }
    return link(N);
}
