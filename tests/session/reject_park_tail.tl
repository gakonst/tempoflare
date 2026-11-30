@legacy;
// tl0c: error 124 line 78. A drain that ends in another table's drain but may exit before it (its
// die(5)) is not that drain: main's y_exit(4) leaves P's tokens parked at
// the exit (124).
session Ys {
    -> YLive by y_spawn;
    YLive -> by y_park;
    -> YLive by y_unpark;
    YLive -> by y_end;
    parks ys;
    drain y_exit;
    callers;
    outlives;
}
session Px {
    -> PLive by p_spawn;
    PLive -> by p_park;
    -> PLive by p_unpark;
    PLive -> by p_end;
    parks px;
    drain p_exit;
    callers;
    outlives;
}
const N = 4;
var ys: [u64; N];
var px: [u64; N];
fn y_spawn(n: u64) -> YLive { return n; }
fn y_park(s: u64, c: YLive) -> u64 { ys[s] = c; return 0; }
fn y_unpark(s: u64) -> YLive { let p = ys[s]; ys[s] = 0; return p; }
fn y_end(c: YLive) -> u64 { return 0; }
fn p_spawn(n: u64) -> PLive { return n; }
fn p_park(s: u64, c: PLive) -> u64 { px[s] = c; return 0; }
fn p_unpark(s: u64) -> PLive { let p = px[s]; px[s] = 0; return p; }
fn p_end(c: PLive) -> u64 { return 0; }
fn p_exit(code: u64) -> u64 {
    let s = 0;
    while s < N fuel N {
        let c = p_unpark(s);
        if c != 0 {
            p_end(c);
        }
        s = s + 1;
    }
    return die(code);
}
fn y_exit(code: u64) -> u64 {
    let s = 0;
    while s < N fuel N {
        let c = y_unpark(s);
        if c != 0 {
            y_end(c);
        }
        s = s + 1;
    }
    if ys[1] != 0 {
        die(5);
    }
    return p_exit(code);
}
fn die(c: u64) -> u64 {
    exit(c);
    return 0;
}
fn step(s: u64) -> u64 {
    return ys[s] + px[s];
}
fn main() -> u64 {
    let c = y_spawn(7);
    if c != 0 {
        y_park(0, c);
    }
    let d = p_spawn(9);
    if d != 0 {
        p_park(0, d);
    }
    if step(0) == 0 {
        y_exit(4);
    }
    y_exit(0);
    return 0;
}
