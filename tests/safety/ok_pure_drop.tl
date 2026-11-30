// Past bug (fixed): a test called for a store. The trace replay's wiped-account
// path called imp_zero(out32, 32), which only tests whether 32 bytes are
// zero, where it meant hd_zero(out32, 32), which zeroes them, so a wiped
// account's storage read returned the stale value. imp_zero has no effect
// (it only loads), so its dropped result makes the call a no-op.
// The fix: the store. Runs: exit 0
var buf: [u8; 64];

// Whether the n bytes at a are all zero (a test: loads only).
fn imp_zero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Zero the n bytes at a (a store).
fn hd_zero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        store8(a + i, 0);
        i = i + 1;
    }
    return 0;
}

fn read_wiped(out: u64) -> u64 {
    hd_zero(out, 32);
    return 0;
}

// Results read on the loop's next iteration, or bound in two branches of
// an if and read after it, are not dropped.
fn first_zero(a: u64) -> u64 {
    let i = 0;
    let z = imp_zero(a, 8);
    while z == 0 && i < 4 fuel 4 {
        i = i + 1;
        z = imp_zero(a + i * 8, 8);
    }
    let c = 0;
    if i == 0 {
        c = imp_zero(a, 1);
    } else {
        c = imp_zero(a, 2);
    }
    return i + c;
}

fn main() -> u64 {
    let a = bufaddr(buf);
    store8(a, 7);
    read_wiped(a);
    return load8(a) + hd_zero(a + 32, 32) + first_zero(a) - 1;
}
@legacy;
