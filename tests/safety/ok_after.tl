// @after (tl0c/after.tl): every call to cold() is after a call to use()
// on every path: in sequence, in a condition that returns on failure, on
// both branches of an if, through a wrapper that calls use() on every path,
// in a call's arguments, or in a caller that is @after(use) itself.
// Runs: exit 0
var gas: [u64; 1];
var warm: [u64; 8];
fn use(g: u64) -> u64 {
    if gas[0] < g {
        return 0;
    }
    gas[0] = gas[0] - g;
    return 1;
}
@after(use) fn cold(s: u64) -> u64 {
    if warm[s & 7] != 0 {
        return 0;
    }
    warm[s & 7] = 1;
    return 1;
}
// calls use() on every path that returns: it counts as use()
fn charge(g: u64) -> u64 {
    if g > 100 {
        use(100);
        return use(g - 100);
    }
    return use(g);
}
fn seq(s: u64) -> u64 {
    use(1);
    return cold(s);
}
fn early(s: u64) -> u64 {
    if use(2) == 0 {
        return 9;
    }
    return cold(s);
}
fn both(s: u64, f: u64) -> u64 {
    if f == 1 {
        use(1);
    } else if f == 2 {
        charge(3);
    } else {
        if use(4) == 0 {
            return 9;
        }
    }
    return cold(s);
}
fn args(s: u64) -> u64 {
    return cold(s + use(1));
}
fn looped(s: u64) -> u64 {
    let i = 0;
    while use(1) == 1 && i < 4 fuel 4 {
        cold(s + i);
        i = i + 1;
    }
    return cold(s);
}
@after(use) fn inner(s: u64) -> u64 {
    return cold(s);
}
fn outer(s: u64) -> u64 {
    charge(1);
    return inner(s);
}
fn main() -> u64 {
    gas[0] = 1000;
    seq(1);
    early(2);
    both(3, 1);
    both(4, 2);
    both(5, 3);
    args(6);
    looped(7);
    outer(0);
    return 0;
}
@legacy;
