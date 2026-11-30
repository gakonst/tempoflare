// Runs: exit 0
// @zero_alloc: nothing the function reaches allocates, on the paths that
// return (relaxed, the default); an allocation on a path that ends in a
// call that never returns (fail) is allowed there. @zero_alloc(strict)
// allows none at all.
var tab: [u64; 16];
var big: u64;

fn fail(code: u64) -> u64 {
    exit(code);
    return 0;
}

fn sum(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n && i < 16 fuel 16 {
        s = s + tab[i];
        i = i + 1;
    }
    return s;
}

@zero_alloc fn hot(n: u64) -> u64 {
    if n > 16 {
        big = arena_alloc(64);
        fail(4);
    }
    return sum(n);
}

@zero_alloc(strict) fn hotter(n: u64) -> u64 {
    return sum(n) + 1;
}

fn main() -> u64 {
    tab[1] = 2;
    if hot(4) != 2 || hotter(4) != 3 {
        return 1;
    }
    let p = arena_alloc(8);
    store64(p, 0);
    return load64(p);
}
@legacy;
