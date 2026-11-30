// expect: exit 0
// Loops whose counter goes up by one as the body's last statement, with
// no continue in it, run at most bound times, so they compile without a
// fuel counter (gen.tl t0_counted); one with a continue keeps it.
@trusted("test: unchecked sums") fn tail(a: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < 8 fuel 8 {
        if i == a {
            break;
        }
        s = s + i;
        i = i + 1;
    }
    return s * 16 + i;
}

@trusted("test: unchecked sums") fn skip(a: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < 6 fuel 12 {
        i = i + 1;
        if i == a {
            continue;
        }
        s = s + 1;
    }
    return s;
}

@trusted("test: unchecked sums") fn main() -> u64 {
    let a = argc();
    if tail(a + 2) != 3 * 16 + 3 {
        return 1;
    }
    if tail(a + 100) != 28 * 16 + 8 {
        return 2;
    }
    if skip(a + 2) != 5 {
        return 3;
    }
    return 0;
}
