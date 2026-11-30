// Positive: the adjacent reset and one increment site certify
// n <= processed <= actual_length <= 4. No runtime budget/host count.
ledger for_count;
state n: u256;
state bound: map[address] bool;
state eligible: map[address] bool;
state legacy: map[address] u256;
state policy: map[address] u256;
invariant count_bound: n <= 4;

op all(xs: address[4]) {
    n = 0;
    for x in xs {
        n += 1;
    }
}

// Capacity one, and the array is not parameter zero: the bound is read
// from this loop's actual array parameter, not a fixed parameter slot.
op singleton(tag: u256, xs: address[1]) {
    n = 0;
    for x in xs {
        n += 1;
    }
}

// The migration-shaped case: skips do not increment; a repeated address
// cannot increment twice after its binding was set. Count is exactly the
// number of executed migration bodies, not the number of input elements.
op migrate(xs: address[4]) {
    n = 0;
    for x in xs {
        if eligible[x] {
            if !bound[x] {
                policy[x] = legacy[x];
                bound[x] = true;
                legacy[x] = 0;
                n += 1;
            }
        }
    }
}
