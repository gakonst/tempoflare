// The checker's range facts, all proven without annotations: a capacity
// guard that ends in a function that never returns, so the global counter
// n_it gets the inferred range n_it <= CAP (every store keeps it); a loop
// bounded by that counter; x + K < n; an else that leaves; a call's result
// range; a u8 parameter; a priv function's parameter, in the range its
// callers (all in this file) pass.
// Runs: exit 0.
const CAP = 16;
var n_it: u64;
var it_v: [u64; CAP];
var it_w: [u64; CAP];

@trusted("halts the program") fn die() -> u64 {
    exit(45);
}

@halts("stops the process") fn push(v: u64) -> u64 {
    if n_it == 16 { // a literal: a const would make n_it a fill counter (76)
        die();
    }
    it_v[n_it] = v;
    n_it = n_it + 1;
    return n_it;
}

@total fn sum() -> u64 {
    let s = 0;
    let i = 0;
    while i < n_it fuel CAP {
        s = (s + (it_v[i] & 255)) & 65535;
        i = i + 1;
    }
    return s;
}

@total fn pair(i: u64) -> u64 {
    if i < CAP && i + 1 < n_it {
        return (it_v[i] & 255) + (it_v[i + 1] & 255);
    }
    return 0;
}

@total fn small(i: u64) -> u64 {
    if i < CAP {
        it_w[0] = 0;
    } else {
        return 0;
    }
    return it_w[i];
}

@total fn lo4(x: u64) -> u64 {
    return x & 3;
}

@total fn pick(x: u64) -> u64 {
    return it_w[lo4(x)];
}

@total fn byte(b: u8) -> u64 {
    return it_w[b >> 4];
}

@total priv fn slot(i: u64) -> u64 {
    return it_w[i];
}

@total fn slots() -> u64 {
    return (slot(3) & 255) + (slot(15) & 255);
}

fn main() -> u64 {
    push(3);
    push(4);
    return sum() + pair(0) + small(2) + pick(9) + byte(200) + slots() - 14;
}
@legacy;
