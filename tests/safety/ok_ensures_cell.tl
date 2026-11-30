// @ensures on array elements (tl0c/ensures.tl): g[x] is the element at
// the return, old(g[x]) the one on entry. set_nonce states the value it
// stores, get_nonce what it reads, bump and bump_let the exact change,
// keep that a call whose @modifies leaves nonce out and a store to
// another global keep the element. main's other[x] is proven in bounds
// from set_nonce's clause alone (the caller's cell fact for nonce[a]).
// Runs: exit 0
const N = 16;
var nonce: [u64; 16];
var other: [u64; 16];

@pre(i < N) @ensures(nonce[i] == n)
fn set_nonce(i: u64, n: u64) -> u64 {
    nonce[i] = n;
    return 0;
}

@pre(i < N) @ensures(result == nonce[i] && nonce[i] == old(nonce[i]))
fn get_nonce(i: u64) -> u64 {
    return nonce[i];
}

@pre(i < N) @ensures(nonce[i] == old(nonce[i]) + 1 && nonce[i] > old(nonce[i]))
fn bump(i: u64) -> u64 {
    let v = nonce[i];
    if v >= 1000000 {
        exit(3);
    }
    nonce[i] = nonce[i] + 1;
    return 0;
}

@pre(i < N) @ensures(nonce[i] == old(nonce[i]) + 2 && result == nonce[i])
fn bump_let(i: u64) -> u64 {
    let v = nonce[i];
    if v >= 1000000 {
        exit(3);
    }
    other[i] = v;
    nonce[i] = v + 1;
    nonce[i] = nonce[i] + 1;
    let w = nonce[i];
    return w;
}

@modifies(other)
fn touch(i: u64) -> u64 {
    if i < N {
        other[i] = 1;
    }
    return 0;
}

@pre(i < N) @ensures(nonce[i] == old(nonce[i]) && nonce[0] == old(nonce[0]) && result == nonce[i])
fn keep(i: u64) -> u64 {
    touch(i);
    other[i] = 2;
    if i == 3 {
        touch(i);
    }
    return nonce[i];
}

fn main() -> u64 {
    let a = 2;
    set_nonce(a, 3);
    let x = nonce[a];
    other[x] = 1;
    bump(a);
    bump_let(a);
    keep(a);
    return get_nonce(1);
}
