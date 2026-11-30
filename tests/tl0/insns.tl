// expect: exit 42
// @insns(N): the function's code, callees included, runs at most N x86-64
// instructions on its longest path (tl0c/cost.tl); @cost(N, "reason") prices
// a callee's calls at N instead of its code. A loop counts its body times
// its proven trip bound (here 8), an if its larger arm. No effect on the
// code (tlc check0 prints each bound; tlc build0 insns every function's).
@total fn step(x: u64) -> u64 {
    if x > 1000 {
        return 0;
    }
    return x + 3;
}

@insns(400)
fn sum8() -> u64 {
    let i = 0;
    let s = 0;
    while i < 8 fuel 8 {
        if (i & 1) == 0 {
            s = wadd(s, step(i));
        } else {
            s = wadd(s, 1);
        }
        i = i + 1;
    }
    return s;
}

@cost(40, "at most two probes: the table is kept half full")
fn probe(k: u64) -> u64 {
    let i = 0;
    while i < k fuel 1048576 {
        i = i + 1;
    }
    return i;
}

@insns(1000)
fn both(k: u64) -> u64 {
    return wadd(sum8(), probe(k));
}

fn main() -> u64 {
    let a = both(2);
    if a == 30 {
        return 42;
    }
    return a;
}
