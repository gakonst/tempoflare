// expect: exit 42
// @insns bounds the paths that return (tl0c/cost.tl ic_halt): a path that
// reaches a call of a function that never returns (every path of its body
// ends in exit, a trap or a call of such a function: safety.tl's inference,
// no attribute) ends there and counts nothing, the callee's own code
// included; the process is gone, so nothing waits on it. Neither die
// (bounded) nor die_slow (no bound: a loop with only its fuel) needs a
// @cost. Single-stepped with every call returning (main without its last
// scan; user instructions of one call, entry to ret): scan 229, and main
// 256 with check, stop and guard inlined into it, each its static bound
// exactly (check 14, stop 18, guard 14). Counting the callee's own cost on the dying
// paths gave check 792, scan 1,063, stop 794, and guard no bound at all.
@total fn heavy(x: u64) -> u64 {
    let i = 0;
    let s = x;
    while i < 64 fuel 64 {
        i = i + 1;
        s = wadd(s, i * 3);
    }
    return s;
}

// Never returns: heavy, then exit.
fn die(x: u64) -> ! {
    let s = heavy(x);
    exit(42 + (s & 0));
    return 0;
}

// Never returns and has no bound: its loop has only its fuel.
@trusted("halves x to 1, then exits")
fn die_slow(x: u64) -> ! {
    let i = x;
    while i > 1 fuel 1048576 {
        i = i / 2;
    }
    exit(42 + (i & 0));
    return 0;
}

// The arm that dies counts nothing.
@insns(20)
fn check(k: u64) -> u64 {
    if k == 3 {
        die(k);
    }
    return k + 1;
}

// Nor on any trip of a loop.
@insns(300)
fn scan(k: u64) -> u64 {
    let z: u64 = 0;
    let p = 0;
    let s = z;
    while p < 16 fuel 16 {
        if ((k >> p) & 1) == 1 {
            die(p);
        }
        s = wadd(s, p);
        p = p + 1;
    }
    return s;
}

// Nothing after the call is reached.
@insns(20)
fn stop(k: u64) -> u64 {
    if k > 7 {
        die(k);
        return wadd(heavy(k), heavy(k + 1));
    }
    return k + 2;
}

// A callee that never returns needs no bound of its own.
@insns(20)
fn guard(k: u64) -> u64 {
    if k > 9 {
        die_slow(k);
    }
    return k + 1;
}

fn main() -> u64 {
    let a = check(1) ^ scan(0) ^ stop(1) ^ guard(1);
    // dies in scan's last trip: exit 42
    return (a ^ scan(32768)) & 255;
}
