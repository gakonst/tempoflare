// @insns(N) within its budget (tl0c/cost.tl): sum8's loop runs at most 8
// times (its proven trip count), the if counts its larger arm, the
// inlined step its code; both's budget takes sum8's bound and probe's
// @cost. check0 prints one insns line per budget and the summary.
// Runs: exit 42.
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
