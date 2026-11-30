// expect: exit 0
// Recursion with a proven @rec depth has an instruction bound
// (tl0c/cost.tl ic_rec_*): a cycle whose members each carry @rec(N_m), the
// depth parameter dropping by one at every call around it, runs at most
// N + 1 activations deep, so every member is bounded by B (1 + K + ... +
// K^N), B the most instructions one activation runs outside its calls
// around the cycle and K the most such calls on one path: (N + 1) B for a
// linear recursion (with the linear form B + B * d in the depth, so a
// caller's smaller depth costs less), B (2^(N + 1) - 1) for a binary tree.
// Each budget here is the static bound. Single-stepped at the depth
// main passes (user instructions of one outermost call, entry to ret):
// sum 946 (bound 990), pong 237 (504), tree 1,224 (3,048: the leaves
// take the short arm), deep 1,122 (1,300), small 159 (203).
var buf: [u8; 64];

// Linear: one call at d - 1 per activation, B = 30.
@insns(30 + 30 * d)
@rec(32) @total fn sum(d: u64, i: u64) -> u64 {
    if d == 0 {
        return 0;
    }
    if i >= 64 {
        return 0;
    }
    return wadd(buf[i], sum(d - 1, i + 1));
}

// Mutual: each member's own steps, one call around the cycle.
@insns(504)
@rec(20) fn ping(d: u64) -> u64 {
    if d == 0 {
        return 0;
    }
    return pong(d - 1);
}

@insns(504)
@rec(20) fn pong(d: u64) -> u64 {
    if d == 0 {
        return 1;
    }
    return ping(d - 1);
}

// Fan-out 2: 127 activations at depth 6.
@insns(3048)
@rec(6) fn tree(d: u64) -> u64 {
    if d == 0 {
        return 1;
    }
    return wadd(tree(d - 1), tree(d - 1));
}

@total fn mix(x: u64, n: u64) -> u64 {
    let s = x;
    let i = 0;
    while i < 8 fuel 8 {
        i = i + 1;
        s = wadd(s, i * 3);
    }
    return s;
}

// A callee outside the cycle in one arm: B is the longer arm.
@insns(1300)
@rec(12) fn deep(d: u64, x: u64) -> u64 {
    if d == 0 {
        return x;
    }
    if (x & 1) == 1 {
        return deep(d - 1, mix(x, 0));
    }
    return wadd(deep(d - 1, wadd(x, 1)), 0);
}

// sum is inlined here: its body's call passes d - 1, at most this site's
// 5 (tl0c/cost.tl ic_arg_res), so it costs sum at 5, not at its @rec(32).
@insns(203)
fn small() -> u64 {
    return sum(5, 0);
}

fn main() -> u64 {
    buf[3] = 1;
    let a = sum(32, 0);
    let b = wadd(ping(20), pong(20));
    let c = tree(6);
    let e = deep(12, 1);
    let f = small();
    return wadd(wadd(a, b), wadd(wadd(c, e), f)) & 0;
}
