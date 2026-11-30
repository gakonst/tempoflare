// expect: exit 0
// Locals in registers (tl0c/gen.tl rc_*): hot locals and parameters live in
// rbx, r12-r15 for a whole function. Callers' registers must survive callees
// that use the same registers (each function saves and restores what it
// uses), recursion, loops (fuel counters in registers), more hot locals
// than registers, and the simple-argument paths of wmul/mulhi/adc/sbb.
fn mix(a: u64, b: u64) -> u64 {
    let x = 0;
    let y = 1;
    let i = 0;
    while i < 50 fuel 50 {
        x = wadd(x, wmul(a, y));
        y = wadd(y, b);
        i = i + 1;
    }
    return x ^ y;
}

fn fib(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let a = fib(n - 1);
    let b = fib(n - 2);
    return a + b;
}

// Eight hot locals, a call in the middle of the loop that clobbers the
// same registers in its own frame.
fn many(n: u64) -> u64 {
    let a = 1;
    let b = 2;
    let c = 3;
    let d = 4;
    let e = 5;
    let f = 6;
    let g = 7;
    let h = 8;
    let i = 0;
    while i < n fuel 1000 {
        a = wadd(a, b);
        b = wadd(b, c);
        c = wadd(c, d);
        d = wadd(d, e);
        e = wadd(e, f);
        f = wadd(f, g);
        g = wadd(g, h);
        h = wadd(h, mix(i, a & 255) % 7);
        i = i + 1;
    }
    return wadd(wadd(wadd(a, b), wadd(c, d)), wadd(wadd(e, f), wadd(g, h)));
}

// The reference for many, with no locals hot (all through globals).
var ga: [u64; 8];
var gi: u64;
fn many_ref(n: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        ga[k] = k + 1;
        k = k + 1;
    }
    gi = 0;
    while gi < n fuel 1000 {
        k = 0;
        while k < 7 fuel 7 {
            ga[k] = wadd(ga[k], ga[k + 1]);
            k = k + 1;
        }
        ga[7] = wadd(ga[7], mix(gi, ga[0] & 255) % 7);
        gi = gi + 1;
    }
    let s = 0;
    k = 0;
    while k < 8 fuel 8 {
        s = wadd(s, ga[k]);
        k = k + 1;
    }
    return s;
}

// A 2-limb add chain through simple arguments and carry().
fn add2(a0: u64, a1: u64, b0: u64, b1: u64) -> u64 {
    let s0 = adc(a0, b0, 0);
    let s1 = adc(a1, b1, carry());
    let top = carry();
    let lo = wmul(s0, 3);
    let hi = mulhi(s1, 18446744073709551615);
    return wadd(wadd(lo, hi), top);
}

fn main() -> u64 {
    if fib(20) != 6765 {
        return 1;
    }
    if many(300) != many_ref(300) {
        return 2;
    }
    let m = 18446744073709551615;
    // (m + 1) + (m + 1): s0 = 0, s1 = 1 with carry 1 out of the low limb,
    // then 0 + 0 + 1; top 0. lo = 0, hi = mulhi(1, m) = 0.
    if add2(m, 0, 1, 0) != 0 {
        return 3;
    }
    // s0 = 5, s1 = m (no carry), top 0: lo = 15, hi = mulhi(m, m) = m - 1.
    if add2(2, m, 3, 0) != wadd(15, m - 1) {
        return 4;
    }
    // s1 carries out: a1 = m, b1 = 1 -> s1 = 0, top 1.
    if add2(0, m, 0, 1) != 1 {
        return 5;
    }
    return 0;
}
@legacy;
