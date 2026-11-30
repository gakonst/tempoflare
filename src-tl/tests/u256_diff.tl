// u256.tl against an independent byte-wise reference: each value is also
// held as 32 bytes, and the reference adds, subtracts, compares and
// multiplies them a byte at a time with plain u64 arithmetic that cannot
// overflow. Every case checks the result limbs and the contracts stated in
// u256.tl's header. Values mix edge limbs (0, 1, 2^32, 2^63, 2^64 - 1) with
// random ones. No argument: 20,000 cases; any argument: 1,000,000.

const UD_SA = 1;
const UD_SB = 2;
const UD_SD = 3;
const UD_SE = 4;
const UD_FMAX = 1000000000;

var ud_a: [u64; 32];
var ud_b: [u64; 32];
var ud_d: [u64; 32];
var ud_t: [u64; 48];
var ud_m: [u64; 8];
var ud_rng: u64;
@capacity(UD_FMAX, drop) var ud_fail: u64;

fn ud_next() -> u64 {
    let x = ud_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    ud_rng = x;
    return x;
}

// A limb: an edge value or a random one.
fn ud_limb() -> u64 {
    let k = ud_next() % 8;
    if k == 0 {
        return 0;
    }
    if k == 1 {
        return 1;
    }
    if k == 2 {
        return 4294967296;
    }
    if k == 3 {
        return 9223372036854775808;
    }
    if k == 4 {
        return U64_MAX;
    }
    return ud_next();
}

// Slot s's bytes into ud_a (which 0), ud_b (1) or ud_d (2).
fn ud_bytes(s: u64, which: u64) -> u64 {
    let j = 0;
    while j < 32 fuel 32 {
        let v = (limb[s * 4 + j / 8] >> (8 * (j % 8))) & 255;
        if which == 0 {
            ud_a[j] = v;
        } else if which == 1 {
            ud_b[j] = v;
        } else {
            ud_d[j] = v;
        }
        j = j + 1;
    }
    return 0;
}

// Whether slot s holds the reference result ud_d.
fn ud_same(s: u64) -> u64 {
    let j = 0;
    while j < 32 fuel 32 {
        if ((limb[s * 4 + j / 8] >> (8 * (j % 8))) & 255) != ud_d[j] {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

fn ref_add() -> u64 {
    let c = 0;
    let j = 0;
    while j < 32 fuel 32 {
        let s = ud_a[j] + ud_b[j] + c;
        ud_d[j] = s & 255;
        c = s >> 8;
        j = j + 1;
    }
    return c;
}

fn ref_sub() -> u64 {
    let w = 0;
    let j = 0;
    while j < 32 fuel 32 {
        let y = ud_b[j] + w;
        let a = ud_a[j];
        if a >= y {
            ud_d[j] = a - y;
            w = 0;
        } else {
            ud_d[j] = a + 256 - y;
            w = 1;
        }
        j = j + 1;
    }
    return w;
}

fn ref_cmp() -> u64 {
    let k = 0;
    while k < 32 fuel 32 {
        let j = 31 - k;
        if ud_a[j] < ud_b[j] {
            return 0;
        }
        if ud_a[j] > ud_b[j] {
            return 2;
        }
        k = k + 1;
    }
    return 1;
}

// ud_d = ud_a * m + c over bytes; returns 1 when the result needs more than
// 32 bytes.
fn ref_mul_small_add(m: u64, c: u64) -> u64 {
    let j = 0;
    while j < 8 fuel 8 {
        ud_m[j] = (m >> (8 * j)) & 255;
        j = j + 1;
    }
    let k = 0;
    while k < 48 fuel 48 {
        ud_t[k] = 0;
        if k < 8 {
            ud_t[k] = (c >> (8 * k)) & 255;
        }
        k = k + 1;
    }
    let i = 0;
    while i < 32 fuel 32 {
        j = 0;
        while j < 8 fuel 8 {
            let t = ud_t[i + j];
            let p = ud_a[i] * ud_m[j];
            if t > U64_MAX - p {
                rt_fatal(1);
            }
            ud_t[i + j] = t + p;
            j = j + 1;
        }
        i = i + 1;
    }
    let cy = 0;
    k = 0;
    while k < 48 fuel 48 {
        let t = ud_t[k];
        if t > U64_MAX - cy {
            rt_fatal(1);
        }
        let v = t + cy;
        ud_t[k] = v & 255;
        cy = v >> 8;
        k = k + 1;
    }
    k = 0;
    while k < 32 fuel 32 {
        ud_d[k] = ud_t[k];
        k = k + 1;
    }
    let over = 0;
    while k < 48 fuel 16 {
        if ud_t[k] != 0 {
            over = 1;
        }
        k = k + 1;
    }
    return over;
}

fn ud_bad(what: u64, n: u64) -> u64 {
    if ud_fail < 20 {
        put('F');
        put(' ');
        put_num(what);
        put(' ');
        put_num(n);
        put(' ');
        u_put(UD_SA);
        put(' ');
        put('|');
        put(' ');
        u_put(UD_SB);
        put(10);
    }
    if ud_fail < UD_FMAX {
        ud_fail = ud_fail + 1;
    }
    return 0;
}

fn ud_case(n: u64) -> u64 {
    u_set(UD_SA, ud_limb(), ud_limb(), ud_limb(), ud_limb());
    u_set(UD_SB, ud_limb(), ud_limb(), ud_limb(), ud_limb());
    if n % 5 == 0 {
        u_copy(UD_SB, UD_SA);
    }
    ud_bytes(UD_SA, 0);
    ud_bytes(UD_SB, 1);
    // 1: the sum and its carry; then d < a exactly on a carry.
    let c = u_add(UD_SD, UD_SA, UD_SB);
    let rc = ref_add();
    if c != rc || ud_same(UD_SD) == 0 {
        ud_bad(1, n);
    }
    if c != (u_cmp(UD_SD, UD_SA) == 0) {
        ud_bad(2, n);
    }
    // 3: subtracting b again gives a, with the borrow equal to the carry.
    let w = u_sub(UD_SE, UD_SD, UD_SB);
    ud_bytes(UD_SA, 2);
    if w != c || ud_same(UD_SE) == 0 {
        ud_bad(3, n);
    }
    // 4: the difference and its borrow; the borrow is u_cmp(a, b) == 0.
    w = u_sub(UD_SD, UD_SA, UD_SB);
    let rw = ref_sub();
    if w != rw || ud_same(UD_SD) == 0 {
        ud_bad(4, n);
    }
    let o = u_cmp(UD_SA, UD_SB);
    if w != (o == 0) {
        ud_bad(5, n);
    }
    // 6: comparison against the reference, antisymmetric, 1 on equal limbs.
    if o != ref_cmp() || o + u_cmp(UD_SB, UD_SA) != 2 {
        ud_bad(6, n);
    }
    let eq = limb[UD_SA * 4] == limb[UD_SB * 4] && limb[UD_SA * 4 + 1] == limb[UD_SB * 4 + 1] && limb[UD_SA * 4 + 2] == limb[UD_SB * 4 + 2] && limb[UD_SA * 4 + 3] == limb[UD_SB * 4 + 3];
    if (o == 1) != eq {
        ud_bad(7, n);
    }
    // 8: d * m + c and its overflow.
    let m = ud_limb();
    let ca = ud_limb();
    u_copy(UD_SD, UD_SA);
    let ov = u_mul_small_add(UD_SD, m, ca);
    let rov = ref_mul_small_add(m, ca);
    if ov != rov || ud_same(UD_SD) == 0 {
        ud_bad(8, n);
    }
    // 9: add64 / sub64 on the low limbs with each carry in.
    let x = limb[UD_SA * 4];
    let y = limb[UD_SB * 4];
    let ci = n & 1;
    let s = add64(x, y, ci);
    let sc = u_carry;
    let back = sub64(s, y, ci);
    if back != x || u_carry != sc {
        ud_bad(9, n);
    }
    return 0;
}

fn main() -> u64 {
    let n = 20000;
    if argc() > 1 {
        n = 1000000;
    }
    ud_rng = 88172645463325252;
    let i = 0;
    while i < n fuel 1000000 {
        ud_case(i);
        i = i + 1;
    }
    put('u');
    put('2');
    put('5');
    put('6');
    put(':');
    put(' ');
    put_num(n);
    put(' ');
    put('c');
    put('a');
    put('s');
    put('e');
    put('s');
    put(',');
    put(' ');
    put_num(ud_fail);
    put(' ');
    put('f');
    put('a');
    put('i');
    put('l');
    put('e');
    put('d');
    put(10);
    flush();
    return ud_fail != 0;
}
