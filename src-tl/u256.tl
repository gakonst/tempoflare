// U256 as four u64 limbs, least significant first, in a pool of slots: a
// value is a slot number and every function takes slot numbers. This is the
// arithmetic base of the checker and the prover.
//
// Every function states what it guarantees, and the safety checker proves
// the part it can (tl0c/safety.tl): @total means no trap is reachable (no
// overflow, no out-of-bounds limb, no exhausted loop), @pre the slot bounds
// each caller must meet, @bound the worst-case steps. The arithmetic
// contracts below are properties the checker does not express; the
// differential driver src-tl/tests/u256_diff.tl checks each of them against
// an independent byte-wise reference on edge and random values:
//
//   add64(a, b, c) + 2^64 * u_carry == a + b + c
//   sub64(a, b, w) - 2^64 * u_carry == a - b - w
//   u_add returns 1 exactly when a + b >= 2^256, and then d < a
//   u_sub returns 1 exactly when a < b, which is u_cmp(a, b) == 0
//   u_sub(u_add(a, b), b) == a, with the carry equal to the borrow
//   u_cmp(a, b) + u_cmp(b, a) == 2, and 1 exactly when the limbs are equal
//   u_mul_small_add: d * m + c, returning 1 exactly when it is >= 2^256
//
// The limb operations use the adc, sbb and mulhi intrinsics: each is one
// machine instruction and none can trap except adc/sbb on a carry above 1,
// which @pre rules out.

// Slots 65600..65615 hold parse.tl's constants (CN_SLOT); 65616..65663 the
// DST's (dst/store.tl's SL_*).
const U_POOL = 65728;
const U_LIMBS = 262912;
const M32 = 4294967295;
const U64_MAX = 18446744073709551615;

var limb: [u64; U_LIMBS];
// The carry or borrow of the last limb operation: always 0 or 1, which the
// checker holds every store to.
@range(1) var u_carry: u64;

@total @bound(8) @pre(d < U_POOL) fn u_zero(d: u64) -> u64 {
    limb[d * 4] = 0;
    limb[d * 4 + 1] = 0;
    limb[d * 4 + 2] = 0;
    limb[d * 4 + 3] = 0;
    return 0;
}

@total @bound(8) @pre(d < U_POOL) fn u_set(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    limb[d * 4] = l0;
    limb[d * 4 + 1] = l1;
    limb[d * 4 + 2] = l2;
    limb[d * 4 + 3] = l3;
    return 0;
}

@total @bound(16) @pre(d < U_POOL && a < U_POOL) fn u_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        limb[d * 4 + i] = limb[a * 4 + i];
        i = i + 1;
    }
    return 0;
}

// a + b + c mod 2^64; the carry out goes to u_carry.
@total @bound(8) @pre(c <= 1) fn add64(a: u64, b: u64, c: u64) -> u64 {
    let s = adc(a, b, c);
    u_carry = carry();
    return s;
}

// a - b - w mod 2^64; the borrow out goes to u_carry.
@total @bound(8) @pre(w <= 1) fn sub64(a: u64, b: u64, w: u64) -> u64 {
    let s = sbb(a, b, w);
    u_carry = carry();
    return s;
}

// d = a + b mod 2^256; returns the carry (1 on overflow).
@total @bound(64) @pre(d < U_POOL && a < U_POOL && b < U_POOL) fn u_add(d: u64, a: u64, b: u64) -> u64 {
    u_carry = 0;
    let i = 0;
    while i < 4 fuel 4 {
        limb[d * 4 + i] = add64(limb[a * 4 + i], limb[b * 4 + i], u_carry);
        i = i + 1;
    }
    return u_carry;
}

// d = a - b mod 2^256; returns the borrow (1 on underflow).
@total @bound(64) @pre(d < U_POOL && a < U_POOL && b < U_POOL) fn u_sub(d: u64, a: u64, b: u64) -> u64 {
    u_carry = 0;
    let i = 0;
    while i < 4 fuel 4 {
        limb[d * 4 + i] = sub64(limb[a * 4 + i], limb[b * 4 + i], u_carry);
        i = i + 1;
    }
    return u_carry;
}

// 0 if a < b, 1 if a == b, 2 if a > b.
@total @bound(40) @pre(a < U_POOL && b < U_POOL) fn u_cmp(a: u64, b: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        let i = 3 - k;
        let x = limb[a * 4 + i];
        let y = limb[b * 4 + i];
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
        k = k + 1;
    }
    return 1;
}

// d = d * m + c mod 2^256; returns 1 on overflow. Each limb's high half is
// at most 2^64 - 2 (the most (2^64 - 1)^2 can carry), so adding the carry
// bit to it cannot wrap: wadd states that the sum is exact.
@total @bound(64) @pre(d < U_POOL) fn u_mul_small_add(d: u64, m: u64, c: u64) -> u64 {
    let hi = c;
    let i = 0;
    while i < 4 fuel 4 {
        let x = limb[d * 4 + i];
        let lo = adc(wmul(x, m), hi, 0);
        hi = wadd(mulhi(x, m), carry());
        limb[d * 4 + i] = lo;
        i = i + 1;
    }
    return hi != 0;
}

// "l3 l2 l1 l0", most significant limb first. It writes output, and a
// write may be retried, so it is neither @total nor usefully @bound.
@pre(a < U_POOL) @total fn u_put(a: u64) -> u64 {
    put_num(limb[a * 4 + 3]);
    put(' ');
    put_num(limb[a * 4 + 2]);
    put(' ');
    put_num(limb[a * 4 + 1]);
    put(' ');
    put_num(limb[a * 4]);
    return 0;
}
