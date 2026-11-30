// The rest of tempolang::num (src/num.rs) in tl0: U256 parse, divide by a
// small number and decimal output on top of u256.tl's limb pool, and I512
// (8 two's-complement limbs) with checked add, sub, neg and mul, compare,
// floor division by a u64 and decimal output, for the prover port
// (prover.tl). Build after rt.tl and u256.tl. A value is a slot of a pool,
// every function takes slot numbers, and checked operations return 1 on
// overflow where Rust returns None. Tested against tempolang::num by
// tests/selfhost_num.rs through src-tl/drivers/num.tl.

// The I512 pool: 2 * 4096 prover rows of 65 values, the prover's scratch
// row and 8 temporaries (W_SLOTS - 8 .. W_SLOTS - 1). num.tl uses the first
// four temporaries (I_T0..I_T3); I_T4..I_T7 are free for callers.
const W_SLOTS = 532560;
const W_LIMBS = 4260480;
const I_T0 = 532552;
const I_T1 = 532553;
const I_T2 = 532554;
const I_T3 = 532555;
const I_T4 = 532556;
const I_T5 = 532557;
const I_T6 = 532558;
const I_T7 = 532559;
// U256 scratch slot, the last of u256.tl's pool.
const U_TD = 65599;
const TOP_BIT = 9223372036854775808;

var w: [u64; W_LIMBS];
var n_prod: [u64; 16];
var n_digits: [u8; 200];
var m_hi: u64;

// ---- U256 ----

// NUM_WWORDS, NUM_UWORDS, NUM_WLIMBS7: guard bounds as named consts (check0 reads a const, not an expression, in a condition).
const NUM_WWORDS = W_LIMBS / 8;
const NUM_UWORDS = U_LIMBS / 4;
const NUM_WLIMBS7 = W_LIMBS - 7;

@total fn u_is_zero(a: u64) -> u64 {
    if a >= NUM_UWORDS {
        rt_fatal(1);
    }
    return (limb[a * 4] | limb[a * 4 + 1] | limb[a * 4 + 2] | limb[a * 4 + 3]) == 0;
}

// d = a / k for 0 < k < 2^32; returns a % k (U256::divmod_small).
@pre(d < NUM_UWORDS && a < NUM_UWORDS) fn u_divmod32(d: u64, a: u64, k: u64) -> u64 {
    if k == 0 {
        rt_fatal(1);
    }
    let rem = 0;
    let i = 4;
    while i > 0 fuel 4 {
        i = i - 1;
        let x = limb[a * 4 + i];
        let cur = (rem << 32) | (x >> 32);
        let qh = cur / k;
        rem = cur % k;
        cur = (rem << 32) | (x & M32);
        let ql = cur / k;
        rem = cur % k;
        limb[d * 4 + i] = (qh << 32) | ql;
    }
    return rem;
}

// The value of digit c in radix, or 99.
@total fn n_digit(c: u64, radix: u64) -> u64 {
    let v = 99;
    if c >= '0' && c <= '9' {
        v = c - '0';
    } else if c >= 'a' && c <= 'z' {
        v = c - 'a' + 10;
    } else if c >= 'A' && c <= 'Z' {
        v = c - 'A' + 10;
    }
    if v >= radix {
        return 99;
    }
    return v;
}

@total fn n_skip_us(i: u64, e: u64) -> u64 {
    if e > MAX_SRC {
        rt_fatal(1);
    }
    while i < e && src[i] == '_' fuel MAX_SRC {
        i = i + 1;
    }
    return i;
}

// U256::parse of src[s..e] into slot d: decimal, or 0x / 0X / 0o / 0b,
// underscores anywhere (removed before the prefix is read). 1 if valid.
@total fn u_parse(d: u64, s: u64, e: u64) -> u64 {
    if e > MAX_SRC {
        rt_fatal(1);
    }
    if d >= U_POOL {
        rt_fatal(1);
    }
    u_zero(d);
    let i = n_skip_us(s, e);
    let radix = 10;
    if i < e && src[i] == '0' {
        let j = n_skip_us(i + 1, e);
        if j < e {
            if j >= MAX_SRC {
                rt_fatal(1);
            }
            let c = src[j];
            if c == 'x' || c == 'X' {
                radix = 16;
                i = j + 1;
            } else if c == 'o' {
                radix = 8;
                i = j + 1;
            } else if c == 'b' {
                radix = 2;
                i = j + 1;
            }
        }
    }
    let any = 0;
    while i < e fuel MAX_SRC {
        let c = src[i];
        if c != '_' {
            let v = n_digit(c, radix);
            if v == 99 {
                return 0;
            }
            if u_mul_small_add(d, radix, v) {
                return 0;
            }
            any = 1;
        }
        i = i + 1;
    }
    return any;
}

// Print the digits n_digits[0..n] most significant first.
@total fn n_put_digits(n: u64) -> u64 {
    if n > 200 {
        rt_fatal(1);
    }
    let i = n;
    let k = 0;
    while k < n fuel 200 {
        if i == 0 || i > 200 {
            rt_fatal(1);
        }
        i = i - 1;
        put(n_digits[i]);
        k = k + 1;
    }
    return 0;
}

// Display for U256: decimal.
@pre(a < U_POOL) fn u_put_dec(a: u64) -> u64 {
    u_copy(U_TD, a);
    let n = 0;
    while n < 80 fuel 80 {
        let dg = u_divmod32(U_TD, U_TD, 10);
        if dg >= 10 {
            rt_fatal(1);
        }
        n_digits[n] = '0' + dg;
        n = n + 1;
        if u_is_zero(U_TD) {
            break;
        }
    }
    return n_put_digits(n);
}

// ---- I512 ----

@total fn i_zero(d: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        if d >= NUM_WWORDS {
            rt_fatal(1);
        }
        w[d * 8 + i] = 0;
        i = i + 1;
    }
    return 0;
}

@total fn i_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        if a >= NUM_WWORDS || d >= NUM_WWORDS {
            rt_fatal(1);
        }
        w[d * 8 + i] = w[a * 8 + i];
        i = i + 1;
    }
    return 0;
}

// I512::from_u256 of limb-pool slot u.
@total fn i_from_u256(d: u64, u: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let v = 0;
        if i < 4 {
            if u >= NUM_UWORDS {
                rt_fatal(1);
            }
            v = limb[u * 4 + i];
        }
        if d >= NUM_WWORDS {
            rt_fatal(1);
        }
        w[d * 8 + i] = v;
        i = i + 1;
    }
    return 0;
}

// I512::from_i64(-1).
@total fn i_minus_one(d: u64) -> u64 {
    if d >= NUM_WWORDS {
        rt_fatal(1);
    }
    let i = 0;
    while i < 8 fuel 8 {
        w[d * 8 + i] = U64_MAX;
        i = i + 1;
    }
    return 0;
}

@total fn i_is_neg(a: u64) -> u64 {
    if a >= NUM_WWORDS {
        rt_fatal(1);
    }
    return w[a * 8 + 7] >> 63;
}

@total fn i_is_zero(a: u64) -> u64 {
    if a >= NUM_WWORDS {
        rt_fatal(1);
    }
    let o = a * 8;
    if o >= NUM_WLIMBS7 {
        rt_fatal(1);
    }
    return (w[o] | w[o + 1] | w[o + 2] | w[o + 3] | w[o + 4] | w[o + 5] | w[o + 6] | w[o + 7]) == 0;
}

@total fn i_is_pos(a: u64) -> u64 {
    return !i_is_neg(a) && !i_is_zero(a);
}

@total fn i_is_min(a: u64) -> u64 {
    let i = 0;
    while i < 7 fuel 7 {
        if a >= NUM_WWORDS {
            rt_fatal(1);
        }
        if w[a * 8 + i] != 0 {
            return 0;
        }
        i = i + 1;
    }
    if a >= NUM_WWORDS {
        rt_fatal(1);
    }
    return w[a * 8 + 7] == TOP_BIT;
}

// d = a + b mod 2^512 (d may be a or b).
@total fn i_wadd(d: u64, a: u64, b: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < 8 fuel 8 {
        if a >= NUM_WWORDS {
            rt_fatal(1);
        }
        let x = w[a * 8 + i];
        if b >= NUM_WWORDS {
            rt_fatal(1);
        }
        let s = wadd(x, w[b * 8 + i]);
        let c1 = s < x;
        let t = wadd(s, c);
        if d >= NUM_WWORDS {
            rt_fatal(1);
        }
        w[d * 8 + i] = t;
        c = c1 | (t < s);
        i = i + 1;
    }
    return 0;
}

// d = a - b mod 2^512.
@total fn i_wsub(d: u64, a: u64, b: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < 8 fuel 8 {
        if a >= NUM_WWORDS {
            rt_fatal(1);
        }
        let x = w[a * 8 + i];
        if b >= NUM_WWORDS {
            rt_fatal(1);
        }
        let y = w[b * 8 + i];
        let s = wsub(x, y);
        let c1 = x < y;
        let t = wsub(s, c);
        if d >= NUM_WWORDS {
            rt_fatal(1);
        }
        w[d * 8 + i] = t;
        c = c1 | (s < c);
        i = i + 1;
    }
    return 0;
}

// d = -a mod 2^512.
@total fn i_wneg(d: u64, a: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < 8 fuel 8 {
        if a >= NUM_WWORDS || d >= NUM_WWORDS {
            rt_fatal(1);
        }
        w[d * 8 + i] = sub64(0, w[a * 8 + i], c);
        c = u_carry;
        i = i + 1;
    }
    return 0;
}

// d = d + 1 mod 2^512.
@total fn i_inc(d: u64) -> u64 {
    if d >= NUM_WWORDS {
        rt_fatal(1);
    }
    let c = 1;
    let i = 0;
    while i < 8 && c != 0 fuel 8 {
        w[d * 8 + i] = add64(w[d * 8 + i], 0, c);
        c = u_carry;
        i = i + 1;
    }
    return 0;
}

// I512::checked_add: d = a + b; 1 on overflow (d is then garbage).
@total fn i_add(d: u64, a: u64, b: u64) -> u64 {
    let sa = i_is_neg(a);
    let sb = i_is_neg(b);
    i_wadd(d, a, b);
    return sa == sb && i_is_neg(d) != sa;
}

// I512::checked_sub.
@total fn i_sub(d: u64, a: u64, b: u64) -> u64 {
    let sa = i_is_neg(a);
    let sb = i_is_neg(b);
    i_wsub(d, a, b);
    return sa != sb && i_is_neg(d) != sa;
}

// I512::checked_neg: 1 for MIN.
@total fn i_neg(d: u64, a: u64) -> u64 {
    if i_is_min(a) {
        return 1;
    }
    i_wneg(d, a);
    return 0;
}

// d = |a| as an unsigned 512-bit number (2^511 for MIN).
@total fn i_mag(d: u64, a: u64) -> u64 {
    if i_is_neg(a) {
        return i_wneg(d, a);
    }
    return i_copy(d, a);
}

// The low half of a * b; the high half goes to m_hi.
@total fn mul64(a: u64, b: u64) -> u64 {
    let a0 = a & M32;
    let a1 = a >> 32;
    let b0 = b & M32;
    let b1 = b >> 32;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let mid = (p00 >> 32) + (p01 & M32) + (p10 & M32);
    m_hi = a1 * b1 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (p00 & M32) | (mid << 32);
}

// The number of limbs of a up to its top nonzero one.
fn i_len(a: u64) -> u64 {
    let n = 8;
    while n > 0 && w[a * 8 + n - 1] == 0 fuel 8 {
        n = n - 1;
    }
    return n;
}

// 1 if a fits an i64 (limbs 1..7 sign-extend limb 0).
@total fn i_fits64(a: u64) -> u64 {
    let fill = 0;
    if a >= NUM_WWORDS {
        rt_fatal(1);
    }
    if w[a * 8] >> 63 {
        fill = U64_MAX;
    }
    let i = 1;
    while i < 8 fuel 8 {
        if w[a * 8 + i] != fill {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// d = a * b for a, b fitting an i64: the product fits 127 bits.
@total fn i_mul_small(d: u64, a: u64, b: u64) -> u64 {
    if a >= NUM_WWORDS {
        rt_fatal(1);
    }
    let x = w[a * 8];
    if b >= NUM_WWORDS {
        rt_fatal(1);
    }
    let y = w[b * 8];
    let sa = x >> 63;
    let sb = y >> 63;
    if sa {
        x = wsub(0, x);
    }
    if sb {
        y = wsub(0, y);
    }
    let lo = mul64(x, y);
    let hi = m_hi;
    let fill = 0;
    if sa != sb && (lo != 0 || hi != 0) {
        let nz = lo != 0;
        lo = wsub(0, lo);
        hi = wsub(wsub(0, hi), nz);
        fill = U64_MAX;
    }
    if d >= NUM_WWORDS {
        rt_fatal(1);
    }
    w[d * 8] = lo;
    w[d * 8 + 1] = hi;
    let i = 2;
    while i < 8 fuel 8 {
        w[d * 8 + i] = fill;
        i = i + 1;
    }
    return 0;
}

// I512::checked_mul: d = a * b; 1 on overflow.
@total fn i_mul(d: u64, a: u64, b: u64) -> u64 {
    if i_fits64(a) && i_fits64(b) {
        return i_mul_small(d, a, b);
    }
    let neg = i_is_neg(a) != i_is_neg(b);
    i_mag(I_T0, a);
    i_mag(I_T1, b);
    let i = 0;
    while i < 16 fuel 16 {
        n_prod[i] = 0;
        i = i + 1;
    }
    let na = i_len(I_T0);
    let nb = i_len(I_T1);
    i = 0;
    if na > 8 {
        rt_fatal(1);
    }
    while i < na fuel 8 {
        let x = w[I_T0 * 8 + i];
        if x != 0 {
            let carry = 0;
            let j = 0;
            if nb > 8 {
                rt_fatal(1);
            }
            while j < nb fuel 8 {
                let lo = mul64(x, w[I_T1 * 8 + j]);
                let hi = m_hi;
                let s = add64(n_prod[i + j], lo, 0);
                let c1 = u_carry;
                s = add64(s, carry, 0);
                n_prod[i + j] = s;
                let c2 = u_carry;
                if c1 > 1 || c2 > 1 {
                    rt_fatal(1);
                }
                let cc = c1 + c2;
                if hi > U64_MAX - cc {
                    rt_fatal(1);
                }
                carry = hi + cc;
                j = j + 1;
            }
            let k = i + nb;
            while carry != 0 && k < 16 fuel 16 {
                n_prod[k] = add64(n_prod[k], carry, 0);
                carry = u_carry;
                k = k + 1;
            }
        }
        i = i + 1;
    }
    i = 8;
    while i < 16 fuel 8 {
        if n_prod[i] != 0 {
            return 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        w[I_T2 * 8 + i] = n_prod[i];
        i = i + 1;
    }
    if neg {
        if i_is_neg(I_T2) {
            if i_is_min(I_T2) {
                i_copy(d, I_T2);
                return 0;
            }
            return 1;
        }
        i_wneg(d, I_T2);
        return 0;
    }
    if i_is_neg(I_T2) {
        return 1;
    }
    i_copy(d, I_T2);
    return 0;
}

// 0 if a < b, 1 if a == b, 2 if a > b.
@pre(a < NUM_WWORDS && b < NUM_WWORDS) fn i_cmp(a: u64, b: u64) -> u64 {
    let na = i_is_neg(a);
    let nb = i_is_neg(b);
    if na && !nb {
        return 0;
    }
    if nb && !na {
        return 2;
    }
    let i = 8;
    while i > 0 fuel 8 {
        i = i - 1;
        let x = w[a * 8 + i];
        let y = w[b * 8 + i];
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
    }
    return 1;
}

// q = m / k as unsigned 512-bit numbers, k > 0; returns m % k
// (I512::divmod_mag). Half-limb long division when k < 2^32, else bit by
// bit from the top nonzero limb.
fn i_divmod(q: u64, m: u64, k: u64) -> u64 {
    if k == 0 {
        rt_fatal(1);
    }
    let rem = 0;
    let i = 8;
    if k <= M32 {
        while i > 0 fuel 8 {
            i = i - 1;
            let x = w[m * 8 + i];
            let cur = (rem << 32) | (x >> 32);
            let qh = cur / k;
            rem = cur % k;
            cur = (rem << 32) | (x & M32);
            let ql = cur / k;
            rem = cur % k;
            w[q * 8 + i] = (qh << 32) | ql;
        }
        return rem;
    }
    while i > 0 fuel 8 {
        i = i - 1;
        let x = w[m * 8 + i];
        if rem == 0 && x == 0 {
            w[q * 8 + i] = 0;
        } else {
            let qv = 0;
            let b = 64;
            while b > 0 fuel 64 {
                b = b - 1;
                let top = rem >> 63;
                rem = (rem << 1) | ((x >> b) & 1);
                qv = qv << 1;
                if top == 1 {
                    if rem >= k {
                        rt_fatal(1);
                    }
                    let dk = k - rem;
                    if dk == 0 {
                        rt_fatal(1);
                    }
                    rem = (U64_MAX - dk) + 1;
                    qv = qv | 1;
                } else if rem >= k {
                    rem = rem - k;
                    qv = qv | 1;
                }
            }
            w[q * 8 + i] = qv;
        }
    }
    return rem;
}

// I512::div_floor_u64: d = floor(a / k) for k > 0.
fn i_div_floor(d: u64, a: u64, k: u64) -> u64 {
    let neg = i_is_neg(a);
    i_mag(I_T3, a);
    let rem = i_divmod(I_T3, I_T3, k);
    if neg {
        if rem != 0 {
            i_inc(I_T3);
        }
        return i_wneg(d, I_T3);
    }
    return i_copy(d, I_T3);
}

// 1 if a fits an i128 (I512::to_i128 is Some); its limbs are then w[a*8],
// w[a*8+1].
@total fn i_fits128(a: u64) -> u64 {
    let fill = 0;
    if a >= NUM_WWORDS {
        rt_fatal(1);
    }
    if w[a * 8 + 1] >> 63 {
        fill = U64_MAX;
    }
    let i = 2;
    while i < 8 fuel 8 {
        if w[a * 8 + i] != fill {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// I512::abs_u256 into limb-pool slot u: 1 if it fits.
@total fn i_abs_u256(u: u64, a: u64) -> u64 {
    i_mag(I_T3, a);
    let i = 4;
    while i < 8 fuel 8 {
        if w[I_T3 * 8 + i] != 0 {
            return 0;
        }
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        if u >= NUM_UWORDS {
            rt_fatal(1);
        }
        limb[u * 4 + i] = w[I_T3 * 8 + i];
        i = i + 1;
    }
    return 1;
}

// Display for I512: decimal with a leading - when negative.
fn i_put_dec(a: u64) -> u64 {
    if i_is_neg(a) {
        put('-');
    }
    i_mag(I_T3, a);
    let n = 0;
    while n < 200 fuel 200 {
        let dg = i_divmod(I_T3, I_T3, 10);
        if dg >= 10 {
            rt_fatal(1);
        }
        n_digits[n] = '0' + dg;
        n = n + 1;
        if i_is_zero(I_T3) {
            break;
        }
    }
    return n_put_digits(n);
}
@halts("the compiler: a bad program or a full table stops it with its error code");
