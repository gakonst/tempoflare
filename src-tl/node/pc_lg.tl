// node pc_lg.tl: the arithmetic of the tl-ledger modules gen0 emits
// (src-tl/gen0.tl; the modules are node/pc_lg_<program>.tl). A word is
// four little-endian u64 limbs at an address, as exec/word.tl's; each
// function reads its sources before it writes its destination. Checked
// operations return 1 on the overflow, underflow or division by zero the
// tl-ledger checker proved impossible, which the module turns into
// LR_FAULT. Products and quotients use exec/word.tl.

@deterministic;

const LR_FAULT = 4294967295;

var lr_k: [u8; 32]; // one process-lifetime scratch word (constant operands)

@total @span(d, 32) fn lr_zero(d: u64) -> u64 {
    store64(d, 0);
    store64(d + 8, 0);
    store64(d + 16, 0);
    store64(d + 24, 0);
    return 0;
}

@total @span(d, 32) fn lr_set(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    store64(d, l0);
    store64(d + 8, l1);
    store64(d + 16, l2);
    store64(d + 24, l3);
    return 0;
}

@total @span(d, 32, a, 32) fn lr_copy(d: u64, a: u64) -> u64 {
    return lr_set(d, load64(a), load64(a + 8), load64(a + 16), load64(a + 24));
}

// 0 if a < b, 1 if a == b, 2 if a > b (interp.tl's u_cmp).
@total @span(a, 32, b, 32) fn lr_cmp(a: u64, b: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        let x = load64(a + (24 - 8 * k));
        let y = load64(b + (24 - 8 * k));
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

@total @span(a, 32) fn lr_iszero(a: u64) -> u64 {
    return viszero(a, 32);
}

// A bool cell's value from its stored word: 1 when nonzero (the
// reference's FromWord for bool is !word.is_zero()).
@total @span(d, 32) fn lr_bool(d: u64) -> u64 {
    if lr_iszero(d) == 0 {
        lr_set(d, 1, 0, 0, 0);
    }
    return 0;
}

// 1 when a is past 2^128 - 1 (a u128 cell's bound).
@total @span(a, 32) fn lr_hi128(a: u64) -> u64 {
    return (load64(a + 16) | load64(a + 24)) != 0;
}

// d = a + b; 1 on a carry out of 2^256.
@total @span(d, 32, a, 32, b, 32) fn lr_add(d: u64, a: u64, b: u64) -> u64 {
    let r0 = adc(load64(a), load64(b), 0);
    let r1 = adc(load64(a + 8), load64(b + 8), carry());
    let r2 = adc(load64(a + 16), load64(b + 16), carry());
    let r3 = adc(load64(a + 24), load64(b + 24), carry());
    let c = carry();
    lr_set(d, r0, r1, r2, r3);
    return c;
}

// d = a - b; 1 when b > a.
@total @span(d, 32, a, 32, b, 32) fn lr_sub(d: u64, a: u64, b: u64) -> u64 {
    let r0 = sbb(load64(a), load64(b), 0);
    let r1 = sbb(load64(a + 8), load64(b + 8), carry());
    let r2 = sbb(load64(a + 16), load64(b + 16), carry());
    let r3 = sbb(load64(a + 24), load64(b + 24), carry());
    let c = carry();
    lr_set(d, r0, r1, r2, r3);
    return c;
}

// d = a * b; 1 on a product past 2^256 - 1.
@total @span(d, 32, a, 32, b, 32) fn lr_mul(d: u64, a: u64, b: u64) -> u64 {
    let s = w_s();
    w_mulp_s(s, a, b, 1);
    let p = s + W_P;
    if (load64(p + 32) | load64(p + 40) | load64(p + 48) | load64(p + 56)) != 0 {
        return 1;
    }
    lr_copy(d, p);
    return 0;
}

@total @span(return, 32) fn lr_kw(c: u64) -> u64 {
    let k = bufaddr(lr_k);
    lr_set(k, c, 0, 0, 0);
    return k;
}

// d = a * c for a constant c < 2^64.
@total @span(d, 32, a, 32) fn lr_mulc(d: u64, a: u64, c: u64) -> u64 {
    return lr_mul(d, a, lr_kw(c));
}

// d = floor(a / b), b != 0 (the module checks it).
@total @span(d, 32, a, 32, b, 32) fn lr_div(d: u64, a: u64, b: u64) -> u64 {
    w_div(d, a, b);
    return 0;
}

// d = floor(a / c) for a constant c, 0 < c < 2^64.
@total @span(d, 32, a, 32) fn lr_divc(d: u64, a: u64, c: u64) -> u64 {
    w_div(d, a, lr_kw(c));
    return 0;
}
