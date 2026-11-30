// expect: exit 42
// x % d == 0 and x % d != 0 for a constant d that is not a power of two
// compile to a multiply by the inverse and a compare (odd and even d,
// imm32 and 64-bit limits) and agree with div on multiples, their
// neighbours and the largest multiple below 2^64, in if conditions, &&
// and || chains and values.
var g: [u64; 32];
fn v(i: u64) -> u64 { return g[i & 31]; }
fn t0(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x3 == 0;
    let c = x % 0x3 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x3 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x3 != 0 && b { f = f + 1; }
    if !b && x % 0x3 == 0 { f = f + 1; }
    if b || x % 0x3 != 0 { } else { f = f + 1; }
    return f;
}
fn t1(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x5 == 0;
    let c = x % 0x5 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x5 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x5 != 0 && b { f = f + 1; }
    if !b && x % 0x5 == 0 { f = f + 1; }
    if b || x % 0x5 != 0 { } else { f = f + 1; }
    return f;
}
fn t2(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x6 == 0;
    let c = x % 0x6 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x6 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x6 != 0 && b { f = f + 1; }
    if !b && x % 0x6 == 0 { f = f + 1; }
    if b || x % 0x6 != 0 { } else { f = f + 1; }
    return f;
}
fn t3(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x7 == 0;
    let c = x % 0x7 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x7 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x7 != 0 && b { f = f + 1; }
    if !b && x % 0x7 == 0 { f = f + 1; }
    if b || x % 0x7 != 0 { } else { f = f + 1; }
    return f;
}
fn t4(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0xa == 0;
    let c = x % 0xa != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0xa == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0xa != 0 && b { f = f + 1; }
    if !b && x % 0xa == 0 { f = f + 1; }
    if b || x % 0xa != 0 { } else { f = f + 1; }
    return f;
}
fn t5(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0xc == 0;
    let c = x % 0xc != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0xc == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0xc != 0 && b { f = f + 1; }
    if !b && x % 0xc == 0 { f = f + 1; }
    if b || x % 0xc != 0 { } else { f = f + 1; }
    return f;
}
fn t6(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x13 == 0;
    let c = x % 0x13 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x13 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x13 != 0 && b { f = f + 1; }
    if !b && x % 0x13 == 0 { f = f + 1; }
    if b || x % 0x13 != 0 { } else { f = f + 1; }
    return f;
}
fn t7(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x64 == 0;
    let c = x % 0x64 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x64 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x64 != 0 && b { f = f + 1; }
    if !b && x % 0x64 == 0 { f = f + 1; }
    if b || x % 0x64 != 0 { } else { f = f + 1; }
    return f;
}
fn t8(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x98 == 0;
    let c = x % 0x98 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x98 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x98 != 0 && b { f = f + 1; }
    if !b && x % 0x98 == 0 { f = f + 1; }
    if b || x % 0x98 != 0 { } else { f = f + 1; }
    return f;
}
fn t9(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x130 == 0;
    let c = x % 0x130 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x130 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x130 != 0 && b { f = f + 1; }
    if !b && x % 0x130 == 0 { f = f + 1; }
    if b || x % 0x130 != 0 { } else { f = f + 1; }
    return f;
}
fn t10(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x281 == 0;
    let c = x % 0x281 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x281 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x281 != 0 && b { f = f + 1; }
    if !b && x % 0x281 == 0 { f = f + 1; }
    if b || x % 0x281 != 0 { } else { f = f + 1; }
    return f;
}
fn t11(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x3e8 == 0;
    let c = x % 0x3e8 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x3e8 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x3e8 != 0 && b { f = f + 1; }
    if !b && x % 0x3e8 == 0 { f = f + 1; }
    if b || x % 0x3e8 != 0 { } else { f = f + 1; }
    return f;
}
fn t12(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0xf0 == 0;
    let c = x % 0xf0 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0xf0 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0xf0 != 0 && b { f = f + 1; }
    if !b && x % 0xf0 == 0 { f = f + 1; }
    if b || x % 0xf0 != 0 { } else { f = f + 1; }
    return f;
}
fn t13(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0xf4240 == 0;
    let c = x % 0xf4240 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0xf4240 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0xf4240 != 0 && b { f = f + 1; }
    if !b && x % 0xf4240 == 0 { f = f + 1; }
    if b || x % 0xf4240 != 0 { } else { f = f + 1; }
    return f;
}
fn t14(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x444444 == 0;
    let c = x % 0x444444 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x444444 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x444444 != 0 && b { f = f + 1; }
    if !b && x % 0x444444 == 0 { f = f + 1; }
    if b || x % 0x444444 != 0 { } else { f = f + 1; }
    return f;
}
fn t15(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x7fffffff == 0;
    let c = x % 0x7fffffff != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x7fffffff == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x7fffffff != 0 && b { f = f + 1; }
    if !b && x % 0x7fffffff == 0 { f = f + 1; }
    if b || x % 0x7fffffff != 0 { } else { f = f + 1; }
    return f;
}
fn t16(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x80000003 == 0;
    let c = x % 0x80000003 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x80000003 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x80000003 != 0 && b { f = f + 1; }
    if !b && x % 0x80000003 == 0 { f = f + 1; }
    if b || x % 0x80000003 != 0 { } else { f = f + 1; }
    return f;
}
fn t17(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x100000001 == 0;
    let c = x % 0x100000001 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x100000001 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x100000001 != 0 && b { f = f + 1; }
    if !b && x % 0x100000001 == 0 { f = f + 1; }
    if b || x % 0x100000001 != 0 { } else { f = f + 1; }
    return f;
}
fn t18(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x70000000000 == 0;
    let c = x % 0x70000000000 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x70000000000 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x70000000000 != 0 && b { f = f + 1; }
    if !b && x % 0x70000000000 == 0 { f = f + 1; }
    if b || x % 0x70000000000 != 0 { } else { f = f + 1; }
    return f;
}
fn t19(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x4000000000000001 == 0;
    let c = x % 0x4000000000000001 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x4000000000000001 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x4000000000000001 != 0 && b { f = f + 1; }
    if !b && x % 0x4000000000000001 == 0 { f = f + 1; }
    if b || x % 0x4000000000000001 != 0 { } else { f = f + 1; }
    return f;
}
fn t20(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x6000000000000000 == 0;
    let c = x % 0x6000000000000000 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x6000000000000000 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x6000000000000000 != 0 && b { f = f + 1; }
    if !b && x % 0x6000000000000000 == 0 { f = f + 1; }
    if b || x % 0x6000000000000000 != 0 { } else { f = f + 1; }
    return f;
}
fn t21(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x7fffffffffffffff == 0;
    let c = x % 0x7fffffffffffffff != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x7fffffffffffffff == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x7fffffffffffffff != 0 && b { f = f + 1; }
    if !b && x % 0x7fffffffffffffff == 0 { f = f + 1; }
    if b || x % 0x7fffffffffffffff != 0 { } else { f = f + 1; }
    return f;
}
fn t22(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x5555555555555556 == 0;
    let c = x % 0x5555555555555556 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x5555555555555556 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x5555555555555556 != 0 && b { f = f + 1; }
    if !b && x % 0x5555555555555556 == 0 { f = f + 1; }
    if b || x % 0x5555555555555556 != 0 { } else { f = f + 1; }
    return f;
}
fn t23(x: u64, dv: u64) -> u64 {
    let b = x % dv == 0;
    let a = x % 0x2c00000000000 == 0;
    let c = x % 0x2c00000000000 != 0;
    let f = 0;
    if a != b { f = f + 1; }
    if c == b { f = f + 1; }
    if x % 0x2c00000000000 == 0 { if !b { f = f + 1; } } else { if b { f = f + 1; } }
    if x % 0x2c00000000000 != 0 && b { f = f + 1; }
    if !b && x % 0x2c00000000000 == 0 { f = f + 1; }
    if b || x % 0x2c00000000000 != 0 { } else { f = f + 1; }
    return f;
}
fn main() -> u64 {
    let f = 0;
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x2;
    g[3] = 0x3;
    g[4] = 0x4;
    g[5] = 0x6;
    g[6] = 0x9;
    g[7] = 0xffffffffffffffff;
    g[8] = 0xfffffffffffffffe;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffffe;
    g[12] = 0x7fffffffffffffff;
    g[13] = 0x64d94a354580711b;
    g[14] = 0xe60922ca8aba63ed;
    g[15] = 0xdce6e87db54807bf;
    g[16] = 0x6bb92d99f5668744;
    g[17] = 0x8c36986f1b73d1c8;
    g[18] = 0x9a17fb4a992f1719;
    g[19] = 0x98cd2531fc966c7;
    g[20] = 0x933253b2fa79a637;
    let i0 = 0;
    while i0 < 21 fuel 21 {
        f = f + t0(v(i0), v(31) + 0x3);
        i0 = i0 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x4;
    g[3] = 0x5;
    g[4] = 0x6;
    g[5] = 0xa;
    g[6] = 0xf;
    g[7] = 0xffffffffffffffff;
    g[8] = 0xfffffffffffffffe;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffffd;
    g[12] = 0x7ffffffffffffffe;
    g[13] = 0x38538db5edb4d8bf;
    g[14] = 0x9e368d31f034fd30;
    g[15] = 0x63a0b4de0dec7c13;
    g[16] = 0x2b64f2803dc5e128;
    g[17] = 0xa96be806bae6dd1d;
    g[18] = 0x4ccd939d078daa7;
    g[19] = 0x907847ebb944c456;
    g[20] = 0x29bf213a1b391a25;
    let i1 = 0;
    while i1 < 21 fuel 21 {
        f = f + t1(v(i1), v(31) + 0x5);
        i1 = i1 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x5;
    g[3] = 0x6;
    g[4] = 0x7;
    g[5] = 0xc;
    g[6] = 0x12;
    g[7] = 0xfffffffffffffffc;
    g[8] = 0xfffffffffffffffb;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffffe;
    g[12] = 0x7fffffffffffffff;
    g[13] = 0xfffffffffffffffd;
    g[14] = 0x28b4787fef790550;
    g[15] = 0x5fb7ab5b3b32eb66;
    g[16] = 0x97b590e95a7483cd;
    g[17] = 0xa1d6775e2c4adc0a;
    g[18] = 0x67e548bf39383db0;
    g[19] = 0x7a494434796845ba;
    g[20] = 0xfc8808489bd3f6ae;
    g[21] = 0x399f62c4061bc96c;
    let i2 = 0;
    while i2 < 22 fuel 22 {
        f = f + t2(v(i2), v(31) + 0x6);
        i2 = i2 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x6;
    g[3] = 0x7;
    g[4] = 0x8;
    g[5] = 0xe;
    g[6] = 0x15;
    g[7] = 0xfffffffffffffffe;
    g[8] = 0xfffffffffffffffd;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7fffffffffffffff;
    g[12] = 0x8000000000000000;
    g[13] = 0xffffffffffffffff;
    g[14] = 0x4a847d128704f689;
    g[15] = 0xee47bbaf4c3891c2;
    g[16] = 0x9ed1262c5e240a27;
    g[17] = 0x662cb09944a91d0;
    g[18] = 0xdff8a698342b682f;
    g[19] = 0x2dce0c0430c5dd8a;
    g[20] = 0xf3f343cb7aac4277;
    g[21] = 0xe39d7fff96575a47;
    let i3 = 0;
    while i3 < 22 fuel 22 {
        f = f + t3(v(i3), v(31) + 0x7);
        i3 = i3 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x9;
    g[3] = 0xa;
    g[4] = 0xb;
    g[5] = 0x14;
    g[6] = 0x1e;
    g[7] = 0xfffffffffffffffa;
    g[8] = 0xfffffffffffffff9;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffff8;
    g[12] = 0x7ffffffffffffff9;
    g[13] = 0xfffffffffffffffb;
    g[14] = 0xd71834cbd9ae62d;
    g[15] = 0x335480a97379d0e9;
    g[16] = 0x502c42aa471a44ce;
    g[17] = 0x7b1fe01cee1c181c;
    g[18] = 0xd6369573cedbfd96;
    g[19] = 0xdc09a4a5770ac592;
    g[20] = 0x28a96babf28cb0a;
    g[21] = 0x7b91699868810b06;
    let i4 = 0;
    while i4 < 22 fuel 22 {
        f = f + t4(v(i4), v(31) + 0xa);
        i4 = i4 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0xb;
    g[3] = 0xc;
    g[4] = 0xd;
    g[5] = 0x18;
    g[6] = 0x24;
    g[7] = 0xfffffffffffffffc;
    g[8] = 0xfffffffffffffffb;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffff8;
    g[12] = 0x7ffffffffffffff9;
    g[13] = 0xfffffffffffffffd;
    g[14] = 0x1fd8520b363d7586;
    g[15] = 0x1bc098d8a80501f8;
    g[16] = 0x2a42c0df02f25f77;
    g[17] = 0x9a9d931909f24f28;
    g[18] = 0x87a7bbe734eb88cc;
    g[19] = 0xd27181b8077c7b58;
    g[20] = 0x1f19d1afbe4118c4;
    g[21] = 0x8321c4e3debe261c;
    let i5 = 0;
    while i5 < 22 fuel 22 {
        f = f + t5(v(i5), v(31) + 0xc);
        i5 = i5 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x12;
    g[3] = 0x13;
    g[4] = 0x14;
    g[5] = 0x26;
    g[6] = 0x39;
    g[7] = 0xffffffffffffffef;
    g[8] = 0xffffffffffffffee;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7fffffffffffffee;
    g[12] = 0x7fffffffffffffef;
    g[13] = 0xfffffffffffffff0;
    g[14] = 0x75cea9f4c716e9e4;
    g[15] = 0xeafec5f5dad96df8;
    g[16] = 0x2050d874e93cda19;
    g[17] = 0x7bcb755ad8ac0d8d;
    g[18] = 0x27b59baaf82990b3;
    g[19] = 0x4270f7eaff81be1c;
    g[20] = 0x724f357c4c7d578c;
    g[21] = 0x2c17cbe841a5044b;
    let i6 = 0;
    while i6 < 22 fuel 22 {
        f = f + t6(v(i6), v(31) + 0x13);
        i6 = i6 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x63;
    g[3] = 0x64;
    g[4] = 0x65;
    g[5] = 0xc8;
    g[6] = 0x12c;
    g[7] = 0xfffffffffffffff0;
    g[8] = 0xffffffffffffffef;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffff8;
    g[12] = 0x7ffffffffffffff9;
    g[13] = 0xfffffffffffffff1;
    g[14] = 0xf84636e0d772c441;
    g[15] = 0x19343ef7c2be7a41;
    g[16] = 0xd7de262c12af2874;
    g[17] = 0xfc3c0c77269b1f47;
    g[18] = 0xcadb9799f7399f5c;
    g[19] = 0x77741d81f91921c8;
    g[20] = 0xdae0d298c46422d8;
    g[21] = 0x4c37ea2e370ad0c4;
    let i7 = 0;
    while i7 < 22 fuel 22 {
        f = f + t7(v(i7), v(31) + 0x64);
        i7 = i7 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x97;
    g[3] = 0x98;
    g[4] = 0x99;
    g[5] = 0x130;
    g[6] = 0x1c8;
    g[7] = 0xffffffffffffff90;
    g[8] = 0xffffffffffffff8f;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7fffffffffffffc8;
    g[12] = 0x7fffffffffffffc9;
    g[13] = 0xffffffffffffff91;
    g[14] = 0xfd32b66d9571d554;
    g[15] = 0x2b99c836fd2f983f;
    g[16] = 0x8d7f464190cd6dfd;
    g[17] = 0x57b97ffccef2fdc1;
    g[18] = 0xa93a57f151ddb1f0;
    g[19] = 0x248a421a4fdbe530;
    g[20] = 0x7554f163deb7fd8;
    g[21] = 0x6f26c60c73f12e30;
    let i8 = 0;
    while i8 < 22 fuel 22 {
        f = f + t8(v(i8), v(31) + 0x98);
        i8 = i8 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x12f;
    g[3] = 0x130;
    g[4] = 0x131;
    g[5] = 0x260;
    g[6] = 0x390;
    g[7] = 0xffffffffffffff90;
    g[8] = 0xffffffffffffff8f;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7fffffffffffff30;
    g[12] = 0x7fffffffffffff31;
    g[13] = 0xffffffffffffff91;
    g[14] = 0x6908111062f11fc2;
    g[15] = 0x3e8cc549027b3133;
    g[16] = 0xb61a5a15f8ba0fd2;
    g[17] = 0xd192d86cf408dcf4;
    g[18] = 0x68edf495d0f44c30;
    g[19] = 0xaada250ecaef86f0;
    g[20] = 0x50466f84ed867990;
    g[21] = 0xbbb19e819f508910;
    let i9 = 0;
    while i9 < 22 fuel 22 {
        f = f + t9(v(i9), v(31) + 0x130);
        i9 = i9 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x280;
    g[3] = 0x281;
    g[4] = 0x282;
    g[5] = 0x502;
    g[6] = 0x783;
    g[7] = 0xffffffffffffffff;
    g[8] = 0xfffffffffffffffe;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffebf;
    g[12] = 0x7ffffffffffffec0;
    g[13] = 0xe9e7866d4b87343f;
    g[14] = 0xe15ebf0059b9ec2e;
    g[15] = 0xdd2c23ae98676ad5;
    g[16] = 0xfad081f62a21c883;
    g[17] = 0x43e200283f865315;
    g[18] = 0x3027d2b8b49d5fe1;
    g[19] = 0xcf5c7c9a2e0a2e8d;
    g[20] = 0xfb873794e0972574;
    let i10 = 0;
    while i10 < 21 fuel 21 {
        f = f + t10(v(i10), v(31) + 0x281);
        i10 = i10 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x3e7;
    g[3] = 0x3e8;
    g[4] = 0x3e9;
    g[5] = 0x7d0;
    g[6] = 0xbb8;
    g[7] = 0xfffffffffffffd98;
    g[8] = 0xfffffffffffffd97;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffcd8;
    g[12] = 0x7ffffffffffffcd9;
    g[13] = 0xfffffffffffffd99;
    g[14] = 0x4437317177ae4bf6;
    g[15] = 0xf7a3de3adbbf1693;
    g[16] = 0x565323ed228a1fd;
    g[17] = 0xfd62ab72c8e1d901;
    g[18] = 0xf5e0e258c266ba78;
    g[19] = 0x384ae6d2c083c618;
    g[20] = 0x62c518c0b242fcf8;
    g[21] = 0x17fcfd40d0d593a0;
    let i11 = 0;
    while i11 < 22 fuel 22 {
        f = f + t11(v(i11), v(31) + 0x3e8);
        i11 = i11 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0xef;
    g[3] = 0xf0;
    g[4] = 0xf1;
    g[5] = 0x1e0;
    g[6] = 0x2d0;
    g[7] = 0xfffffffffffffff0;
    g[8] = 0xffffffffffffffef;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7fffffffffffff80;
    g[12] = 0x7fffffffffffff81;
    g[13] = 0xfffffffffffffff1;
    g[14] = 0x327e0bdefc53426c;
    g[15] = 0x55471f4b46219e18;
    g[16] = 0xc1b6bff0b511c3b0;
    g[17] = 0x1169d23c5263097f;
    g[18] = 0x4b4bf1c6ea502eb0;
    g[19] = 0xc0b81e3e0ba73470;
    g[20] = 0xc62403092d0c0c00;
    g[21] = 0xb951f3a83836b390;
    let i12 = 0;
    while i12 < 22 fuel 22 {
        f = f + t12(v(i12), v(31) + 0xf0);
        i12 = i12 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0xf423f;
    g[3] = 0xf4240;
    g[4] = 0xf4241;
    g[5] = 0x1e8480;
    g[6] = 0x2dc6c0;
    g[7] = 0xfffffffffff79540;
    g[8] = 0xfffffffffff7953f;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffff42980;
    g[12] = 0x7ffffffffff42981;
    g[13] = 0xfffffffffff79541;
    g[14] = 0x102a47d08b8a2a3f;
    g[15] = 0x77c23432caea79f3;
    g[16] = 0x79dd53b3ff195474;
    g[17] = 0x9c27f29669fae717;
    g[18] = 0x22ba87e0f82f3800;
    g[19] = 0x4a34ed7536162980;
    g[20] = 0x9404137708fcd340;
    g[21] = 0x89064c2378f0bb40;
    let i13 = 0;
    while i13 < 22 fuel 22 {
        f = f + t13(v(i13), v(31) + 0xf4240);
        i13 = i13 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x444443;
    g[3] = 0x444444;
    g[4] = 0x444445;
    g[5] = 0x888888;
    g[6] = 0xcccccc;
    g[7] = 0xffffffffffff0000;
    g[8] = 0xfffffffffffeffff;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7fffffffffff8000;
    g[12] = 0x7fffffffffff8001;
    g[13] = 0xffffffffffff0001;
    g[14] = 0xbcc63925f3b9c617;
    g[15] = 0x6ff8cc8d52c26979;
    g[16] = 0xa0212a07bb80edf0;
    g[17] = 0x93346535f93b56e0;
    g[18] = 0x22a6f50e9d4f1300;
    g[19] = 0xfe037edacdd57c84;
    g[20] = 0xdd8466566c6598dc;
    g[21] = 0x92771ffa3b8a1df8;
    let i14 = 0;
    while i14 < 22 fuel 22 {
        f = f + t14(v(i14), v(31) + 0x444444);
        i14 = i14 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x7ffffffe;
    g[3] = 0x7fffffff;
    g[4] = 0x80000000;
    g[5] = 0xfffffffe;
    g[6] = 0x17ffffffd;
    g[7] = 0xfffffffffffffffc;
    g[8] = 0xfffffffffffffffb;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffffffffffffe;
    g[12] = 0x7fffffffffffffff;
    g[13] = 0xfffffffffffffffd;
    g[14] = 0x1f8e70f129150af8;
    g[15] = 0x5b09ac8ec0b259b0;
    g[16] = 0xafcc3ea601504091;
    g[17] = 0xc62a380d8eb44295;
    g[18] = 0x258f86a6b4e0f2b2;
    g[19] = 0xea973cb82ad1868c;
    g[20] = 0xca69283d6b2daf82;
    g[21] = 0xdfcfa949c060ad69;
    let i15 = 0;
    while i15 < 22 fuel 22 {
        f = f + t15(v(i15), v(31) + 0x7fffffff);
        i15 = i15 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x80000002;
    g[3] = 0x80000003;
    g[4] = 0x80000004;
    g[5] = 0x100000006;
    g[6] = 0x180000009;
    g[7] = 0xffffffffffffffdc;
    g[8] = 0xffffffffffffffdb;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7fffffffffffffee;
    g[12] = 0x7fffffffffffffef;
    g[13] = 0xffffffffffffffdd;
    g[14] = 0x81974c693a8597ce;
    g[15] = 0x662d20991169829d;
    g[16] = 0x5d14c9c715315dfb;
    g[17] = 0xc2fa5a32b4fd4a32;
    g[18] = 0x3c9efefc6bb9f9e2;
    g[19] = 0x148493677b1b746a;
    g[20] = 0xa51c3042dea9217a;
    g[21] = 0xa30e70add256a3fc;
    let i16 = 0;
    while i16 < 22 fuel 22 {
        f = f + t16(v(i16), v(31) + 0x80000003);
        i16 = i16 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x100000000;
    g[3] = 0x100000001;
    g[4] = 0x100000002;
    g[5] = 0x200000002;
    g[6] = 0x300000003;
    g[7] = 0xffffffffffffffff;
    g[8] = 0xfffffffffffffffe;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7fffffff7fffffff;
    g[12] = 0x7fffffff80000000;
    g[13] = 0x7c3e11131ffa4804;
    g[14] = 0x28b9d0c7783a6a00;
    g[15] = 0x481ee5fc2f189268;
    g[16] = 0xb6b3ee30ca7aa29b;
    g[17] = 0x44bd3f5b44bd3f5b;
    g[18] = 0xbab01552bab01552;
    g[19] = 0x66f1e36666f1e366;
    g[20] = 0x6baf8c8a6baf8c8a;
    let i17 = 0;
    while i17 < 21 fuel 21 {
        f = f + t17(v(i17), v(31) + 0x100000001);
        i17 = i17 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x6ffffffffff;
    g[3] = 0x70000000000;
    g[4] = 0x70000000001;
    g[5] = 0xe0000000000;
    g[6] = 0x150000000000;
    g[7] = 0xffffff0000000000;
    g[8] = 0xfffffeffffffffff;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffffc0000000000;
    g[12] = 0x7ffffc0000000001;
    g[13] = 0xffffff0000000001;
    g[14] = 0xbc7ac749b6e0520d;
    g[15] = 0x660b220a3a71dc57;
    g[16] = 0x68cc7330dbe24667;
    g[17] = 0x4826d98e523aa128;
    g[18] = 0x407c0d0000000000;
    g[19] = 0x2b57000000000000;
    g[20] = 0x3207590000000000;
    g[21] = 0x1432670000000000;
    let i18 = 0;
    while i18 < 22 fuel 22 {
        f = f + t18(v(i18), v(31) + 0x70000000000);
        i18 = i18 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x4000000000000000;
    g[3] = 0x4000000000000001;
    g[4] = 0x4000000000000002;
    g[5] = 0x8000000000000002;
    g[6] = 0xc000000000000003;
    g[7] = 0xc000000000000003;
    g[8] = 0xc000000000000002;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x4000000000000001;
    g[12] = 0x4000000000000002;
    g[13] = 0xc000000000000004;
    g[14] = 0xab9d1ef0abfcdf1a;
    g[15] = 0x6b8d06641b9fe76c;
    g[16] = 0xc6c3d9b33f9eb54c;
    g[17] = 0x1bb26f76970fb4a9;
    g[18] = 0x8000000000000002;
    g[19] = 0x4000000000000001;
    g[20] = 0x4000000000000001;
    g[21] = 0x0;
    let i19 = 0;
    while i19 < 22 fuel 22 {
        f = f + t19(v(i19), v(31) + 0x4000000000000001);
        i19 = i19 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x5fffffffffffffff;
    g[3] = 0x6000000000000000;
    g[4] = 0x6000000000000001;
    g[5] = 0xc000000000000000;
    g[6] = 0xc000000000000000;
    g[7] = 0xbfffffffffffffff;
    g[8] = 0xffffffffffffffff;
    g[9] = 0x8000000000000000;
    g[10] = 0x6000000000000000;
    g[11] = 0x6000000000000001;
    g[12] = 0xc000000000000001;
    g[13] = 0x99b57d0ffb44b41b;
    g[14] = 0xe046d5be45849ba5;
    g[15] = 0xdcf30e2c84d6636c;
    g[16] = 0x737b99c10697fe5;
    g[17] = 0x0;
    g[18] = 0xc000000000000000;
    g[19] = 0x0;
    g[20] = 0x6000000000000000;
    let i20 = 0;
    while i20 < 21 fuel 21 {
        f = f + t20(v(i20), v(31) + 0x6000000000000000);
        i20 = i20 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x7ffffffffffffffe;
    g[3] = 0x7fffffffffffffff;
    g[4] = 0x8000000000000000;
    g[5] = 0xfffffffffffffffe;
    g[6] = 0xfffffffffffffffe;
    g[7] = 0xfffffffffffffffd;
    g[8] = 0xffffffffffffffff;
    g[9] = 0x8000000000000000;
    g[10] = 0x7fffffffffffffff;
    g[11] = 0x8000000000000000;
    g[12] = 0xffffffffffffffff;
    g[13] = 0x15a24e3e7769d9a8;
    g[14] = 0x2c114c1fe23c0e1a;
    g[15] = 0x594bf179372f5598;
    g[16] = 0xd8b24fbed7f7561e;
    g[17] = 0xfffffffffffffffe;
    g[18] = 0x0;
    g[19] = 0x0;
    g[20] = 0x7fffffffffffffff;
    let i21 = 0;
    while i21 < 21 fuel 21 {
        f = f + t21(v(i21), v(31) + 0x7fffffffffffffff);
        i21 = i21 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x5555555555555555;
    g[3] = 0x5555555555555556;
    g[4] = 0x5555555555555557;
    g[5] = 0xaaaaaaaaaaaaaaac;
    g[6] = 0xaaaaaaaaaaaaaaac;
    g[7] = 0xaaaaaaaaaaaaaaab;
    g[8] = 0xffffffffffffffff;
    g[9] = 0x8000000000000000;
    g[10] = 0x5555555555555556;
    g[11] = 0x5555555555555557;
    g[12] = 0xaaaaaaaaaaaaaaad;
    g[13] = 0xbd59deaca021537c;
    g[14] = 0xf69c90a5bd31e045;
    g[15] = 0x3e8adc92c232b34;
    g[16] = 0xe192ef474b3f5124;
    g[17] = 0x5555555555555556;
    g[18] = 0xaaaaaaaaaaaaaaac;
    g[19] = 0xaaaaaaaaaaaaaaac;
    g[20] = 0x0;
    let i22 = 0;
    while i22 < 21 fuel 21 {
        f = f + t22(v(i22), v(31) + 0x5555555555555556);
        i22 = i22 + 1;
    }
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x2bfffffffffff;
    g[3] = 0x2c00000000000;
    g[4] = 0x2c00000000001;
    g[5] = 0x5800000000000;
    g[6] = 0x8400000000000;
    g[7] = 0xffff400000000000;
    g[8] = 0xffff3fffffffffff;
    g[9] = 0xffffffffffffffff;
    g[10] = 0x8000000000000000;
    g[11] = 0x7ffe400000000000;
    g[12] = 0x7ffe400000000001;
    g[13] = 0xffff400000000001;
    g[14] = 0x4d9249d0bc06df03;
    g[15] = 0x19bc81db5913a5ab;
    g[16] = 0xe2a7204c1296ac1b;
    g[17] = 0x867555f63927ed1a;
    g[18] = 0x7965c00000000000;
    g[19] = 0x3b43c00000000000;
    g[20] = 0xd91c400000000000;
    g[21] = 0xf1d9800000000000;
    let i23 = 0;
    while i23 < 22 fuel 22 {
        f = f + t23(v(i23), v(31) + 0x2c00000000000);
        i23 = i23 + 1;
    }
    if f != 0 { return 1; }
    return 42;
}
@legacy;
