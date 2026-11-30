// expect: exit 0
// Known answers for mulhi, adc/sbb/carry chains over 4-limb u256 values,
// rotl, rotr and not.
const MAX = 18446744073709551615;
var a: [u64; 4];
var b: [u64; 4];
var r: [u64; 4];

fn add4() -> u64 {
    r[0] = adc(a[0], b[0], 0);
    r[1] = adc(a[1], b[1], carry());
    r[2] = adc(a[2], b[2], carry());
    r[3] = adc(a[3], b[3], carry());
    return carry();
}

fn sub4() -> u64 {
    r[0] = sbb(a[0], b[0], 0);
    r[1] = sbb(a[1], b[1], carry());
    r[2] = sbb(a[2], b[2], carry());
    r[3] = sbb(a[3], b[3], carry());
    return carry();
}

fn set(x0: u64, x1: u64, x2: u64, x3: u64, y0: u64, y1: u64, y2: u64, y3: u64) -> u64 {
    a[0] = x0; a[1] = x1; a[2] = x2; a[3] = x3;
    b[0] = y0; b[1] = y1; b[2] = y2; b[3] = y3;
    return 0;
}

fn is(x0: u64, x1: u64, x2: u64, x3: u64) -> u64 {
    return r[0] == x0 && r[1] == x1 && r[2] == x2 && r[3] == x3;
}

fn main() -> u64 {
    if mulhi(MAX, MAX) != MAX - 1 { return 1; }
    if mulhi(4294967296, 4294967296) != 1 { return 2; }
    if mulhi(3, 5) != 0 { return 3; }
    if mulhi(9223372036854775808, 2) != 1 { return 4; }
    if mulhi(0, MAX) != 0 { return 5; }
    if mulhi(MAX, 2) != 1 { return 6; }
    // 0x0123456789abcdef * 0xfedcba9876543210 = 0x0121fa00ad77d742_2236d88fe5618cf0
    if mulhi(81985529216486895, 18364758544493064720) != 81621149086635842 { return 7; }

    if adc(1, 2, 0) != 3 || carry() != 0 { return 10; }
    if adc(MAX, MAX, 1) != MAX || carry() != 1 { return 11; }
    if adc(MAX, 0, 1) != 0 || carry() != 1 { return 12; }
    if adc(MAX, 1, 0) != 0 || carry() != 1 { return 13; }
    if sbb(5, 3, 1) != 1 || carry() != 0 { return 14; }
    if sbb(0, MAX, 1) != 0 || carry() != 1 { return 15; }
    if sbb(0, 0, 1) != MAX || carry() != 1 { return 16; }
    if sbb(3, 3, 0) != 0 || carry() != 0 { return 17; }

    // (2^256 - 1) + 1 = 0, carry out of the top limb.
    set(MAX, MAX, MAX, MAX, 1, 0, 0, 0);
    if add4() != 1 || is(0, 0, 0, 0) == 0 { return 20; }
    // (MAX, 0, MAX, 0) + (1, MAX, 0, 0) = (0, 0, 0, 1), no carry out.
    set(MAX, 0, MAX, 0, 1, MAX, 0, 0);
    if add4() != 0 || is(0, 0, 0, 1) == 0 { return 21; }
    // 2^255 + 2^255 = 2^256: zero with a carry.
    set(0, 0, 0, 9223372036854775808, 0, 0, 0, 9223372036854775808);
    if add4() != 1 || is(0, 0, 0, 0) == 0 { return 22; }
    // 0 - 1 = 2^256 - 1 with a borrow.
    set(0, 0, 0, 0, 1, 0, 0, 0);
    if sub4() != 1 || is(MAX, MAX, MAX, MAX) == 0 { return 23; }
    // (5, 0, 0, 1) - (7, 0, 0, 0) = (MAX - 1, MAX, MAX, 0), no borrow.
    set(5, 0, 0, 1, 7, 0, 0, 0);
    if sub4() != 0 || is(MAX - 1, MAX, MAX, 0) == 0 { return 24; }
    // x - x = 0.
    set(11, 22, 33, 44, 11, 22, 33, 44);
    if sub4() != 0 || is(0, 0, 0, 0) == 0 { return 25; }

    if rotl(1, 63) != 9223372036854775808 { return 30; }
    if rotl(9223372036854775809, 1) != 3 { return 31; }
    if rotl(12345, 0) != 12345 { return 32; }
    if rotr(1, 1) != 9223372036854775808 { return 33; }
    if rotr(3, 63) != 6 { return 34; }
    if rotr(12345, 0) != 12345 { return 35; }
    if rotr(rotl(81985529216486895, 17), 17) != 81985529216486895 { return 36; }
    if rotl(81985529216486895, 32) != 9920249030613615975 { return 37; }

    if not(0) != MAX { return 40; }
    if not(255) != MAX - 255 { return 41; }
    if not(not(81985529216486895)) != 81985529216486895 { return 42; }
    if not(MAX) != 0 { return 43; }
    return 0;
}
@legacy;
