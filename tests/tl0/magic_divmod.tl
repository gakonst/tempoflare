// expect: exit 42
// Unsigned / and % by a constant that is not a power of two compile to a
// multiply by its magic number (both of tl0c's sequences) and give div's
// values for every operand, and the edges d - 1, d, d + 1.
var g: [u64; 16];
fn v(i: u64) -> u64 { return g[i & 15]; }
fn main() -> u64 {
    g[0] = 0x0;
    g[1] = 0x1;
    g[2] = 0x2;
    g[3] = 0xffffffffffffffff;
    g[4] = 0x8000000000000000;
    g[5] = 0x7fffffffffffffff;
    g[6] = 0xfedcba9876543210;
    g[7] = 0xffffffff;
    g[8] = 0x1b69b4ba630f34e;
    g[9] = 0x3ade68b1;
    let f = 0;
    let i = 0;
    while i < 10 fuel 10 {
        let x = v(i);
        let d0 = v(15) + 0x3;
        if x / 0x3 != x / d0 || x % 0x3 != x % d0 { f = f + 1; }
        let d1 = v(15) + 0x5;
        if x / 0x5 != x / d1 || x % 0x5 != x % d1 { f = f + 1; }
        let d2 = v(15) + 0x6;
        if x / 0x6 != x / d2 || x % 0x6 != x % d2 { f = f + 1; }
        let d3 = v(15) + 0x7;
        if x / 0x7 != x / d3 || x % 0x7 != x % d3 { f = f + 1; }
        let d4 = v(15) + 0xa;
        if x / 0xa != x / d4 || x % 0xa != x % d4 { f = f + 1; }
        let d5 = v(15) + 0x13;
        if x / 0x13 != x / d5 || x % 0x13 != x % d5 { f = f + 1; }
        let d6 = v(15) + 0x64;
        if x / 0x64 != x / d6 || x % 0x64 != x % d6 { f = f + 1; }
        let d7 = v(15) + 0x98;
        if x / 0x98 != x / d7 || x % 0x98 != x % d7 { f = f + 1; }
        let d8 = v(15) + 0x130;
        if x / 0x130 != x / d8 || x % 0x130 != x % d8 { f = f + 1; }
        let d9 = v(15) + 0x3e8;
        if x / 0x3e8 != x / d9 || x % 0x3e8 != x % d9 { f = f + 1; }
        let d10 = v(15) + 0x281;
        if x / 0x281 != x / d10 || x % 0x281 != x % d10 { f = f + 1; }
        let d11 = v(15) + 0xf4240;
        if x / 0xf4240 != x / d11 || x % 0xf4240 != x % d11 { f = f + 1; }
        let d12 = v(15) + 0x444444;
        if x / 0x444444 != x / d12 || x % 0x444444 != x % d12 { f = f + 1; }
        let d13 = v(15) + 0xf0;
        if x / 0xf0 != x / d13 || x % 0xf0 != x % d13 { f = f + 1; }
        let d14 = v(15) + 0x100000001;
        if x / 0x100000001 != x / d14 || x % 0x100000001 != x % d14 { f = f + 1; }
        let d15 = v(15) + 0x80000003;
        if x / 0x80000003 != x / d15 || x % 0x80000003 != x % d15 { f = f + 1; }
        let d16 = v(15) + 0x4000000000000001;
        if x / 0x4000000000000001 != x / d16 || x % 0x4000000000000001 != x % d16 { f = f + 1; }
        let d17 = v(15) + 0x7fffffffffffffff;
        if x / 0x7fffffffffffffff != x / d17 || x % 0x7fffffffffffffff != x % d17 { f = f + 1; }
        let d18 = v(15) + 0x70000000000;
        if x / 0x70000000000 != x / d18 || x % 0x70000000000 != x % d18 { f = f + 1; }
        let d19 = v(15) + 0x7fffffff;
        if x / 0x7fffffff != x / d19 || x % 0x7fffffff != x % d19 { f = f + 1; }
        i = i + 1;
    }
    g[14] = 0x2;
    if v(14) / 0x3 != 0x0 || v(14) % 0x3 != 0x2 { f = f + 1; }
    g[14] = 0x3;
    if v(14) / 0x3 != 0x1 || v(14) % 0x3 != 0x0 { f = f + 1; }
    g[14] = 0x4;
    if v(14) / 0x3 != 0x1 || v(14) % 0x3 != 0x1 { f = f + 1; }
    g[14] = 0x95b5582a736a9625;
    if v(14) / 0x3 != 0x31e71d637bce320c || v(14) % 0x3 != 0x1 { f = f + 1; }
    g[14] = 0x4;
    if v(14) / 0x5 != 0x0 || v(14) % 0x5 != 0x4 { f = f + 1; }
    g[14] = 0x5;
    if v(14) / 0x5 != 0x1 || v(14) % 0x5 != 0x0 { f = f + 1; }
    g[14] = 0x6;
    if v(14) / 0x5 != 0x1 || v(14) % 0x5 != 0x1 { f = f + 1; }
    g[14] = 0xd2530c75b12861f8;
    if v(14) / 0x5 != 0x2a109c1789d4e064 || v(14) % 0x5 != 0x4 { f = f + 1; }
    g[14] = 0x5;
    if v(14) / 0x6 != 0x0 || v(14) % 0x6 != 0x5 { f = f + 1; }
    g[14] = 0x6;
    if v(14) / 0x6 != 0x1 || v(14) % 0x6 != 0x0 { f = f + 1; }
    g[14] = 0x7;
    if v(14) / 0x6 != 0x1 || v(14) % 0x6 != 0x1 { f = f + 1; }
    g[14] = 0xed4a022451268b4d;
    if v(14) / 0x6 != 0x278c55b0b8311737 || v(14) % 0x6 != 0x3 { f = f + 1; }
    g[14] = 0x6;
    if v(14) / 0x7 != 0x0 || v(14) % 0x7 != 0x6 { f = f + 1; }
    g[14] = 0x7;
    if v(14) / 0x7 != 0x1 || v(14) % 0x7 != 0x0 { f = f + 1; }
    g[14] = 0x8;
    if v(14) / 0x7 != 0x1 || v(14) % 0x7 != 0x1 { f = f + 1; }
    g[14] = 0x404d99dfc1e48db6;
    if v(14) / 0x7 != 0x92fa8448969cb1a || v(14) % 0x7 != 0x0 { f = f + 1; }
    g[14] = 0x9;
    if v(14) / 0xa != 0x0 || v(14) % 0xa != 0x9 { f = f + 1; }
    g[14] = 0xa;
    if v(14) / 0xa != 0x1 || v(14) % 0xa != 0x0 { f = f + 1; }
    g[14] = 0xb;
    if v(14) / 0xa != 0x1 || v(14) % 0xa != 0x1 { f = f + 1; }
    g[14] = 0x7c5b5fc1a95ad80c;
    if v(14) / 0xa != 0xc6f89935dbc48ce || v(14) % 0xa != 0x0 { f = f + 1; }
    g[14] = 0x12;
    if v(14) / 0x13 != 0x0 || v(14) % 0x13 != 0x12 { f = f + 1; }
    g[14] = 0x13;
    if v(14) / 0x13 != 0x1 || v(14) % 0x13 != 0x0 { f = f + 1; }
    g[14] = 0x14;
    if v(14) / 0x13 != 0x1 || v(14) % 0x13 != 0x1 { f = f + 1; }
    g[14] = 0x709ba6568a0e1e8;
    if v(14) / 0x13 != 0x5ed3ea63d292a0 || v(14) % 0x13 != 0x8 { f = f + 1; }
    g[14] = 0x63;
    if v(14) / 0x64 != 0x0 || v(14) % 0x64 != 0x63 { f = f + 1; }
    g[14] = 0x64;
    if v(14) / 0x64 != 0x1 || v(14) % 0x64 != 0x0 { f = f + 1; }
    g[14] = 0x65;
    if v(14) / 0x64 != 0x1 || v(14) % 0x64 != 0x1 { f = f + 1; }
    g[14] = 0x32d82c7aad153b48;
    if v(14) / 0x64 != 0x822967a073698d || v(14) % 0x64 != 0x34 { f = f + 1; }
    g[14] = 0x97;
    if v(14) / 0x98 != 0x0 || v(14) % 0x98 != 0x97 { f = f + 1; }
    g[14] = 0x98;
    if v(14) / 0x98 != 0x1 || v(14) % 0x98 != 0x0 { f = f + 1; }
    g[14] = 0x99;
    if v(14) / 0x98 != 0x1 || v(14) % 0x98 != 0x1 { f = f + 1; }
    g[14] = 0xe092f2de324df934;
    if v(14) / 0x98 != 0x17a3adc68c08352 || v(14) % 0x98 != 0x84 { f = f + 1; }
    g[14] = 0x12f;
    if v(14) / 0x130 != 0x0 || v(14) % 0x130 != 0x12f { f = f + 1; }
    g[14] = 0x130;
    if v(14) / 0x130 != 0x1 || v(14) % 0x130 != 0x0 { f = f + 1; }
    g[14] = 0x131;
    if v(14) / 0x130 != 0x1 || v(14) % 0x130 != 0x1 { f = f + 1; }
    g[14] = 0x4957b0f7691b133;
    if v(14) / 0x130 != 0x3dc31bc2df3f3 || v(14) % 0x130 != 0xa3 { f = f + 1; }
    g[14] = 0x3e7;
    if v(14) / 0x3e8 != 0x0 || v(14) % 0x3e8 != 0x3e7 { f = f + 1; }
    g[14] = 0x3e8;
    if v(14) / 0x3e8 != 0x1 || v(14) % 0x3e8 != 0x0 { f = f + 1; }
    g[14] = 0x3e9;
    if v(14) / 0x3e8 != 0x1 || v(14) % 0x3e8 != 0x1 { f = f + 1; }
    g[14] = 0x11f836bc0f7432cc;
    if v(14) / 0x3e8 != 0x499a79caffcfa || v(14) % 0x3e8 != 0x23c { f = f + 1; }
    g[14] = 0x280;
    if v(14) / 0x281 != 0x0 || v(14) % 0x281 != 0x280 { f = f + 1; }
    g[14] = 0x281;
    if v(14) / 0x281 != 0x1 || v(14) % 0x281 != 0x0 { f = f + 1; }
    g[14] = 0x282;
    if v(14) / 0x281 != 0x1 || v(14) % 0x281 != 0x1 { f = f + 1; }
    g[14] = 0x52ea3af9452ef45d;
    if v(14) / 0x281 != 0x211d3f1745908e || v(14) % 0x281 != 0xcf { f = f + 1; }
    g[14] = 0xf423f;
    if v(14) / 0xf4240 != 0x0 || v(14) % 0xf4240 != 0xf423f { f = f + 1; }
    g[14] = 0xf4240;
    if v(14) / 0xf4240 != 0x1 || v(14) % 0xf4240 != 0x0 { f = f + 1; }
    g[14] = 0xf4241;
    if v(14) / 0xf4240 != 0x1 || v(14) % 0xf4240 != 0x1 { f = f + 1; }
    g[14] = 0x77563f88f3e0ae84;
    if v(14) / 0xf4240 != 0x7d2241cd52e || v(14) % 0xf4240 != 0x38704 { f = f + 1; }
    g[14] = 0x444443;
    if v(14) / 0x444444 != 0x0 || v(14) % 0x444444 != 0x444443 { f = f + 1; }
    g[14] = 0x444444;
    if v(14) / 0x444444 != 0x1 || v(14) % 0x444444 != 0x0 { f = f + 1; }
    g[14] = 0x444445;
    if v(14) / 0x444444 != 0x1 || v(14) % 0x444444 != 0x1 { f = f + 1; }
    g[14] = 0xdbedb14536150915;
    if v(14) / 0x444444 != 0x338bb5bfc46 || v(14) % 0x444444 != 0xb6e7d { f = f + 1; }
    g[14] = 0xef;
    if v(14) / 0xf0 != 0x0 || v(14) % 0xf0 != 0xef { f = f + 1; }
    g[14] = 0xf0;
    if v(14) / 0xf0 != 0x1 || v(14) % 0xf0 != 0x0 { f = f + 1; }
    g[14] = 0xf1;
    if v(14) / 0xf0 != 0x1 || v(14) % 0xf0 != 0x1 { f = f + 1; }
    g[14] = 0xf3c6225f06ce09db;
    if v(14) / 0xf0 != 0x104068b1007422c || v(14) % 0xf0 != 0x9b { f = f + 1; }
    g[14] = 0x100000000;
    if v(14) / 0x100000001 != 0x0 || v(14) % 0x100000001 != 0x100000000 { f = f + 1; }
    g[14] = 0x100000001;
    if v(14) / 0x100000001 != 0x1 || v(14) % 0x100000001 != 0x0 { f = f + 1; }
    g[14] = 0x100000002;
    if v(14) / 0x100000001 != 0x1 || v(14) % 0x100000001 != 0x1 { f = f + 1; }
    g[14] = 0x52f26446eec13232;
    if v(14) / 0x100000001 != 0x52f26446 || v(14) % 0x100000001 != 0x9bcecdec { f = f + 1; }
    g[14] = 0x80000002;
    if v(14) / 0x80000003 != 0x0 || v(14) % 0x80000003 != 0x80000002 { f = f + 1; }
    g[14] = 0x80000003;
    if v(14) / 0x80000003 != 0x1 || v(14) % 0x80000003 != 0x0 { f = f + 1; }
    g[14] = 0x80000004;
    if v(14) / 0x80000003 != 0x1 || v(14) % 0x80000003 != 0x1 { f = f + 1; }
    g[14] = 0x70a6b8e08c4068d7;
    if v(14) / 0x80000003 != 0xe14d71bb || v(14) % 0x80000003 != 0x685813a6 { f = f + 1; }
    g[14] = 0x4000000000000000;
    if v(14) / 0x4000000000000001 != 0x0 || v(14) % 0x4000000000000001 != 0x4000000000000000 { f = f + 1; }
    g[14] = 0x4000000000000001;
    if v(14) / 0x4000000000000001 != 0x1 || v(14) % 0x4000000000000001 != 0x0 { f = f + 1; }
    g[14] = 0x4000000000000002;
    if v(14) / 0x4000000000000001 != 0x1 || v(14) % 0x4000000000000001 != 0x1 { f = f + 1; }
    g[14] = 0x515522e0bcfe2004;
    if v(14) / 0x4000000000000001 != 0x1 || v(14) % 0x4000000000000001 != 0x115522e0bcfe2003 { f = f + 1; }
    g[14] = 0x7ffffffffffffffe;
    if v(14) / 0x7fffffffffffffff != 0x0 || v(14) % 0x7fffffffffffffff != 0x7ffffffffffffffe { f = f + 1; }
    g[14] = 0x7fffffffffffffff;
    if v(14) / 0x7fffffffffffffff != 0x1 || v(14) % 0x7fffffffffffffff != 0x0 { f = f + 1; }
    g[14] = 0x8000000000000000;
    if v(14) / 0x7fffffffffffffff != 0x1 || v(14) % 0x7fffffffffffffff != 0x1 { f = f + 1; }
    g[14] = 0xbf7e97157da80d96;
    if v(14) / 0x7fffffffffffffff != 0x1 || v(14) % 0x7fffffffffffffff != 0x3f7e97157da80d97 { f = f + 1; }
    g[14] = 0x6ffffffffff;
    if v(14) / 0x70000000000 != 0x0 || v(14) % 0x70000000000 != 0x6ffffffffff { f = f + 1; }
    g[14] = 0x70000000000;
    if v(14) / 0x70000000000 != 0x1 || v(14) % 0x70000000000 != 0x0 { f = f + 1; }
    g[14] = 0x70000000001;
    if v(14) / 0x70000000000 != 0x1 || v(14) % 0x70000000000 != 0x1 { f = f + 1; }
    g[14] = 0x42f20aec65d343b0;
    if v(14) / 0x70000000000 != 0x9904a || v(14) % 0x70000000000 != 0x4ec65d343b0 { f = f + 1; }
    g[14] = 0x7ffffffe;
    if v(14) / 0x7fffffff != 0x0 || v(14) % 0x7fffffff != 0x7ffffffe { f = f + 1; }
    g[14] = 0x7fffffff;
    if v(14) / 0x7fffffff != 0x1 || v(14) % 0x7fffffff != 0x0 { f = f + 1; }
    g[14] = 0x80000000;
    if v(14) / 0x7fffffff != 0x1 || v(14) % 0x7fffffff != 0x1 { f = f + 1; }
    g[14] = 0x18ebb9335967979c;
    if v(14) / 0x7fffffff != 0x31d77267 || v(14) % 0x7fffffff != 0xb3f0a03 { f = f + 1; }
    if f != 0 { return 1; }
    return 42;
}
@legacy;
