// AES-128 and AES-256 block encryption in tl0, fixsliced and table-free:
// a port of RustCrypto aes 0.8.4 src/soft/fixslice64.rs (the aes_compact
// variant; Adomnicai and Peyrin, "Fixslicing AES-like ciphers",
// eprint 2020/1123), the software backend the Rust aes-gcm crate uses.
// Four blocks are encrypted at once in a 512-bit bitsliced state (eight
// u64 words); the S-box is the Boyar-Peralta circuit, so there are no
// lookup tables and no secret-dependent branches or addresses.
//
// Build: crypto/aes.tl YOURS.tl (needs nothing else).
// API (arena addresses; key and data secret, lengths and addresses public):
//   aes_set_key(key, n)        n = 16 (AES-128) or 32 (AES-256); returns 0,
//                              or 1 for any other n (nothing changes)
//   aes_encrypt4(src, dst)     dst[0..64] = E_K of the four blocks src[0..64]
//                              (dst may equal src)
//   aes_encrypt_block(src, dst) one block, src[0..16] -> dst[0..16]
// The key schedule (fixsliced round keys) lives in ae_w[0..120]; the state
// in ae_w[120..128]. Every ct_ function passes ctlint; aes_set_key and
// aes_encrypt4 only sequence them on public values (key size, round).

const AE_ONES = 18446744073709551615;
const AE_ST = 120;

var ae_w: [u64; 128];
// ct-public
var ae_nk: u64;
var ae_blk: [u8; 64];
var ae_mx: [u64; 16];

// read_reordered: bytes 0..4 and 8..12 of a into one column word.
// ct-public: a
fn ct_ae_rd(a: u64) -> u64 {
    return load8(a) | (load8(a + 1) << 16) | (load8(a + 2) << 32) | (load8(a + 3) << 48) | (load8(a + 8) << 8) | (load8(a + 9) << 24) | (load8(a + 10) << 40) | (load8(a + 11) << 56);
}

// write_reordered: the inverse of ct_ae_rd.
// ct-public: a
fn ct_ae_wr(c: u64, a: u64) -> u64 {
    store8(a, c & 255);
    store8(a + 1, (c >> 16) & 255);
    store8(a + 2, (c >> 32) & 255);
    store8(a + 3, (c >> 48) & 255);
    store8(a + 8, (c >> 8) & 255);
    store8(a + 9, (c >> 24) & 255);
    store8(a + 10, (c >> 40) & 255);
    store8(a + 11, (c >> 56) & 255);
    return 0;
}

// delta_swap_2 on ae_w[i], ae_w[j] (a = ae_w[i], b = ae_w[j]).
// ct-public: i j s
fn ct_ae_dsw(i: u64, j: u64, s: u64, m: u64) -> u64 {
    let t = (ae_w[i] ^ (ae_w[j] >> s)) & m;
    ae_w[i] = ae_w[i] ^ t;
    ae_w[j] = ae_w[j] ^ (t << s);
    return 0;
}

// The three bit-index swaps shared by bitslice and inv_bitslice, on
// ae_w[o..o+8] holding t0..t7.
// ct-public: o
fn ct_ae_swaps(o: u64) -> u64 {
    ct_ae_dsw(o + 1, o, 1, 0x5555555555555555);
    ct_ae_dsw(o + 3, o + 2, 1, 0x5555555555555555);
    ct_ae_dsw(o + 5, o + 4, 1, 0x5555555555555555);
    ct_ae_dsw(o + 7, o + 6, 1, 0x5555555555555555);
    ct_ae_dsw(o + 2, o, 2, 0x3333333333333333);
    ct_ae_dsw(o + 3, o + 1, 2, 0x3333333333333333);
    ct_ae_dsw(o + 6, o + 4, 2, 0x3333333333333333);
    ct_ae_dsw(o + 7, o + 5, 2, 0x3333333333333333);
    ct_ae_dsw(o + 4, o, 4, 0x0f0f0f0f0f0f0f0f);
    ct_ae_dsw(o + 5, o + 1, 4, 0x0f0f0f0f0f0f0f0f);
    ct_ae_dsw(o + 6, o + 2, 4, 0x0f0f0f0f0f0f0f0f);
    ct_ae_dsw(o + 7, o + 3, 4, 0x0f0f0f0f0f0f0f0f);
    return 0;
}

// bitslice: four 16-byte blocks at a0..a3 into ae_w[o..o+8].
// ct-public: o a0 a1 a2 a3
fn ct_ae_bitslice(o: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    ae_w[o] = ct_ae_rd(a0);
    ae_w[o + 4] = ct_ae_rd(a0 + 4);
    ae_w[o + 1] = ct_ae_rd(a1);
    ae_w[o + 5] = ct_ae_rd(a1 + 4);
    ae_w[o + 2] = ct_ae_rd(a2);
    ae_w[o + 6] = ct_ae_rd(a2 + 4);
    ae_w[o + 3] = ct_ae_rd(a3);
    ae_w[o + 7] = ct_ae_rd(a3 + 4);
    ct_ae_swaps(o);
    return 0;
}

// inv_bitslice of the state into 64 bytes at dst (four blocks).
// ct-public: dst
fn ct_ae_unbitslice(dst: u64) -> u64 {
    ct_ae_swaps(AE_ST);
    ct_ae_wr(ae_w[AE_ST], dst);
    ct_ae_wr(ae_w[AE_ST + 4], dst + 4);
    ct_ae_wr(ae_w[AE_ST + 1], dst + 16);
    ct_ae_wr(ae_w[AE_ST + 5], dst + 20);
    ct_ae_wr(ae_w[AE_ST + 2], dst + 32);
    ct_ae_wr(ae_w[AE_ST + 6], dst + 36);
    ct_ae_wr(ae_w[AE_ST + 3], dst + 48);
    ct_ae_wr(ae_w[AE_ST + 7], dst + 52);
    return 0;
}

// sub_bytes on ae_w[o..o+8] (the S-box without its four NOTs).
// ct-public: o
@pre(o <= 120) fn ct_ae_sbox(o: u64) -> u64 {
    let u7 = ae_w[o];
    let u6 = ae_w[o + 1];
    let u5 = ae_w[o + 2];
    let u4 = ae_w[o + 3];
    let u3 = ae_w[o + 4];
    let u2 = ae_w[o + 5];
    let u1 = ae_w[o + 6];
    let u0 = ae_w[o + 7];
    let y14 = u3 ^ u5;
    let y13 = u0 ^ u6;
    let y12 = y13 ^ y14;
    let t1 = u4 ^ y12;
    let y15 = t1 ^ u5;
    let t2 = y12 & y15;
    let y6 = y15 ^ u7;
    let y20 = t1 ^ u1;
    let y9 = u0 ^ u3;
    let y11 = y20 ^ y9;
    let t12 = y9 & y11;
    let y7 = u7 ^ y11;
    let y8 = u0 ^ u5;
    let t0 = u1 ^ u2;
    let y10 = y15 ^ t0;
    let y17 = y10 ^ y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let y19 = y10 ^ y8;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let t7 = y13 & y16;
    let y18 = u0 ^ y16;
    let y1 = t0 ^ u7;
    let y4 = y1 ^ u3;
    let t5 = y4 & u7;
    let t6 = t5 ^ t2;
    let t18 = t6 ^ t16;
    let t22 = t18 ^ y19;
    let y2 = y1 ^ u0;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t20 = t11 ^ t16;
    let t24 = t20 ^ y18;
    let y5 = y1 ^ u6;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t19 = t9 ^ t14;
    let t23 = t19 ^ y21;
    let y3 = y5 ^ y8;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t17 = t4 ^ y20;
    let t21 = t17 ^ t14;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t31 = t22 ^ t26;
    let t25 = t21 ^ t22;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let z14 = t29 & y2;
    let z5 = t29 & y7;
    let t30 = t23 ^ t24;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t43 = t29 ^ t40;
    let z3 = t43 & y16;
    let tc12 = z3 ^ z5;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z4 = t40 & y1;
    let tc6 = z3 ^ z4;
    let t34 = t23 ^ t33;
    let t37 = t36 ^ t34;
    let t41 = t40 ^ t37;
    let z8 = t41 & y10;
    let z17 = t41 & y8;
    let t44 = t33 ^ t37;
    let z0 = t44 & y15;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z1 = t37 & y6;
    let tc5 = z1 ^ z0;
    let tc11 = tc6 ^ tc5;
    let z11 = t33 & y4;
    let t42 = t29 ^ t33;
    let t45 = t42 ^ t41;
    let z7 = t45 & y17;
    let tc8 = z7 ^ tc6;
    let z16 = t45 & y14;
    let z6 = t42 & y11;
    let tc16 = z6 ^ tc8;
    let z15 = t42 & y9;
    let tc20 = z15 ^ tc16;
    let tc1 = z15 ^ z16;
    let tc2 = z10 ^ tc1;
    let tc21 = tc2 ^ z11;
    let tc3 = z9 ^ tc2;
    let s0 = tc3 ^ tc16;
    let s3 = tc3 ^ tc11;
    let s1 = s3 ^ tc16;
    let tc13 = z13 ^ tc1;
    let z2 = t33 & u7;
    let tc4 = z0 ^ z2;
    let tc7 = z12 ^ tc4;
    let tc9 = z8 ^ tc7;
    let tc10 = tc8 ^ tc9;
    let tc17 = z14 ^ tc10;
    let s5 = tc21 ^ tc17;
    let tc26 = tc17 ^ tc20;
    let s2 = tc26 ^ z17;
    let tc14 = tc4 ^ tc12;
    let tc18 = tc13 ^ tc14;
    let s6 = tc10 ^ tc18;
    let s7 = z12 ^ tc18;
    let s4 = tc14 ^ s3;
    ae_w[o] = s7;
    ae_w[o + 1] = s6;
    ae_w[o + 2] = s5;
    ae_w[o + 3] = s4;
    ae_w[o + 4] = s3;
    ae_w[o + 5] = s2;
    ae_w[o + 6] = s1;
    ae_w[o + 7] = s0;
    return 0;
}

// sub_bytes_nots: the four NOTs left out of the S-box.
// ct-public: o
@pre(o <= 120) fn ct_ae_nots(o: u64) -> u64 {
    ae_w[o] = ae_w[o] ^ AE_ONES;
    ae_w[o + 1] = ae_w[o + 1] ^ AE_ONES;
    ae_w[o + 5] = ae_w[o + 5] ^ AE_ONES;
    ae_w[o + 6] = ae_w[o + 6] ^ AE_ONES;
    return 0;
}

// rotate_rows_and_columns_1_1
@total fn ct_ae_rrc11(x: u64) -> u64 {
    return (rotr(x, 20) & 0x0fff0fff0fff0fff) | (rotr(x, 4) & 0xf000f000f000f000);
}

// rotate_rows_and_columns_2_2
@total fn ct_ae_rrc22(x: u64) -> u64 {
    return (rotr(x, 40) & 0x00ff00ff00ff00ff) | (rotr(x, 24) & 0xff00ff00ff00ff00);
}

// mix_columns_0 (kind 0: rotate_rows_1 then rotate_rows_2) or mix_columns_1
// (kind 1: rotate_rows_and_columns_1_1 then _2_2) on the state.
// ct-public: kind
@total fn ct_ae_mix(kind: u64) -> u64 {
    let k1 = wsub(0, kind & 1);
    let k0 = k1 ^ AE_ONES;
    let i = 0;
    while i < 8 fuel 8 {
        let a = ae_w[AE_ST + i];
        let b = (rotr(a, 16) & k0) | (ct_ae_rrc11(a) & k1);
        ae_mx[i] = b;
        ae_mx[8 + i] = a ^ b;
        i = i + 1;
    }
    let c7 = ae_mx[15];
    let j = 0;
    while j < 8 fuel 8 {
        let cj = ae_mx[8 + j];
        let r = (rotr(cj, 32) & k0) | (ct_ae_rrc22(cj) & k1);
        let prev = ae_mx[8 + ((j + 7) & 7)];
        let usep = wsub(0, ((j + 7) >> 3) & 1);
        let use7 = wsub(0, (0x1b >> j) & 1);
        ae_w[AE_ST + j] = ae_mx[j] ^ (prev & usep) ^ (c7 & use7) ^ r;
        j = j + 1;
    }
    return 0;
}

// shift_rows_2 on the state.
@total fn ct_ae_sr2() -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let x = ae_w[AE_ST + i];
        let t = (x ^ (x >> 8)) & 0x00ff000000ff0000;
        ae_w[AE_ST + i] = x ^ t ^ (t << 8);
        i = i + 1;
    }
    return 0;
}

// inv_shift_rows_1 (= shift_rows_3) on ae_w[o..o+8].
// ct-public: o
fn ct_ae_isr1(o: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let x = ae_w[o + i];
        let t = (x ^ (x >> 8)) & 0x000f00ff00f00000;
        x = x ^ t ^ (t << 8);
        let u = (x ^ (x >> 4)) & 0x0f0f00000f0f0000;
        ae_w[o + i] = x ^ u ^ (u << 4);
        i = i + 1;
    }
    return 0;
}

// xor_columns(rkeys, o, ix, rr).
// ct-public: o ix rr
@pre(o <= 120 && ix <= o && rr > 0 && rr < 64) fn ct_ae_xorcols(o: u64, ix: u64, rr: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let rk = ae_w[o - ix + i] ^ (0x000f000f000f000f & rotr(ae_w[o + i], rr));
        ae_w[o + i] = rk ^ (0xfff0fff0fff0fff0 & (rk << 4)) ^ (0xff00ff00ff00ff00 & (rk << 8)) ^ (0xf000f000f000f000 & (rk << 12));
        i = i + 1;
    }
    return 0;
}

// memshift32: ae_w[o+8..o+16] = ae_w[o..o+8].
// ct-public: o
@pre(o <= 112) fn ct_ae_memshift(o: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        ae_w[o + 8 + i] = ae_w[o + i];
        i = i + 1;
    }
    return 0;
}

// add_round_key: state ^= ae_w[o..o+8].
// ct-public: o
fn ct_ae_ark(o: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        ae_w[AE_ST + i] = ae_w[AE_ST + i] ^ ae_w[o + i];
        i = i + 1;
    }
    return 0;
}

// add_round_constant_bit
// ct-public: o bit
@pre(o <= 120 && bit < 8) fn ct_ae_rcon(o: u64, bit: u64) -> u64 {
    ae_w[o + bit] = ae_w[o + bit] ^ 0x00000000f0000000;
    return 0;
}

@span(key, n)
fn aes_set_key(key: u64, n: u64) -> u64 {
    if n == 16 {
        ct_ae_bitslice(0, key, key, key, key);
        let off = 0;
        let rcon = 0;
        while rcon < 10 fuel 10 {
            ct_ae_memshift(off);
            off = 8 * rcon + 8;
            ct_ae_sbox(off);
            ct_ae_nots(off);
            if rcon < 8 {
                ct_ae_rcon(off, rcon);
            } else {
                ct_ae_rcon(off, rcon - 8);
                ct_ae_rcon(off, rcon - 7);
                ct_ae_rcon(off, rcon - 5);
                ct_ae_rcon(off, rcon - 4);
            }
            ct_ae_xorcols(off, 8, 28);
            rcon = rcon + 1;
        }
        let i = 8;
        while i < 88 fuel 5 {
            ct_ae_isr1(i);
            i = i + 16;
        }
        let j = 1;
        while j < 11 fuel 10 {
            ct_ae_nots(j * 8);
            j = j + 1;
        }
        ae_nk = 16;
        return 0;
    }
    if n == 32 {
        ct_ae_bitslice(0, key, key, key, key);
        ct_ae_bitslice(8, key + 16, key + 16, key + 16, key + 16);
        let off = 8;
        let rcon = 0;
        while rcon < 7 fuel 7 {
            ct_ae_memshift(off);
            off = 16 * rcon + 16;
            ct_ae_sbox(off);
            ct_ae_nots(off);
            ct_ae_rcon(off, rcon);
            ct_ae_xorcols(off, 16, 28);
            rcon = rcon + 1;
            if rcon == 7 {
                break;
            }
            ct_ae_memshift(off);
            off = 16 * rcon + 8;
            ct_ae_sbox(off);
            ct_ae_nots(off);
            ct_ae_xorcols(off, 16, 12);
        }
        let i = 8;
        while i < 120 fuel 7 {
            ct_ae_isr1(i);
            i = i + 16;
        }
        let j = 1;
        while j < 15 fuel 14 {
            ct_ae_nots(j * 8);
            j = j + 1;
        }
        ae_nk = 32;
        return 0;
    }
    return 1;
}

// Encrypt the four blocks at src into dst under the key aes_set_key set.
// Two rounds per pass, the pass at off = 16 * r + 8: AES-128's last pass
// (r = 4) and AES-256's (r = 6) stop after its first round.
@span(src, 64, dst, 64)
fn aes_encrypt4(src: u64, dst: u64) -> u64 {
    let last = 80;
    let passes = 5;
    if ae_nk == 32 {
        last = 112;
        passes = 7;
    }
    ct_ae_bitslice(AE_ST, src, src + 16, src + 32, src + 48);
    ct_ae_ark(0);
    let r = 0;
    while r < passes fuel 7 {
        let off = 16 * r + 8;
        ct_ae_sbox(AE_ST);
        ct_ae_mix(1);
        ct_ae_ark(off);
        ct_ae_sr2();
        if off + 8 == last {
            break;
        }
        ct_ae_sbox(AE_ST);
        ct_ae_mix(0);
        ct_ae_ark(off + 8);
        r = r + 1;
    }
    ct_ae_sbox(AE_ST);
    ct_ae_ark(last);
    ct_ae_unbitslice(dst);
    return 0;
}

// The block four times in ae_blk, encrypted in place, the first copy out.
@span(src, 16, dst, 16)
fn aes_encrypt_block(src: u64, dst: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        ae_blk[i] = load8(src + (i & 15));
        i = i + 1;
    }
    aes_encrypt4(ae_blk, ae_blk);
    i = 0;
    while i < 16 fuel 16 {
        store8(dst + i, ae_blk[i]);
        i = i + 1;
    }
    return 0;
}
