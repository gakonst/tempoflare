// EIP-196 / EIP-197 entry points (EVM precompiles 0x06 ecAdd, 0x07 ecMul,
// 0x08 ecPairing) over crypto/bn254.tl, for callers outside the EVM. Same
// validation as exec's pc_bn.tl: every coordinate < p, (0, 0) is infinity,
// other points must be on the curve, pairing G2 points must also be in the
// order-r subgroup; Fp2 is encoded (imaginary, real). Inputs to add / mul
// shorter than 128 / 96 bytes are right-padded with zeros and longer ones
// truncated; the ecMul scalar is the full 256-bit word (not reduced, never an
// error). Pairing input must be a multiple of 192 bytes; empty is a product
// of one. Gas is not computed here. Public data, not constant time. With
// crypto/bn254_jit.tl's generated code available (bnj_ready) all three run
// there, with the same validation and results.
// API (in, out: arena addresses; n input bytes):
//   bn254_add_precompile(in, n, out) -> 64, or 0 on invalid input
//   bn254_mul_precompile(in, n, out) -> 64, or 0
//   bn254_pairing_precompile(in, n, out) -> 32 (out = 32-byte 0/1 word), or 0
// Uses bn254.tl slots 440..479 (callers' range).

@slots(bnf, 2) const BNP_B1 = 440;   // Fp2 (3, 0): the G1 curve constant
@slots(bnf, 2) const BNP_P = 442;    // G1 affine x, y (Fp)
@slots(bnf, 4) const BNP_Q = 444;    // G2 affine x, y (Fp2)
@slots(bnf, 6) const BNP_J1 = 450;   // Jacobian points
@slots(bnf, 6) const BNP_J2 = 456;
@slots(bnf, 6) const BNP_J3 = 462;
@slots(bnf, 4) const BNP_A = 468;

var bnp_buf: [u8; 192];   // the current input's padded copy

@total
fn bnp_setup() -> u64 {
    bn_init();
    bn_copy(BNP_B1, BM_THREE);
    bn_copy(BNP_B1 + 1, BM_ZERO);
    return 0;
}

// bnp_buf[0..m) = in[s..s+m) with bytes at or past n read as zero.
@span(inp, n) @pre(m <= 192 && s <= 0x800000000000)
fn bnp_load(inp: u64, n: u64, s: u64, m: u64) -> u64 {
    let i = 0;
    while i < m fuel 192 {
        let b = 0;
        let j = s + i;
        if j < n {
            b = load8(inp + j);
        }
        bnp_buf[i] = b;
        i = i + 1;
    }
    return 0;
}

// G1 point at bnp_buf[o..o+64) into Jacobian slot j; 0 when invalid.
@total
@slots(bnf, j) @pre(o <= 128 && j < BN_NS6)
fn bnp_g1(o: u64, j: u64) -> u64 {
    let a = bufaddr(bnp_buf);
    if bn_fp_from_be(BNP_P, a + o) == 0 || bn_fp_from_be(BNP_P + 1, a + o + 32) == 0 {
        return 0;
    }
    if bn_is_zero(BNP_P) == 1 && bn_is_zero(BNP_P + 1) == 1 {
        bn_pt_set_inf(j);
        return 1;
    }
    bn_copy(j, BNP_P);
    bn_copy(j + 1, BM_ZERO);
    bn_copy(j + 2, BNP_P + 1);
    bn_copy(j + 3, BM_ZERO);
    bn2_copy(j + 4, BM_ONE2);
    return bn_on_curve(j, BNP_B1);
}

// The affine coordinates of slot j, big-endian, at out (left zero for infinity).
@slots(bnf, j) @span(out, 64)
fn bnp_affine_be(j: u64, out: u64) -> u64 {
    if bn_pt_is_inf(j) == 1 {
        return 0;
    }
    bn_pt_affine(BNP_A, j);
    bn_fp_to_be(out, BNP_A);
    bn_fp_to_be(out + 32, BNP_A + 2);
    return 0;
}

@slots(bnf, j) @span(out, 64)
fn bnp_out_g1(j: u64, out: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        store8(out + i, 0);
        i = i + 1;
    }
    bnp_affine_be(j, out);
    return 64;
}

@total fn bnp_add() -> u64 {
    bn_pt_add(BNP_J3, BNP_J1, BNP_J2);
    return 0;
}

@total fn bnp_mul() -> u64 {
    bn_pt_mul(BNP_J3, BNP_J1, bufaddr(bnp_buf) + 64, 32);
    return 0;
}

@span(inp, n, out, 64)
fn bn254_add_precompile(inp: u64, n: u64, out: u64) -> u64 {
    if bnj_ready() == 1 {
        return bnj_add_precompile(inp, n, out);
    }
    bnp_setup();
    bnp_load(inp, n, 0, 128);
    if bnp_g1(0, BNP_J1) == 0 || bnp_g1(64, BNP_J2) == 0 {
        return 0;
    }
    bnp_add();
    return bnp_out_g1(BNP_J3, out);
}

@span(inp, n, out, 64)
fn bn254_mul_precompile(inp: u64, n: u64, out: u64) -> u64 {
    if bnj_ready() == 1 {
        return bnj_mul_precompile(inp, n, out);
    }
    bnp_setup();
    bnp_load(inp, n, 0, 96);
    if bnp_g1(0, BNP_J1) == 0 {
        return 0;
    }
    bnp_mul();
    return bnp_out_g1(BNP_J3, out);
}

// The G2 point at bnp_buf[64..192) checked and, with the G1 point in slot
// BNP_J1 (BNP_P), added to the pairing product; 0 when invalid.
@trusted("call into crypto (bn254.tl's Fp decode of bnp_buf[64..192), G2 curve and subgroup checks and bn_pair_add)")
fn bnp_pair_one() -> u64 {
    let a = bufaddr(bnp_buf);
    // Fp2 is encoded (imaginary, real)
    if bn_fp_from_be(BNP_Q + 1, a + 64) == 0 || bn_fp_from_be(BNP_Q, a + 96) == 0 {
        return 0;
    }
    if bn_fp_from_be(BNP_Q + 3, a + 128) == 0 || bn_fp_from_be(BNP_Q + 2, a + 160) == 0 {
        return 0;
    }
    let qinf = bn2_is_zero(BNP_Q) & bn2_is_zero(BNP_Q + 2);
    if qinf == 0 {
        if bn_on_curve(BNP_Q, BM_B2) == 0 {
            return 0;
        }
        bn2_copy(BNP_J2, BNP_Q);
        bn2_copy(BNP_J2 + 2, BNP_Q + 2);
        bn2_copy(BNP_J2 + 4, BM_ONE2);
        bn_pt_mul(BNP_J3, BNP_J2, bn_rbytes, 32);
        if bn_pt_is_inf(BNP_J3) == 0 {
            return 0;
        }
    }
    if qinf == 0 && bn_pt_is_inf(BNP_J1) == 0 {
        bn_pair_add(BNP_P, BNP_Q);
    }
    return 1;
}

@total fn bnp_pair_begin() -> u64 {
    bn_pair_begin();
    return 0;
}

@total fn bnp_pair_check() -> u64 {
    return bn_pair_check();
}

// n <= 192 * 10^6: a pairing input of more than 10^6 pairs costs more gas
// than any block holds.
@span(inp, n, out, 32) @pre(n <= 192000000)
fn bn254_pairing_precompile(inp: u64, n: u64, out: u64) -> u64 {
    if bnj_ready() == 1 {
        return bnj_pairing_precompile(inp, n, out);
    }
    if n % 192 != 0 {
        return 0;
    }
    bnp_setup();
    bnp_pair_begin();
    let k = 0;
    let np = n / 192;
    while k < np fuel 1000000 {
        bnp_load(inp, n, k * 192, 192);
        if bnp_g1(0, BNP_J1) == 0 {
            return 0;
        }
        if bnp_pair_one() == 0 {
            return 0;
        }
        k = k + 1;
    }
    let i = 0;
    while i < 32 fuel 32 {
        store8(out + i, 0);
        i = i + 1;
    }
    store8(out + 31, bnp_pair_check());
    return 32;
}
