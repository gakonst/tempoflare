// Generated ChaCha20 and Poly1305 for crypto/chacha20poly1305.tl's AEAD
// (build: ... crypto/keccak.tl crypto/chacha20poly1305.tl crypto/jit_map.tl
// crypto/x86_jit.tl crypto/chacha_jit.tl YOURS.tl x86dec.tl
// crypto/jit_bound.tl crypto/jit_bound_cp.tl). cp_use_jit() once at
// start-up builds them, each checked against chacha20poly1305.tl's @jit
// consts (crypto/jit_bound_cp.tl, linked last: exit 22 when a page is over
// them), and points cp_seal / cp_open at them; cp_use_generic() goes back
// to the tl0 code. Outputs are the same either way (tests/crypto/chacha20poly1305
// runs every vector on both paths).
//   cj_cc_build() -> f, f(ctl, ng): ChaCha20 over ng >= 1 groups of four
//     blocks (256 bytes). ctl: the 16-word state (u32 LE, block counter of
//     the first block in word 12) at 0, src at 64, dst at 72, the lane
//     counter offsets 0 1 2 3 (dword 0 of each 128-bit lane) at 128 and the
//     step 4 at 192. Rows live in zmm0..3, one block per 128-bit lane
//     (columns, then diagonals by vpshufd), and a 4x4 transpose of 128-bit
//     lanes (vshufi64x2) turns rows into the four blocks' bytes.
//     AVX-512F only (xjk_have); without it the tl0 rounds stay.
//   cj_py_build() -> f, f(ctl, nb): Poly1305 over nb >= 1 full 16-byte
//     blocks (2^128 added to each, as the AEAD's padded blocks all are).
//     ctl: h0 h1 h2 at 0 8 16 (radix 2^64, h2 small), r0 r1 (clamped) at 24
//     32, s1 = r1 + r1 >> 2 at 40, the message address at 48 (advanced).
//     One mul per partial product: d0 = h0 r0 + h1 s1, d1 = h0 r1 + h1 r0 +
//     h2 s1, d2 = h2 r0, then the partial reduction by 2^130 = 5. Plain
//     x86-64 (mul, imul, adc), so every CPU the compiler targets runs it.
//   cj_cc16_build() -> f, f(ctl, n16): ChaCha20 over n16 >= 1 groups of 16
//     blocks (1 KiB), word-sliced: zmm w holds state word w of the 16
//     blocks, then a 16x16 dword transpose (below). cp_jstream runs it on
//     whole KiBs of messages from 1 KiB and cj_cc_build's code on the rest.
//     AVX-512F only.
//   cj_pz_build() -> f, f(ctl, ng): Poly1305 over 8 ng full blocks on
//     AVX-512 IFMA (vpmadd52luq/huq, radix 2^44, eight lanes; below), on
//     the same accumulator as cj_py_build's; cp_jfeed runs it on runs of
//     CP_PZMIN or more blocks when cpuid has IFMA (xjk_ifma), and the
//     scalar code on the rest.
// All run in constant time: no branches but the loop counters, which are
// public lengths.

var cj_cc: u64;
var cj_py: u64;
var cj_cc16: u64;
var cj_pz: u64;
var cj_jm_names: [u8; 72] = "jit_chacha20_avx512 jit_poly1305 jit_chacha20_x16 jit_poly1305_ifma";

const CJ_RAX = 0;
const CJ_RCX = 1;
const CJ_RDX = 2;
const CJ_RBX = 3;
const CJ_RBP = 5;
const CJ_RSI = 6;
const CJ_RDI = 7;
const CJ_R8 = 8;
const CJ_R9 = 9;
const CJ_R10 = 10;
const CJ_R11 = 11;
const CJ_R12 = 12;
const CJ_R13 = 13;
const CJ_R14 = 14;
const CJ_R15 = 15;

// vpaddd zmm d, zmm a, zmm b (EVEX.512.66.0F.W0 FE).
@total
fn cj_vpaddd(d: u64, a: u64, b: u64) -> u64 {
    xjk_w0 = 1;
    xjk_evex(d, a, b, 0, 1, 1, 0);
    xjk_w0 = 0;
    xj_b(0xfe);
    return xj_modrm_rr(d, b);
}

// vpaddd zmm d, zmm a, [base + disp32].
@total
fn cj_vpaddd_m(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    xjk_w0 = 1;
    xjk_evex(d, a, base, 1, 1, 1, 0);
    xjk_w0 = 0;
    xj_b(0xfe);
    return xj_modrm_m(d, base, disp);
}

// vprold zmm d, zmm s, n (EVEX.512.66.0F.W0 72 /1 ib).
@total
fn cj_vprold(d: u64, s: u64, n: u64) -> u64 {
    xjk_w0 = 1;
    xjk_evex(1, d, s, 0, 1, 1, 0);
    xjk_w0 = 0;
    xj_b(0x72);
    xj_modrm_rr(1, s);
    return xj_b(n);
}

// vpshufd zmm d, zmm s, ib (EVEX.512.66.0F.W0 70 /r ib).
@total
fn cj_vpshufd(d: u64, s: u64, ib: u64) -> u64 {
    xjk_w0 = 1;
    xjk_evex(d, 0, s, 0, 1, 1, 0);
    xjk_w0 = 0;
    xj_b(0x70);
    xj_modrm_rr(d, s);
    return xj_b(ib);
}

// vshufi64x2 zmm d, zmm a, zmm b, ib (EVEX.512.66.0F3A.W1 43 /r ib).
@total
fn cj_vshufi64x2(d: u64, a: u64, b: u64, ib: u64) -> u64 {
    xjk_evex(d, a, b, 0, 3, 1, 0);
    xj_b(0x43);
    xj_modrm_rr(d, b);
    return xj_b(ib);
}

// vbroadcasti32x4 zmm d, [base + disp32] (EVEX.512.66.0F38.W0 5A /r).
@total
fn cj_vbcast4(d: u64, base: u64, disp: u64) -> u64 {
    xjk_w0 = 1;
    xjk_evex(d, 0, base, 1, 2, 1, 0);
    xjk_w0 = 0;
    xj_b(0x5a);
    return xj_modrm_m(d, base, disp);
}

// One ChaCha quarter round on the rows a b c d (zmm registers).
@total
fn cj_qr(a: u64, b: u64, c: u64, d: u64) -> u64 {
    cj_vpaddd(a, a, b);
    xjk_vpxorq(d, d, a);
    cj_vprold(d, d, 16);
    cj_vpaddd(c, c, d);
    xjk_vpxorq(b, b, c);
    cj_vprold(b, b, 12);
    cj_vpaddd(a, a, b);
    xjk_vpxorq(d, d, a);
    cj_vprold(d, d, 8);
    cj_vpaddd(c, c, d);
    xjk_vpxorq(b, b, c);
    return cj_vprold(b, b, 7);
}

@halts("unreviewed")
fn cj_cc_build() -> u64 {
    if cj_cc != 0 {
        return cj_cc;
    }
    xj_begin();
    xjk_ll = 2;
    let i = 0;
    while i < 4 fuel 4 {
        cj_vbcast4(16 + i, CJ_RDI, 16 * i);
        i = i + 1;
    }
    cj_vpaddd_m(19, 19, CJ_RDI, 128);
    xjk_vmovdqu64_load(20, CJ_RDI, 192);
    xj_asm_m64(XJ_MOV + 2, CJ_RAX, CJ_RDI, 64);
    xj_asm_m64(XJ_MOV + 2, CJ_RDX, CJ_RDI, 72);
    xj_asm_rr64(XJ_MOV, CJ_RCX, CJ_RSI);
    let top = xj_pos;
    i = 0;
    while i < 4 fuel 4 {
        xjk_vmovdqa64(i, 16 + i);
        i = i + 1;
    }
    i = 0;
    while i < 10 fuel 10 {
        cj_qr(0, 1, 2, 3);
        cj_vpshufd(1, 1, 0x39);
        cj_vpshufd(2, 2, 0x4e);
        cj_vpshufd(3, 3, 0x93);
        cj_qr(0, 1, 2, 3);
        cj_vpshufd(1, 1, 0x93);
        cj_vpshufd(2, 2, 0x4e);
        cj_vpshufd(3, 3, 0x39);
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        cj_vpaddd(i, i, 16 + i);
        i = i + 1;
    }
    // rows a b c d (lane j = block j) to blocks: zmm8 + j = block j
    cj_vshufi64x2(4, 0, 1, 0x44);
    cj_vshufi64x2(5, 0, 1, 0xee);
    cj_vshufi64x2(6, 2, 3, 0x44);
    cj_vshufi64x2(7, 2, 3, 0xee);
    cj_vshufi64x2(8, 4, 6, 0x88);
    cj_vshufi64x2(9, 4, 6, 0xdd);
    cj_vshufi64x2(10, 5, 7, 0x88);
    cj_vshufi64x2(11, 5, 7, 0xdd);
    i = 0;
    while i < 4 fuel 4 {
        xjk_vpxorq_m(12 + i, 8 + i, CJ_RAX, 64 * i);
        xjk_vmovdqu64_store_k(CJ_RDX, 64 * i, 12 + i, 0);
        i = i + 1;
    }
    cj_vpaddd(19, 19, 20);
    xj_asm_addi64(CJ_RAX, 256);
    xj_asm_addi64(CJ_RDX, 256);
    xj_asm_subi64(CJ_RCX, 1);
    xj_asm_jnz32(top);
    xjk_vzeroupper();
    xj_asm_ret();
    xjk_ll = 0;
    if xj_pos > XJ_PAGE {
        exit(20);
    }
    cj_cc = xj_end();
    jm_fn(cj_cc, xj_len, bufaddr(cj_jm_names), 0);
    return cj_cc;
}

@total
fn cj_py_build() -> u64 {
    if cj_py != 0 {
        return cj_py;
    }
    xj_begin();
    xj_asm_push(CJ_RBX);
    xj_asm_push(CJ_RBP);
    xj_asm_push(CJ_R12);
    xj_asm_push(CJ_R13);
    xj_asm_push(CJ_R14);
    xj_asm_push(CJ_R15);
    xj_asm_rr64(XJ_MOV, CJ_RCX, CJ_RSI);
    xj_asm_m64(XJ_MOV + 2, CJ_R8, CJ_RDI, 0);
    xj_asm_m64(XJ_MOV + 2, CJ_R9, CJ_RDI, 8);
    xj_asm_m64(XJ_MOV + 2, CJ_R10, CJ_RDI, 16);
    xj_asm_m64(XJ_MOV + 2, CJ_R11, CJ_RDI, 24);
    xj_asm_m64(XJ_MOV + 2, CJ_R12, CJ_RDI, 32);
    xj_asm_m64(XJ_MOV + 2, CJ_R13, CJ_RDI, 40);
    xj_asm_m64(XJ_MOV + 2, CJ_R14, CJ_RDI, 48);
    let top = xj_pos;
    // h += block + 2^128
    xj_asm_m64(0x03, CJ_R8, CJ_R14, 0);
    xj_asm_m64(0x13, CJ_R9, CJ_R14, 8);
    xj_alui64(2, CJ_R10, 1);
    // d0 = h0 r0 + h1 s1 in rbp:rbx
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R8);
    xj_mul(CJ_R11);
    xj_asm_rr64(XJ_MOV, CJ_RBX, CJ_RAX);
    xj_asm_rr64(XJ_MOV, CJ_RBP, CJ_RDX);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R9);
    xj_mul(CJ_R13);
    xj_asm_rr64(XJ_ADD, CJ_RBX, CJ_RAX);
    xj_asm_rr64(0x11, CJ_RBP, CJ_RDX);
    // d1 = h0 r1 + h1 r0 + h2 s1 in r15:r8
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R8);
    xj_mul(CJ_R12);
    xj_asm_rr64(XJ_MOV, CJ_R8, CJ_RAX);
    xj_asm_rr64(XJ_MOV, CJ_R15, CJ_RDX);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R9);
    xj_mul(CJ_R11);
    xj_asm_rr64(XJ_ADD, CJ_R8, CJ_RAX);
    xj_asm_rr64(0x11, CJ_R15, CJ_RDX);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R10);
    xj_imul(CJ_RAX, CJ_R13);
    xj_asm_rr64(XJ_ADD, CJ_R8, CJ_RAX);
    xj_alui64(2, CJ_R15, 0);
    // d2 = h2 r0; h1 = d1 + d0 hi, h2 = d2 + its carry, h0 = d0 lo
    xj_imul(CJ_R10, CJ_R11);
    xj_asm_rr64(XJ_ADD, CJ_R8, CJ_RBP);
    xj_alui64(2, CJ_R15, 0);
    xj_asm_rr64(XJ_ADD, CJ_R10, CJ_R15);
    xj_asm_rr64(XJ_MOV, CJ_R9, CJ_R8);
    xj_asm_rr64(XJ_MOV, CJ_R8, CJ_RBX);
    // c = (h2 >> 2) * 5 = (h2 & ~3) + (h2 >> 2); h2 &= 3; h += c
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R10);
    xj_asm_sh64(XJ_SHR, CJ_RAX, 2);
    xj_asm_rr64(XJ_MOV, CJ_RBX, CJ_R10);
    xj_alui64(4, CJ_RBX, 4294967292);
    xj_asm_rr64(XJ_ADD, CJ_RAX, CJ_RBX);
    xj_alui64(4, CJ_R10, 3);
    xj_asm_rr64(XJ_ADD, CJ_R8, CJ_RAX);
    xj_alui64(2, CJ_R9, 0);
    xj_alui64(2, CJ_R10, 0);
    xj_asm_addi64(CJ_R14, 16);
    xj_asm_subi64(CJ_RCX, 1);
    xj_asm_jnz32(top);
    xj_asm_m64(XJ_MOV, CJ_R8, CJ_RDI, 0);
    xj_asm_m64(XJ_MOV, CJ_R9, CJ_RDI, 8);
    xj_asm_m64(XJ_MOV, CJ_R10, CJ_RDI, 16);
    xj_asm_m64(XJ_MOV, CJ_R14, CJ_RDI, 48);
    xj_asm_pop(CJ_R15);
    xj_asm_pop(CJ_R14);
    xj_asm_pop(CJ_R13);
    xj_asm_pop(CJ_R12);
    xj_asm_pop(CJ_RBP);
    xj_asm_pop(CJ_RBX);
    xj_asm_ret();
    cj_py = xj_end();
    jm_fn(cj_py, xj_len, bufaddr(cj_jm_names), 1);
    return cj_py;
}

// ---- 16 blocks at a time, word-sliced

// One round of four interleaved quarter rounds on the word-sliced state in
// zmm0..15 (zmm w holds word w of 16 blocks): diag 0 the columns (j, 4 + j,
// 8 + j, 12 + j), 1 the diagonals (j, 4 + (j + 1) % 4, 8 + (j + 2) % 4,
// 12 + (j + 3) % 4), each add, xor and rotate emitted for all four.
@total @pre(diag <= 1)
fn cj_round16(diag: u64) -> u64 {
    let s = 0;
    while s < 4 fuel 4 {
        // s 0: a += b, d ^= a, d <<<= 16; 1: c += d, b ^= c, b <<<= 12;
        // 2: a += b, d ^= a, d <<<= 8; 3: c += d, b ^= c, b <<<= 7
        let n = 16;
        if s == 1 {
            n = 12;
        }
        if s == 2 {
            n = 8;
        }
        if s == 3 {
            n = 7;
        }
        let op = 0;
        while op < 3 fuel 3 {
            let j = 0;
            while j < 4 fuel 4 {
                let a = j;
                let b = 4 + ((j + diag) & 3);
                let c = 8 + ((j + 2 * diag) & 3);
                let d = 12 + ((j + 3 * diag) & 3);
                let x = a;
                let y = b;
                let z = d;
                if (s & 1) == 1 {
                    x = c;
                    y = d;
                    z = b;
                }
                if op == 0 {
                    cj_vpaddd(x, x, y);
                }
                if op == 1 {
                    xjk_vpxorq(z, z, x);
                }
                if op == 2 {
                    cj_vprold(z, z, n);
                }
                j = j + 1;
            }
            op = op + 1;
        }
        s = s + 1;
    }
    return 0;
}

// cj_cc16_build() -> f, f(ctl, ng): ChaCha20 over ng >= 1 groups of 16
// blocks (1 KiB), the same ctl as cj_cc_build's (state at 0, block counter
// of the first block in word 12, src at 64, dst at 72) plus the dwords
// 0..15 at 256 and 16 at 320 (cp_jinit). zmm w holds state word w of the
// 16 blocks (vpbroadcastd; word 12 the counters, kept in zmm16 and stepped
// by zmm17), ten double rounds of vpaddd / vpxord / vprold, the
// feed-forward from the state in memory ({1to16}), then a 16x16 transpose:
// vpunpck{l,h}dq and vpunpck{l,h}qdq turn each four words into four
// blocks' words per 128-bit lane, and cj_cc_build's vshufi64x2 4x4 lane
// transpose turns words 0..15 of block 4 L + k into one register, XORed
// with the source and stored. AVX-512F only.
@halts("unreviewed")
fn cj_cc16_build() -> u64 {
    if cj_cc16 != 0 {
        return cj_cc16;
    }
    xj_begin();
    xjk_ll = 2;
    xjz_vpbroadcastd_m(16, CJ_RDI, 48);
    cj_vpaddd_m(16, 16, CJ_RDI, 256);
    xjz_vpbroadcastd_m(17, CJ_RDI, 320);
    xj_asm_m64(XJ_MOV + 2, CJ_RAX, CJ_RDI, 64);
    xj_asm_m64(XJ_MOV + 2, CJ_RDX, CJ_RDI, 72);
    xj_asm_rr64(XJ_MOV, CJ_RCX, CJ_RSI);
    let top = xj_pos;
    let w = 0;
    while w < 16 fuel 16 {
        if w == 12 {
            xjk_vmovdqa64(12, 16);
        } else {
            xjz_vpbroadcastd_m(w, CJ_RDI, 4 * w);
        }
        w = w + 1;
    }
    let i = 0;
    while i < 10 fuel 10 {
        cj_round16(0);
        cj_round16(1);
        i = i + 1;
    }
    w = 0;
    while w < 16 fuel 16 {
        if w == 12 {
            cj_vpaddd(12, 12, 16);
        } else {
            xjz_vpaddd_bc(w, w, CJ_RDI, 4 * w);
        }
        w = w + 1;
    }
    // words 4 g .. 4 g + 3 -> zmm 4 g + k: lane L = words 4 g .. 4 g + 3 of
    // block 4 L + k
    let g = 0;
    while g < 4 fuel 4 {
        let b = 4 * g;
        xjz_vpunpckldq(18, b, b + 1);
        xjz_vpunpckhdq(19, b, b + 1);
        xjz_vpunpckldq(20, b + 2, b + 3);
        xjz_vpunpckhdq(21, b + 2, b + 3);
        xjz_vpunpcklqdq(b, 18, 20);
        xjz_vpunpckhqdq(b + 1, 18, 20);
        xjz_vpunpcklqdq(b + 2, 19, 21);
        xjz_vpunpckhqdq(b + 3, 19, 21);
        g = g + 1;
    }
    // zmm k, 4 + k, 8 + k, 12 + k -> blocks k, 4 + k, 8 + k, 12 + k
    let k = 0;
    while k < 4 fuel 4 {
        cj_vshufi64x2(22, k, 4 + k, 0x44);
        cj_vshufi64x2(23, k, 4 + k, 0xee);
        cj_vshufi64x2(24, 8 + k, 12 + k, 0x44);
        cj_vshufi64x2(25, 8 + k, 12 + k, 0xee);
        cj_vshufi64x2(26, 22, 24, 0x88);
        cj_vshufi64x2(27, 22, 24, 0xdd);
        cj_vshufi64x2(28, 23, 25, 0x88);
        cj_vshufi64x2(29, 23, 25, 0xdd);
        let q = 0;
        while q < 4 fuel 4 {
            let off = 64 * (4 * q + k);
            xjk_vpxorq_m(26 + q, 26 + q, CJ_RAX, off);
            xjk_vmovdqu64_store_k(CJ_RDX, off, 26 + q, 0);
            q = q + 1;
        }
        k = k + 1;
    }
    cj_vpaddd(16, 16, 17);
    xj_asm_addi64(CJ_RAX, 1024);
    xj_asm_addi64(CJ_RDX, 1024);
    xj_asm_subi64(CJ_RCX, 1);
    xj_asm_jnz32(top);
    xjk_vzeroupper();
    xj_asm_ret();
    xjk_ll = 0;
    if xj_pos > XJ_PAGE {
        exit(20);
    }
    cj_cc16 = xj_end();
    jm_fn(cj_cc16, xj_len, bufaddr(cj_jm_names), 2);
    return cj_cc16;
}

// ---- Poly1305 on AVX-512 IFMA, eight blocks at a time

// Radix 2^44 (limbs of 44, 44 and 42 bits: v = l0 + l1 2^44 + l2 2^88),
// one value per qword lane, a value in three zmm registers r, r + 1, r + 2.
// Products by vpmadd52luq / vpmadd52huq (the low and high 52 bits of a
// 52 x 52-bit product). The constants in ctl (cp_jpc): 2^44 - 1 at 64,
// 2^42 - 1 at 72, 2^40 (the 2^128 of a block) at 80, 1 at 88.

const CJ_M44 = 64;
const CJ_M42 = 72;
const CJ_HIB = 80;
const CJ_ONE = 88;

// zmm s = 20 b (b << 4 + b << 2), through zmm30.
@total
fn cj_s20(s: u64, b: u64) -> u64 {
    xjz_vpsllq(30, b, 4);
    xjz_vpsllq(s, b, 2);
    return xjz_vpaddq(s, s, 30);
}

// d = a b mod 2^130 - 5, partially reduced, lane by lane: a, b and d
// three registers each, s1 s2 the registers holding 20 b1 and 20 b2 (2^132
// = 20 mod p). d may be a, not b; zmm24..30 are clobbered.
//   D0 = a0 b0 + a1 s2 + a2 s1, D1 = a0 b1 + a1 b0 + a2 s2,
//   D2 = a0 b2 + a1 b1 + a2 b0
// with the low halves in zmm24 26 28 and the high halves (2^52 up) in
// zmm25 27 29, then the carries (OpenSSL's poly1305 vpmadd52 reduction):
// limbs below 2^44, 2^44 + 2^14 and 2^42 for inputs below 2^46 and
// multipliers below 2^45.
@total @pre(d < 30 && a < 30 && b < 30 && s1 < 32 && s2 < 32)
fn cj_pmul(d: u64, a: u64, b: u64, s1: u64, s2: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        xjk_vpxorq(24 + i, 24 + i, 24 + i);
        i = i + 1;
    }
    let t = 0;
    while t < 3 fuel 3 {
        // term t of D0, D1, D2: a_t times (b0 s2 s1 / b1 b0 s2 / b2 b1 b0)[t]
        let m0 = b;
        let m1 = b + 1;
        let m2 = b + 2;
        if t == 1 {
            m0 = s2;
            m1 = b;
            m2 = b + 1;
        }
        if t == 2 {
            m0 = s1;
            m1 = s2;
            m2 = b;
        }
        xjz_madd52lo(24, a + t, m0);
        xjz_madd52lo(26, a + t, m1);
        xjz_madd52lo(28, a + t, m2);
        xjz_madd52hi(25, a + t, m0);
        xjz_madd52hi(27, a + t, m1);
        xjz_madd52hi(29, a + t, m2);
        t = t + 1;
    }
    xjz_vpsrlq(30, 24, 44);
    xjz_vpsllq(25, 25, 8);
    xjz_vpandq_bc(d, 24, CJ_RDI, CJ_M44);
    xjz_vpaddq(25, 25, 30);
    xjz_vpaddq(26, 26, 25);
    xjz_vpsrlq(30, 26, 44);
    xjz_vpsllq(27, 27, 8);
    xjz_vpandq_bc(d + 1, 26, CJ_RDI, CJ_M44);
    xjz_vpaddq(27, 27, 30);
    xjz_vpaddq(28, 28, 27);
    xjz_vpsrlq(30, 28, 42);
    xjz_vpsllq(29, 29, 10);
    xjz_vpandq_bc(d + 2, 28, CJ_RDI, CJ_M42);
    xjz_vpaddq(29, 29, 30);
    // the carry c past 2^130: d0 += 5 c
    xjz_vpaddq(d, d, 29);
    xjz_vpsllq(29, 29, 2);
    xjz_vpaddq(d, d, 29);
    xjz_vpsrlq(30, d, 44);
    xjz_vpandq_bc(d, d, CJ_RDI, CJ_M44);
    return xjz_vpaddq(d + 1, d + 1, 30);
}

// d = 1 (lanes off) or src (lanes in mask), three registers each.
@total @pre(d < 30 && src < 30)
fn cj_psel(d: u64, src: u64, mask: u64) -> u64 {
    xjz_vpbroadcastq_m(d, CJ_RDI, CJ_ONE);
    xjk_vpxorq(d + 1, d + 1, d + 1);
    xjk_vpxorq(d + 2, d + 2, d + 2);
    xj_asm_rr32(XJ_XOR, CJ_RAX, CJ_RAX);
    xj_asm_ori64(CJ_RAX, mask);
    xjk_kmovq_kr(1, CJ_RAX);
    let t = 0;
    while t < 3 fuel 3 {
        xjz_movk(d + t, src + t, 1);
        t = t + 1;
    }
    return 0;
}

// r &= 2^44 - 1 (or 2^42 - 1 with bits 42).
@total @pre(bits >= 1 && bits <= 63)
fn cj_lowbits(r: u64, bits: u64) -> u64 {
    xj_asm_sh64(XJ_SHL, r, 64 - bits);
    return xj_asm_sh64(XJ_SHR, r, 64 - bits);
}

// One step of eight blocks at [rax]: h (zmm0..2) += the blocks (+ 2^128),
// h *= the multiplier in zmm b..b + 2 (20 times its limbs 1 and 2 in s1
// s2); rax += 128. Lane 2 j takes block j, lane 2 j + 1 block 4 + j
// (vpunpck{l,h}qdq of the two 64-byte loads).
@total @pre(b < 30 && s1 < 32 && s2 < 32)
fn cj_pstep(b: u64, s1: u64, s2: u64) -> u64 {
    xjk_vmovdqu64_load(3, CJ_RAX, 0);
    xjk_vmovdqu64_load(4, CJ_RAX, 64);
    xjz_vpunpcklqdq(5, 3, 4);
    xjz_vpunpckhqdq(6, 3, 4);
    xjz_vpandq_bc(3, 5, CJ_RDI, CJ_M44);
    xjz_vpsrlq(4, 5, 44);
    xjz_vpsllq(7, 6, 20);
    xjz_vporq(4, 4, 7);
    xjz_vpandq_bc(4, 4, CJ_RDI, CJ_M44);
    xjz_vpsrlq(6, 6, 24);
    xjz_bc(0xeb, 6, 6, CJ_RDI, CJ_HIB);
    xjz_vpaddq(0, 0, 3);
    xjz_vpaddq(1, 1, 4);
    xjz_vpaddq(2, 2, 6);
    cj_pmul(0, 0, b, s1, s2);
    return xj_asm_addi64(CJ_RAX, 128);
}

// cj_pz_build() -> f, f(ctl, ng): Poly1305 over 8 ng (ng >= 1) full
// 16-byte blocks at the address in ctl + 48 (advanced), on cj_py_build's
// accumulator: h0 h1 h2 (radix 2^64) at 0 8 16, r0 r1 at 24 32; plus the
// constants at 64..95 (cp_jpinit) and scratch at 104..319. From r it
// makes, lane by lane, r^8 (all lanes: zmm8..10, 20 r^8 in zmm11 12) and
// the last step's multipliers r^(8 - block) (zmm18..20, 21 22) as r times
// a selection of r, r^2 and r^4 (lane masks 0x33 0x0f 0x55; lane 2 j holds
// block j, 2 j + 1 block 4 + j); h enters in lane 0. Each step but the
// last: h = (h + 8 blocks) r^8; the last: h = (h + 8 blocks) r^(8 - j);
// then the lanes are summed, carried and stored back in radix 2^64 with
// h2 <= 4, the form cj_py_build's code takes and leaves. No branch but the
// public step count: constant time.
@halts("unreviewed")
fn cj_pz_build() -> u64 {
    if cj_pz != 0 {
        return cj_pz;
    }
    xj_begin();
    xjk_ll = 2;
    // r in radix 2^44 at 104 112 120
    xj_asm_m64(XJ_MOV + 2, CJ_R8, CJ_RDI, 24);
    xj_asm_m64(XJ_MOV + 2, CJ_R9, CJ_RDI, 32);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R8);
    cj_lowbits(CJ_RAX, 44);
    xj_asm_m64(XJ_MOV, CJ_RAX, CJ_RDI, 104);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R8);
    xj_asm_sh64(XJ_SHR, CJ_RAX, 44);
    xj_asm_rr64(XJ_MOV, CJ_RDX, CJ_R9);
    xj_asm_sh64(XJ_SHL, CJ_RDX, 20);
    xj_asm_rr64(XJ_OR, CJ_RAX, CJ_RDX);
    cj_lowbits(CJ_RAX, 44);
    xj_asm_m64(XJ_MOV, CJ_RAX, CJ_RDI, 112);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R9);
    xj_asm_sh64(XJ_SHR, CJ_RAX, 24);
    xj_asm_m64(XJ_MOV, CJ_RAX, CJ_RDI, 120);
    // X = r (zmm3..5, 20 r1 20 r2 in zmm6 7)
    xjz_vpbroadcastq_m(3, CJ_RDI, 104);
    xjz_vpbroadcastq_m(4, CJ_RDI, 112);
    xjz_vpbroadcastq_m(5, CJ_RDI, 120);
    cj_s20(6, 4);
    cj_s20(7, 5);
    // A = r^(1 + bit 0) (zmm0..2); Y = r^2 (zmm8..10, s in 11 12)
    cj_psel(0, 3, 0x33);
    cj_pmul(0, 0, 3, 6, 7);
    cj_pmul(8, 3, 3, 6, 7);
    cj_s20(11, 9);
    cj_s20(12, 10);
    // B = A r^(2 bit 1) (zmm3..5); Z = r^4 (zmm13..15, s in 16 17)
    cj_psel(3, 8, 0x0f);
    cj_s20(6, 1);
    cj_s20(7, 2);
    cj_pmul(3, 3, 0, 6, 7);
    cj_pmul(13, 8, 8, 11, 12);
    cj_s20(16, 14);
    cj_s20(17, 15);
    // F = B r^(4 bit 2) (zmm18..20, s in 21 22); r^8 (zmm8..10, s in 11 12)
    cj_psel(0, 13, 0x55);
    cj_s20(6, 4);
    cj_s20(7, 5);
    cj_pmul(18, 0, 3, 6, 7);
    cj_s20(21, 19);
    cj_s20(22, 20);
    cj_pmul(8, 13, 13, 16, 17);
    cj_s20(11, 9);
    cj_s20(12, 10);
    // h into lane 0 of zmm0..2 through the zeroed scratch at 128 192 256
    xjk_vpxorq(31, 31, 31);
    xjk_vmovdqu64_store_k(CJ_RDI, 128, 31, 0);
    xjk_vmovdqu64_store_k(CJ_RDI, 192, 31, 0);
    xjk_vmovdqu64_store_k(CJ_RDI, 256, 31, 0);
    xj_asm_m64(XJ_MOV + 2, CJ_R8, CJ_RDI, 0);
    xj_asm_m64(XJ_MOV + 2, CJ_R9, CJ_RDI, 8);
    xj_asm_m64(XJ_MOV + 2, CJ_R10, CJ_RDI, 16);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R8);
    cj_lowbits(CJ_RAX, 44);
    xj_asm_m64(XJ_MOV, CJ_RAX, CJ_RDI, 128);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R8);
    xj_asm_sh64(XJ_SHR, CJ_RAX, 44);
    xj_asm_rr64(XJ_MOV, CJ_RDX, CJ_R9);
    xj_asm_sh64(XJ_SHL, CJ_RDX, 20);
    xj_asm_rr64(XJ_OR, CJ_RAX, CJ_RDX);
    cj_lowbits(CJ_RAX, 44);
    xj_asm_m64(XJ_MOV, CJ_RAX, CJ_RDI, 192);
    xj_asm_rr64(XJ_MOV, CJ_RAX, CJ_R9);
    xj_asm_sh64(XJ_SHR, CJ_RAX, 24);
    xj_asm_rr64(XJ_MOV, CJ_RDX, CJ_R10);
    xj_asm_sh64(XJ_SHL, CJ_RDX, 40);
    xj_asm_rr64(XJ_OR, CJ_RAX, CJ_RDX);
    xj_asm_m64(XJ_MOV, CJ_RAX, CJ_RDI, 256);
    xjk_vmovdqu64_load(0, CJ_RDI, 128);
    xjk_vmovdqu64_load(1, CJ_RDI, 192);
    xjk_vmovdqu64_load(2, CJ_RDI, 256);
    // ng - 1 steps by r^8, then the last
    xj_asm_m64(XJ_MOV + 2, CJ_RAX, CJ_RDI, 48);
    xj_asm_rr64(XJ_MOV, CJ_RCX, CJ_RSI);
    xj_asm_subi64(CJ_RCX, 1);
    let skip = xjk_fwd(0x84);
    let top = xj_pos;
    cj_pstep(8, 11, 12);
    xj_asm_subi64(CJ_RCX, 1);
    xj_asm_jnz32(top);
    xjk_land(skip);
    cj_pstep(18, 21, 22);
    xj_asm_m64(XJ_MOV, CJ_RAX, CJ_RDI, 48);
    // sum the lanes: l0 l1 l2 in rax rdx r8
    xjk_vmovdqu64_store_k(CJ_RDI, 128, 0, 0);
    xjk_vmovdqu64_store_k(CJ_RDI, 192, 1, 0);
    xjk_vmovdqu64_store_k(CJ_RDI, 256, 2, 0);
    xj_asm_m64(XJ_MOV + 2, CJ_RAX, CJ_RDI, 128);
    xj_asm_m64(XJ_MOV + 2, CJ_RDX, CJ_RDI, 192);
    xj_asm_m64(XJ_MOV + 2, CJ_R8, CJ_RDI, 256);
    let l = 1;
    while l < 8 fuel 7 {
        xj_asm_m64(0x03, CJ_RAX, CJ_RDI, 128 + 8 * l);
        xj_asm_m64(0x03, CJ_RDX, CJ_RDI, 192 + 8 * l);
        xj_asm_m64(0x03, CJ_R8, CJ_RDI, 256 + 8 * l);
        l = l + 1;
    }
    // carry: l1 += l0 >> 44, l2 += l1 >> 44, l0 += 5 (l2 >> 42), l1 +=
    // l0 >> 44; then l0 < 2^44, l1 <= 2^44, l2 < 2^42
    xj_asm_rr64(XJ_MOV, CJ_R9, CJ_RAX);
    xj_asm_sh64(XJ_SHR, CJ_R9, 44);
    cj_lowbits(CJ_RAX, 44);
    xj_asm_rr64(XJ_ADD, CJ_RDX, CJ_R9);
    xj_asm_rr64(XJ_MOV, CJ_R9, CJ_RDX);
    xj_asm_sh64(XJ_SHR, CJ_R9, 44);
    cj_lowbits(CJ_RDX, 44);
    xj_asm_rr64(XJ_ADD, CJ_R8, CJ_R9);
    xj_asm_rr64(XJ_MOV, CJ_R9, CJ_R8);
    xj_asm_sh64(XJ_SHR, CJ_R9, 42);
    cj_lowbits(CJ_R8, 42);
    xj_asm_rr64(XJ_ADD, CJ_RAX, CJ_R9);
    xj_asm_sh64(XJ_SHL, CJ_R9, 2);
    xj_asm_rr64(XJ_ADD, CJ_RAX, CJ_R9);
    xj_asm_rr64(XJ_MOV, CJ_R9, CJ_RAX);
    xj_asm_sh64(XJ_SHR, CJ_R9, 44);
    cj_lowbits(CJ_RAX, 44);
    xj_asm_rr64(XJ_ADD, CJ_RDX, CJ_R9);
    // h0 = l0 | l1 << 44, h1 = l1 >> 20 + l2 << 24, h2 = l2 >> 40 + carry
    xj_asm_rr64(XJ_MOV, CJ_R9, CJ_RDX);
    xj_asm_sh64(XJ_SHL, CJ_R9, 44);
    xj_asm_rr64(XJ_OR, CJ_RAX, CJ_R9);
    xj_asm_m64(XJ_MOV, CJ_RAX, CJ_RDI, 0);
    xj_asm_rr64(XJ_MOV, CJ_R11, CJ_R8);
    xj_asm_sh64(XJ_SHR, CJ_R11, 40);
    xj_asm_sh64(XJ_SHR, CJ_RDX, 20);
    xj_asm_sh64(XJ_SHL, CJ_R8, 24);
    xj_asm_rr64(XJ_ADD, CJ_RDX, CJ_R8);
    xj_alui64(2, CJ_R11, 0);
    xj_asm_m64(XJ_MOV, CJ_RDX, CJ_RDI, 8);
    xj_asm_m64(XJ_MOV, CJ_R11, CJ_RDI, 16);
    xjk_vzeroupper();
    xj_asm_ret();
    xjk_ll = 0;
    if xj_pos > XJ_PAGE {
        exit(20);
    }
    cj_pz = xj_end();
    jm_fn(cj_pz, xj_len, bufaddr(cj_jm_names), 3);
    return cj_pz;
}

// Which kernels run: 3 the 16- and four-block ChaCha20 and the IFMA and
// scalar Poly1305 (AVX-512 and IFMA); 2 both ChaCha20 kernels and the
// scalar Poly1305 (AVX-512, no IFMA); 1 the scalar Poly1305 only, ChaCha20
// in tl0 (no AVX-512). cp_use_generic: 0, all tl0.
fn cp_use_jit() -> u64 {
    // wasm: no generated code, the tl0 path (tl0c/parse.tl TL_WASM)
    if TL_WASM != 0 {
        return cp_use_generic();
    }
    cp_jit_py = jb_build_py();
    cp_jit_cc = 0;
    cp_jit_cc16 = 0;
    cp_jit_pz = 0;
    if xjk_have() != 1 {
        return 1;
    }
    cp_jinit();
    cp_jit_cc = jb_build_cc();
    cp_jit_cc16 = jb_build_cc16();
    // xjk_have read cpuid's AVX512IFMA bit into xjk_ifma
    if xjk_ifma != 1 {
        return 2;
    }
    cp_jpinit();
    cp_jit_pz = jb_build_pz();
    return 3;
}

@total fn cp_use_generic() -> u64 {
    cp_jit_cc = 0;
    cp_jit_cc16 = 0;
    cp_jit_py = 0;
    cp_jit_pz = 0;
    return 0;
}
