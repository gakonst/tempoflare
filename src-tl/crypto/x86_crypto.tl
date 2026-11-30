// x86-64 encoder forms for crypto codegen on Zen 4/5: BMI2 mulx, ADX
// adcx/adox (two carry chains for multi-limb multiply), and AVX-512 F/IFMA
// zmm forms (vpmadd52luq/huq for 52-bit-limb field multiplication; vprolq,
// vpternlogq, vpxorq, vpandq, vpaddq, vpsrlq, vpsllq for Keccak and limb
// carries; vmovdqu64 load/store). Appended after src-tl/x86.tl (it uses
// asm_byte, asm_u32 and the register numbers there); every form is checked
// byte for byte against GNU as by tests/crypto/x86/run.sh.
//
// Registers: general registers 0..15 as in x86.tl; zmm registers 0..31.
// No masking ({k}) and no broadcast yet; memory operands take a base
// register and a disp32 (always the disp32 form, so no EVEX disp8*N
// compression; rsp/r12 bases need a SIB byte and are refused with exit 20,
// as x86.tl refuses them).

// VEX three-byte prefix: map mm (1 = 0F, 2 = 0F38, 3 = 0F3A), W, vvvv,
// L = 0, pp (0 none, 1 66, 2 F3, 3 F2); r and b are the ModRM reg and rm
// registers whose bit 3 lands in R and B.
fn asm_vex3(r: u64, b: u64, mm: u64, w: u64, v: u64, pp: u64) -> u64 {
    asm_byte(0xc4);
    asm_byte(((((r >> 3) & 1) ^ 1) << 7) | (1 << 6) | ((((b >> 3) & 1) ^ 1) << 5) | mm);
    return asm_byte((w << 7) | (((v & 15) ^ 15) << 3) | pp);
}

// EVEX prefix for a 512-bit op: reg is ModRM.reg (0..31), v the vvvv
// register (0..31), rm the ModRM.rm register (0..31; for a memory operand
// its base, 0..15, with rm_is_mem = 1), map mm, W, pp.
fn asm_evex512(reg: u64, v: u64, rm: u64, rm_is_mem: u64, mm: u64, w: u64, pp: u64) -> u64 {
    asm_byte(0x62);
    let rr = ((reg >> 3) & 1) ^ 1;
    let rr2 = ((reg >> 4) & 1) ^ 1;
    let bb = ((rm >> 3) & 1) ^ 1;
    // X extends a register rm to 32 registers; with memory it is the
    // (absent) index's bit 3, so 1.
    let xx = 1;
    if rm_is_mem == 0 {
        xx = ((rm >> 4) & 1) ^ 1;
    }
    asm_byte((rr << 7) | (xx << 6) | (bb << 5) | (rr2 << 4) | mm);
    asm_byte((w << 7) | (((v & 15) ^ 15) << 3) | 4 | pp);
    // z = 0, L'L = 10 (512), b = 0, V' = inverted bit 4 of v, aaa = 0
    return asm_byte((2 << 5) | ((((v >> 4) & 1) ^ 1) << 3));
}

fn asm_modrm_rr(reg: u64, rm: u64) -> u64 {
    return asm_byte(0xc0 | ((reg & 7) << 3) | (rm & 7));
}

// mod = 10 (disp32), no SIB.
fn asm_modrm_disp32(reg: u64, base: u64, disp: u64) -> u64 {
    if (base & 7) == 4 {
        rt_fatal(20);
    }
    asm_byte(0x80 | ((reg & 7) << 3) | (base & 7));
    return asm_u32(disp);
}

// mulx hi, lo, src (Intel order): hi:lo = rdx * src, flags untouched.
fn asm_mulx(hi: u64, lo: u64, src: u64) -> u64 {
    asm_vex3(hi, src, 2, 1, lo, 3);
    asm_byte(0xf6);
    return asm_modrm_rr(hi, src);
}

fn asm_adx(prefix: u64, dst: u64, src: u64) -> u64 {
    asm_byte(prefix);
    asm_byte(0x48 | (((dst >> 3) & 1) << 2) | ((src >> 3) & 1));
    asm_byte(0x0f);
    asm_byte(0x38);
    asm_byte(0xf6);
    return asm_modrm_rr(dst, src);
}

// adcx dst, src: dst += src + CF, only CF written.
fn asm_adcx(dst: u64, src: u64) -> u64 {
    return asm_adx(0x66, dst, src);
}

// adox dst, src: dst += src + OF, only OF written.
fn asm_adox(dst: u64, src: u64) -> u64 {
    return asm_adx(0xf3, dst, src);
}

// zmm dst = op(zmm a, zmm b) for EVEX.512.66.<map>.W1 opcode /r.
fn asm_zrrr(op: u64, mm: u64, dst: u64, a: u64, b: u64) -> u64 {
    asm_evex512(dst, a, b, 0, mm, 1, 1);
    asm_byte(op);
    return asm_modrm_rr(dst, b);
}

// vpmadd52luq dst, a, b: dst.q[i] += low 52 bits of a.q[i][51:0] * b.q[i][51:0].
fn asm_vpmadd52luq(dst: u64, a: u64, b: u64) -> u64 {
    return asm_zrrr(0xb4, 2, dst, a, b);
}

// vpmadd52huq dst, a, b: dst.q[i] += high 52 bits of the 104-bit product.
fn asm_vpmadd52huq(dst: u64, a: u64, b: u64) -> u64 {
    return asm_zrrr(0xb5, 2, dst, a, b);
}

fn asm_vpxorq(dst: u64, a: u64, b: u64) -> u64 {
    return asm_zrrr(0xef, 1, dst, a, b);
}

fn asm_vpandq(dst: u64, a: u64, b: u64) -> u64 {
    return asm_zrrr(0xdb, 1, dst, a, b);
}

fn asm_vpaddq(dst: u64, a: u64, b: u64) -> u64 {
    return asm_zrrr(0xd4, 1, dst, a, b);
}

// vpternlogq dst, a, b, imm: bitwise f(dst, a, b) with truth table imm
// (Keccak's chi a ^ (~b & c) is one vpternlogq, imm 0xd2).
fn asm_vpternlogq(dst: u64, a: u64, b: u64, imm: u64) -> u64 {
    asm_zrrr(0x25, 3, dst, a, b);
    return asm_byte(imm);
}

// Shift and rotate by imm8: EVEX.512.66.0F.W1 <op> /<ext> ib with the
// destination in vvvv.
fn asm_zshift(op: u64, ext: u64, dst: u64, src: u64, imm: u64) -> u64 {
    asm_evex512(ext, dst, src, 0, 1, 1, 1);
    asm_byte(op);
    asm_modrm_rr(ext, src);
    return asm_byte(imm);
}

fn asm_vprolq(dst: u64, src: u64, imm: u64) -> u64 {
    return asm_zshift(0x72, 1, dst, src, imm);
}

fn asm_vpsrlq(dst: u64, src: u64, imm: u64) -> u64 {
    return asm_zshift(0x73, 2, dst, src, imm);
}

fn asm_vpsllq(dst: u64, src: u64, imm: u64) -> u64 {
    return asm_zshift(0x73, 6, dst, src, imm);
}

// vmovdqu64 zmm, [base + disp32] and back: EVEX.512.F3.0F.W1 6F / 7F.
fn asm_vmovdqu64_load(dst: u64, base: u64, disp: u64) -> u64 {
    asm_evex512(dst, 0, base, 1, 1, 1, 2);
    asm_byte(0x6f);
    return asm_modrm_disp32(dst, base, disp);
}

fn asm_vmovdqu64_store(base: u64, disp: u64, src: u64) -> u64 {
    asm_evex512(src, 0, base, 1, 1, 1, 2);
    asm_byte(0x7f);
    return asm_modrm_disp32(src, base, disp);
}
