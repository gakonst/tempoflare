// x86-64 encoder forms for generated crypto code, and whole functions built
// on them: blake2b's 10-round loop (EIP-152 blake2f), sha256's multi-block
// compression (plain and SHA-NI) and keccak-f[1600]'s absorb loop
// (xj_keccak_build in plain x86-64, and xjk_build with the state in
// AVX-512 registers, at the end; crypto/keccak_jit.tl switches keccak.tl to
// them). Moved from exec/pc_jit.tl (pcj_* / pjs_*) into
// crypto so exec and the crypto suites share one checked encoder; every
// form is checked byte for byte against GNU as by tests/crypto/x86/run.sh
// (drivers/x86_crypto.tl) and both functions against the tl0 references by
// drivers/x86_jit_rt.tl. Needs only rt.tl (and the runtime builtins mmap,
// mprotect, store8); no names from x86.tl, so it links with or without it.
//
// Buffer: forms append bytes at xj_code + xj_pos (xj_code any writable
// address: an arena buffer, or an mmap'd page as the builders use).
// Registers: general register numbers 0..15 (rax rcx rdx rbx rsp rbp rsi rdi
// r8..r15). Memory operands are [base + disp32], always the disp32 form
// (ModRM mod 10; base rsp/r12 adds the SIB byte 24), disp the low 32 bits.
// Encodings are the ones GNU as picks: the r/m,r direction for reg-reg ALU
// ops (01 add, 09 or, 21 and, 31 xor, 89 mov), D1 for shifts by 1, 83 ib
// for immediates that fit a signed byte and 05 id for rax/eax.
//
// Forms (op: XJ_ADD XJ_OR XJ_AND XJ_XOR XJ_MOV for the r/m,r direction;
// op + 2 is the r,r/m direction, i.e. a load: 8b mov, 03 add, 33 xor ...):
//   xj_asm_rr64(op, dst, src) / xj_asm_rr32     dst op= src
//   xj_asm_m64(op, reg, base, disp) / xj_asm_m32 [base+disp] op= reg (op)
//                                                or reg op= [base+disp] (op+2)
//   xj_asm_sh64(ext, r, n) / xj_asm_sh32        C1 /ext ib (XJ_ROL 0,
//                                                XJ_ROR 1, XJ_SHL 4, XJ_SHR 5)
//   xj_asm_sh64_m(ext, base, disp, n) / xj_asm_sh32_m   same on memory
//   xj_asm_addi64(r, imm) / xj_asm_addi32       r += imm (imm64 must be a
//                                                sign-extended 32-bit value)
//   xj_asm_bswap64(r) / xj_asm_bswap32(r)
//   xj_asm_push(r) / xj_asm_pop(r)
//   xj_asm_dec64_m(base, disp) / xj_asm_dec32_m(base, disp)
//   xj_asm_jnz32(target)   jnz rel32 to buffer offset target (rel to the
//                          end of this 6-byte instruction)
//   xj_asm_ret()
//
// Whole functions (each built once into its own mmap'd page, then made
// read+exec; returns the code address, call it with call2):
//   xj_blake2b_build() -> f, f(st, nblocks): st = v[0..16] (u64 LE at st)
//     || m[0..16] (st + 128) || count (u64 at st + 256); runs nblocks >= 1
//     times the 10 rounds of sigma 0..9 on v in place (no feed-forward:
//     EIP-152's F does h ^= v_lo ^ v_hi itself). v0..v11, v14, v15 live in
//     registers, v12 and v13 in memory (memory-operand forms).
//   xj_sha256_build() -> f, f(st, src): st = H[0..8] (u32 LE at st) ||
//     W[0..64] (u32, st + 32) || block count (u32 at st + 288, >= 1); src =
//     the first of count consecutive 64-byte blocks. H += compress(block)
//     for each. State in r8d..r15d (names rotate at generation time),
//     temps eax ecx edx ebx.
// Both save rbx, rbp and r12..r15 as needed (SysV). Code size: blake2b
// about 8 KB, sha256 about 14 KB; each page is 64 KB.

const XJ_ADD = 0x01;
const XJ_OR = 0x09;
const XJ_AND = 0x21;
const XJ_XOR = 0x31;
const XJ_MOV = 0x89;
const XJ_SUB = 0x29;
const XJ_ROL = 0;
const XJ_ROR = 1;
const XJ_SHL = 4;
const XJ_SHR = 5;
const XJ_PAGE = 65536;

var xj_code: u64;
@capacity(XJ_PAGE, trusted) var xj_pos: u64;
var xj_b2_fn: u64;
var xj_s2_fn: u64;

@trusted("stores one byte at xj_pos in the JIT buffer xj_code (the 64 KiB page xj_begin maps); xj_pos is that page's fill counter, @capacity(XJ_PAGE, trusted)") fn xj_b(x: u64) -> u64 {
    store8(xj_code + xj_pos, x & 255);
    xj_pos = xj_pos + 1;
    return 0;
}

fn xj_d32(x: u64) -> u64 {
    xj_b(x);
    xj_b(x >> 8);
    xj_b(x >> 16);
    return xj_b(x >> 24);
}

// REX with W, R = reg bit 3, B = rm bit 3; omitted when it would be 0x40.
fn xj_rex(w: u64, reg: u64, rm: u64) -> u64 {
    let x = 0x40 | (w << 3) | (((reg >> 3) & 1) << 2) | ((rm >> 3) & 1);
    if x != 0x40 {
        xj_b(x);
    }
    return 0;
}

// ModRM mod 11.
fn xj_modrm_rr(reg: u64, rm: u64) -> u64 {
    return xj_b(0xc0 | ((reg & 7) << 3) | (rm & 7));
}

// mul r (REX.W F7 /4): rdx:rax = rax * r.
fn xj_mul(r: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0xf7);
    return xj_modrm_rr(4, r);
}

// imul d, s (REX.W 0F AF): d = low 64 bits of d * s.
fn xj_imul(d: u64, s: u64) -> u64 {
    xj_rex(1, d, s);
    xj_b(0x0f);
    xj_b(0xaf);
    return xj_modrm_rr(d, s);
}

// ModRM mod 10 [base + disp32] (+ SIB 24 for rsp/r12).
fn xj_modrm_m(reg: u64, base: u64, disp: u64) -> u64 {
    xj_b(0x80 | ((reg & 7) << 3) | (base & 7));
    if (base & 7) == 4 {
        xj_b(0x24);
    }
    return xj_d32(disp);
}

fn xj_asm_rr64(op: u64, dst: u64, src: u64) -> u64 {
    xj_rex(1, src, dst);
    xj_b(op);
    return xj_modrm_rr(src, dst);
}

fn xj_asm_rr32(op: u64, dst: u64, src: u64) -> u64 {
    xj_rex(0, src, dst);
    xj_b(op);
    return xj_modrm_rr(src, dst);
}

fn xj_asm_m64(op: u64, reg: u64, base: u64, disp: u64) -> u64 {
    xj_rex(1, reg, base);
    xj_b(op);
    return xj_modrm_m(reg, base, disp);
}

fn xj_asm_m32(op: u64, reg: u64, base: u64, disp: u64) -> u64 {
    xj_rex(0, reg, base);
    xj_b(op);
    return xj_modrm_m(reg, base, disp);
}

fn xj_shop(n: u64) -> u64 {
    if n == 1 {
        return xj_b(0xd1);
    }
    return xj_b(0xc1);
}

fn xj_shimm(n: u64) -> u64 {
    if n != 1 {
        xj_b(n);
    }
    return 0;
}

fn xj_asm_sh64(ext: u64, r: u64, n: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_shop(n);
    xj_modrm_rr(ext, r);
    return xj_shimm(n);
}

fn xj_asm_sh32(ext: u64, r: u64, n: u64) -> u64 {
    xj_rex(0, 0, r);
    xj_shop(n);
    xj_modrm_rr(ext, r);
    return xj_shimm(n);
}

fn xj_asm_sh64_m(ext: u64, base: u64, disp: u64, n: u64) -> u64 {
    xj_rex(1, 0, base);
    xj_shop(n);
    xj_modrm_m(ext, base, disp);
    return xj_shimm(n);
}

fn xj_asm_sh32_m(ext: u64, base: u64, disp: u64, n: u64) -> u64 {
    xj_rex(0, 0, base);
    xj_shop(n);
    xj_modrm_m(ext, base, disp);
    return xj_shimm(n);
}

// add r, imm with imm the low 32 bits (u32 two's complement): 83 /0 ib
// when it is a sign-extended byte, 05 id for eax, else 81 /0 id.
fn xj_addi(w: u64, r: u64, imm: u64) -> u64 {
    let v = imm & 4294967295;
    xj_rex(w, 0, r);
    if v < 128 || v >= 4294967168 {
        xj_b(0x83);
        xj_modrm_rr(0, r);
        return xj_b(v);
    }
    if r == 0 {
        xj_b(0x05);
    } else {
        xj_b(0x81);
        xj_modrm_rr(0, r);
    }
    return xj_d32(v);
}

// imm: a u64 that sign-extends from 32 bits (exit 20 otherwise).
fn xj_asm_addi64(r: u64, imm: u64) -> u64 {
    if imm >= 2147483648 && imm < 18446744071562067968 {
        rt_fatal(20);
    }
    return xj_addi(1, r, imm);
}

fn xj_asm_addi32(r: u64, imm: u64) -> u64 {
    return xj_addi(0, r, imm);
}

fn xj_asm_bswap64(r: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0x0f);
    return xj_b(0xc8 | (r & 7));
}

fn xj_asm_bswap32(r: u64) -> u64 {
    xj_rex(0, 0, r);
    xj_b(0x0f);
    return xj_b(0xc8 | (r & 7));
}

fn xj_asm_push(r: u64) -> u64 {
    xj_rex(0, 0, r);
    return xj_b(0x50 | (r & 7));
}

fn xj_asm_pop(r: u64) -> u64 {
    xj_rex(0, 0, r);
    return xj_b(0x58 | (r & 7));
}

// dec qword / dword [base + disp32]: FF /1.
fn xj_asm_dec64_m(base: u64, disp: u64) -> u64 {
    xj_rex(1, 0, base);
    xj_b(0xff);
    return xj_modrm_m(1, base, disp);
}

fn xj_asm_dec32_m(base: u64, disp: u64) -> u64 {
    xj_rex(0, 0, base);
    xj_b(0xff);
    return xj_modrm_m(1, base, disp);
}

// jnz rel32 (0F 85) to buffer offset target (u64 wraps, so a target
// below 0 works as a negative offset).
fn xj_asm_jnz32(target: u64) -> u64 {
    xj_b(0x0f);
    xj_b(0x85);
    return xj_d32(wsub(target, xj_pos + 4));
}

fn xj_asm_ret() -> u64 {
    return xj_b(0xc3);
}

// ---- builders

// Starts a function in a fresh page; returns the caller's buffer position
// packed so xj_end can restore it (xj_code/xj_pos are saved in globals).
var xj_saved_code: u64;
var xj_saved_pos: u64;
// The code size of the function xj_end last closed.
var xj_len: u64;
// The builders' names in the perf map (jit_map.tl), by xj_end site.
var xj_jm_names: [u8; 128] = "jit_blake2b jit_sha256 jit_shani_probe jit_sha256_ni jit_keccak jit_xgetbv jit_keccak_avx512 jit_keccak_avx512_x8 jit_copy";

@trusted("mmap(2) of a fresh XJ_PAGE-byte page for the function being built; xj_pos restarts at 0 in it") fn xj_begin() -> u64 {
    xj_saved_code = xj_code;
    xj_saved_pos = xj_pos;
    xj_code = mmap(XJ_PAGE);
    xj_pos = 0;
    return xj_code;
}

@trusted("mprotect(2) of the XJ_PAGE-byte page xj_begin mapped to read+exec") fn xj_end() -> u64 {
    let f = xj_code;
    xj_len = xj_pos;
    mprotect(f, XJ_PAGE, 5);
    xj_code = xj_saved_code;
    xj_pos = xj_saved_pos;
    return f;
}

// ---- a byte copy: f(ctl, n), rep movsb of n bytes from ctl's src (at 8)
// to its dst (at 0). On megabytes that miss the caches it runs several
// times faster than tl0's word loops (an 8 MiB copy: ~160 us against ~550
// to ~1,000 us for rlp_copy on a 4-core host). Callers: xj_copy, through
// a checked wrapper that proves both spans (node/voter.tl vt_rx_save's
// receipts, node/state_disk3_stx.tl d3x_put_at's stager entries).
var xj_cpf: u64;                   // the generated copy (0: not built)
var xj_cpc: [u8; 16];              // its control block (dst, src)
fn xj_copy_build() -> u64 {
    if xj_cpf != 0 {
        return xj_cpf;
    }
    xj_begin();
    xj_asm_rr64(XJ_MOV, XJ_ECX, XJ_RSI);
    xj_asm_m64(XJ_MOV + 2, XJ_RSI, XJ_RDI, 8);
    xj_asm_m64(XJ_MOV + 2, XJ_RDI, XJ_RDI, 0);
    xj_b(0xf3);
    xj_b(0xa4);
    xj_asm_ret();
    let f = xj_end();
    jm_fn(f, xj_len, bufaddr(xj_jm_names), 8);
    xj_cpf = f;
    return f;
}

@trusted("runs xj_copy_build's rep movsb page through call2 on the 16-byte block xj_cpc (dst, src): it writes only the n bytes at dst (the caller's span) from the n at src; halts when it is not built") @span(dst, n, src, n) fn xj_copy(dst: u64, src: u64, n: u64) -> u64 {
    if xj_cpf == 0 { exit(95); }
    store64(bufaddr(xj_cpc), dst); store64(bufaddr(xj_cpc) + 8, src); return call2(xj_cpf, bufaddr(xj_cpc), n);
}

fn xj_hexv(c: u64) -> u64 {
    if c >= 'a' {
        return c - 'a' + 10;
    }
    // a decimal digit '0'..'9' (0x30..0x39): its low nibble
    return c & 15;
}

var xj_sigma: [u8; 160] = "0123456789abcdefea489fd61c02b753b8c052fdae3671947931dcbe265a40f8905724afe1bc683d2c6a0b834d75fe19c51fed4a0763928bdb7ec13950f4862a6fe9b308c2d714a5a2847615fb9e3cd0";
// register of v[i] (hex digit; 'm' = in memory at st + 8 i)
var xj_vreg: [u8; 16] = "01235689abcdmmef";
var xj_b2saved: [u8; 6] = "35cdef";

const XJ_MEM = 99;
const XJ_RDI = 7;
const XJ_RSI = 6;

fn xj_vr(v: u64) -> u64 {
    if xj_vreg[v] == 'm' {
        return XJ_MEM;
    }
    return xj_hexv(xj_vreg[v]);
}

// v[dst] op= v[src]; at most one of them is in memory.
fn xj_b2vv(op: u64, dst: u64, src: u64) -> u64 {
    let rd = xj_vr(dst);
    let rs = xj_vr(src);
    if rd == XJ_MEM {
        return xj_asm_m64(op, rs, XJ_RDI, 8 * dst);
    }
    if rs == XJ_MEM {
        return xj_asm_m64(op + 2, rd, XJ_RDI, 8 * src);
    }
    return xj_asm_rr64(op, rd, rs);
}

fn xj_b2ror(v: u64, n: u64) -> u64 {
    let r = xj_vr(v);
    if r == XJ_MEM {
        return xj_asm_sh64_m(XJ_ROR, XJ_RDI, 8 * v, n);
    }
    return xj_asm_sh64(XJ_ROR, r, n);
}

fn xj_b2g(a: u64, b: u64, c: u64, d: u64, x: u64, y: u64) -> u64 {
    xj_b2vv(XJ_ADD, a, b);
    xj_asm_m64(XJ_ADD + 2, xj_vr(a), XJ_RDI, 128 + 8 * x);
    xj_b2vv(XJ_XOR, d, a);
    xj_b2ror(d, 32);
    xj_b2vv(XJ_ADD, c, d);
    xj_b2vv(XJ_XOR, b, c);
    xj_b2ror(b, 24);
    xj_b2vv(XJ_ADD, a, b);
    xj_asm_m64(XJ_ADD + 2, xj_vr(a), XJ_RDI, 128 + 8 * y);
    xj_b2vv(XJ_XOR, d, a);
    xj_b2ror(d, 16);
    xj_b2vv(XJ_ADD, c, d);
    xj_b2vv(XJ_XOR, b, c);
    return xj_b2ror(b, 63);
}

fn xj_blake2b_build() -> u64 {
    if xj_b2_fn != 0 {
        return xj_b2_fn;
    }
    xj_begin();
    let i = 0;
    while i < 6 fuel 6 {
        xj_asm_push(xj_hexv(xj_b2saved[i]));
        i = i + 1;
    }
    xj_asm_m64(XJ_MOV, XJ_RSI, XJ_RDI, 256);      // count = nblocks
    i = 0;
    while i < 16 fuel 16 {
        if xj_vr(i) != XJ_MEM {
            xj_asm_m64(XJ_MOV + 2, xj_vr(i), XJ_RDI, 8 * i);
        }
        i = i + 1;
    }
    let top = xj_pos;
    let r = 0;
    while r < 10 fuel 10 {
        let s = 16 * r;
        let g = 0;
        while g < 8 fuel 8 {
            let x = xj_hexv(xj_sigma[s + 2 * g]);
            let y = xj_hexv(xj_sigma[s + 2 * g + 1]);
            if g < 4 {
                xj_b2g(g, 4 + g, 8 + g, 12 + g, x, y);
            } else {
                let q = g - 4;
                xj_b2g(q, 4 + (q + 1) % 4, 8 + (q + 2) % 4, 12 + (q + 3) % 4, x, y);
            }
            g = g + 1;
        }
        r = r + 1;
    }
    xj_asm_dec64_m(XJ_RDI, 256);
    xj_asm_jnz32(top);
    i = 0;
    while i < 16 fuel 16 {
        if xj_vr(i) != XJ_MEM {
            xj_asm_m64(XJ_MOV, xj_vr(i), XJ_RDI, 8 * i);
        }
        i = i + 1;
    }
    i = 6;
    while i > 0 fuel 6 {
        i = i - 1;
        xj_asm_pop(xj_hexv(xj_b2saved[i]));
    }
    xj_asm_ret();
    xj_b2_fn = xj_end();
    jm_fn(xj_b2_fn, xj_len, bufaddr(xj_jm_names), 0);
    return xj_b2_fn;
}

var xj_k: [u8; 512] = "428a2f9871374491b5c0fbcfe9b5dba53956c25b59f111f1923f82a4ab1c5ed5d807aa9812835b01243185be550c7dc372be5d7480deb1fe9bdc06a7c19bf174e49b69c1efbe47860fc19dc6240ca1cc2de92c6f4a7484aa5cb0a9dc76f988da983e5152a831c66db00327c8bf597fc7c6e00bf3d5a7914706ca63511429296727b70a852e1b21384d2c6dfc53380d13650a7354766a0abb81c2c92e92722c85a2bfe8a1a81a664bc24b8b70c76c51a3d192e819d6990624f40e3585106aa07019a4c1161e376c082748774c34b0bcb5391c0cb34ed8aa4a5b9cca4f682e6ff3748f82ee78a5636f84c878148cc7020890befffaa4506cebbef9a3f7c67178f2";

fn xj_kv(i: u64) -> u64 {
    let v = 0;
    let j = 0;
    while j < 8 fuel 8 {
        // v < 2^28 before the last digit: the mask keeps it
        v = (v & 0xfffffff) * 16 + xj_hexv(xj_k[8 * i + j]);
        j = j + 1;
    }
    return v;
}

const XJ_EAX = 0;
const XJ_ECX = 1;
const XJ_EDX = 2;
const XJ_EBX = 3;

// dst = ror(v, r1) ^ ror(v, r2) ^ (shr or ror)(v, r3); tmp clobbered.
fn xj_s2sig(dst: u64, tmp: u64, v: u64, r1: u64, r2: u64, r3: u64, last: u64) -> u64 {
    xj_asm_rr32(XJ_MOV, dst, v);
    xj_asm_sh32(XJ_ROR, dst, r1);
    xj_asm_rr32(XJ_MOV, tmp, v);
    xj_asm_sh32(XJ_ROR, tmp, r2);
    xj_asm_rr32(XJ_XOR, dst, tmp);
    xj_asm_rr32(XJ_MOV, tmp, v);
    xj_asm_sh32(last, tmp, r3);
    return xj_asm_rr32(XJ_XOR, dst, tmp);
}

fn xj_sha256_build() -> u64 {
    if xj_s2_fn != 0 {
        return xj_s2_fn;
    }
    xj_begin();
    xj_asm_push(XJ_EBX);
    let k = 12;
    while k < 16 fuel 4 {
        xj_asm_push(k);
        k = k + 1;
    }
    let top = xj_pos;
    k = 0;
    while k < 8 fuel 8 {
        xj_asm_m32(XJ_MOV + 2, 8 + k, XJ_RDI, 4 * k);
        k = k + 1;
    }
    let i = 0;
    while i < 64 fuel 64 {
        // register of name j (0 = a .. 7 = h) in round i
        let ra = 8 + ((64 - i) % 8);
        let rb = 8 + ((65 - i) % 8);
        let rc = 8 + ((66 - i) % 8);
        let rd = 8 + ((67 - i) % 8);
        let re = 8 + ((68 - i) % 8);
        let rf = 8 + ((69 - i) % 8);
        let rg = 8 + ((70 - i) % 8);
        let rh = 8 + ((71 - i) % 8);
        if i < 16 {
            xj_asm_m32(XJ_MOV + 2, XJ_EAX, XJ_RSI, 4 * i);
            xj_asm_bswap32(XJ_EAX);
        } else {
            // eax = sigma1(W[i-2]) + W[i-7] + sigma0(W[i-15]) + W[i-16]
            xj_asm_m32(XJ_MOV + 2, XJ_EBX, XJ_RDI, 32 + 4 * (i - 2));
            xj_s2sig(XJ_EAX, XJ_EDX, XJ_EBX, 17, 19, 10, XJ_SHR);
            xj_asm_m32(XJ_ADD + 2, XJ_EAX, XJ_RDI, 32 + 4 * (i - 7));
            xj_asm_m32(XJ_ADD + 2, XJ_EAX, XJ_RDI, 32 + 4 * (i - 16));
            xj_asm_m32(XJ_MOV + 2, XJ_EBX, XJ_RDI, 32 + 4 * (i - 15));
            xj_s2sig(XJ_ECX, XJ_EDX, XJ_EBX, 7, 18, 3, XJ_SHR);
            xj_asm_rr32(XJ_ADD, XJ_EAX, XJ_ECX);
        }
        xj_asm_m32(XJ_MOV, XJ_EAX, XJ_RDI, 32 + 4 * i);
        // t1 = W + h + K + Sigma1(e) + Ch(e, f, g)
        xj_asm_rr32(XJ_ADD, XJ_EAX, rh);
        xj_asm_addi32(XJ_EAX, xj_kv(i));
        xj_s2sig(XJ_ECX, XJ_EDX, re, 6, 11, 25, XJ_ROR);
        xj_asm_rr32(XJ_ADD, XJ_EAX, XJ_ECX);
        xj_asm_rr32(XJ_MOV, XJ_ECX, rf);
        xj_asm_rr32(XJ_XOR, XJ_ECX, rg);
        xj_asm_rr32(XJ_AND, XJ_ECX, re);
        xj_asm_rr32(XJ_XOR, XJ_ECX, rg);
        xj_asm_rr32(XJ_ADD, XJ_EAX, XJ_ECX);
        // d += t1 (d's register is the next e)
        xj_asm_rr32(XJ_ADD, rd, XJ_EAX);
        // h = t1 + Sigma0(a) + Maj(a, b, c) (h's register is the next a)
        xj_s2sig(XJ_ECX, XJ_EDX, ra, 2, 13, 22, XJ_ROR);
        xj_asm_rr32(XJ_ADD, XJ_EAX, XJ_ECX);
        xj_asm_rr32(XJ_MOV, XJ_ECX, ra);
        xj_asm_rr32(XJ_OR, XJ_ECX, rb);
        xj_asm_rr32(XJ_AND, XJ_ECX, rc);
        xj_asm_rr32(XJ_MOV, XJ_EDX, ra);
        xj_asm_rr32(XJ_AND, XJ_EDX, rb);
        xj_asm_rr32(XJ_OR, XJ_ECX, XJ_EDX);
        xj_asm_rr32(XJ_ADD, XJ_EAX, XJ_ECX);
        xj_asm_rr32(XJ_MOV, rh, XJ_EAX);
        i = i + 1;
    }
    // H[k] += state (after 64 rounds the names are back on r8..r15)
    k = 0;
    while k < 8 fuel 8 {
        xj_asm_m32(XJ_ADD, 8 + k, XJ_RDI, 4 * k);
        k = k + 1;
    }
    xj_asm_addi64(XJ_RSI, 64);
    xj_asm_dec32_m(XJ_RDI, 288);
    xj_asm_jnz32(top);
    k = 16;
    while k > 12 fuel 4 {
        k = k - 1;
        xj_asm_pop(k);
    }
    xj_asm_pop(XJ_EBX);
    xj_asm_ret();
    xj_s2_fn = xj_end();
    jm_fn(xj_s2_fn, xj_len, bufaddr(xj_jm_names), 1);
    return xj_s2_fn;
}

// ---- SHA extensions: sha256 compression on sha256rnds2 / msg1 / msg2,
// and a cpuid probe.
//
// xmm forms (xmm registers 0..15; legacy SSE encodings [66|F3] [REX] 0F
// [38|3A] op ModRM, the ones GNU as picks):
//   xjn_movdqa(d, s)        66 0F 6F       xjn_paddd(d, s)      66 0F FE
//   xjn_punpckhqdq(d, s)    66 0F 6D       xjn_pshufb(d, s)     66 0F 38 00
//   xjn_pshufd(d, s, ib)    66 0F 70 ib
//   xjn_palignr(d, s, ib)   66 0F 3A 0F ib xjn_pblendw(d, s, ib) 66 0F 3A 0E ib
//   xjn_sha256rnds2(d, s)   0F 38 CB (implicit xmm0 = wk)
//   xjn_sha256msg1(d, s)    0F 38 CC       xjn_sha256msg2(d, s) 0F 38 CD
//   xjn_movdqu_load(x, base, disp)  F3 0F 6F, [base + disp32]
//   xjn_movdqu_store(base, disp, x) F3 0F 7F
//   xjn_cpuid()             0F A2
// (d is the AT&T destination, the last operand; s the first.)
//
// xjn_probe_build() -> f, f(leaf, out): cpuid(leaf, subleaf 0); stores
//   eax ebx ecx edx as u32 LE at out[0..16]. Saves rbx.
// xjn_have() -> 1 when the CPU has SHA (leaf 7 ebx bit 29), SSSE3 (leaf 1
//   ecx bit 9, pshufb) and SSE4.1 (leaf 1 ecx bit 19, pblendw), else 2;
//   cached in xjn_ok (0 unknown, 1 yes, 2 no; a caller may set xjn_nosha
//   to 1 first to force the generic path).
// xjn_sha256_build() -> f (also xjn_code; code bytes in xjn_len), f(st,
//   src) with st = xjn_st (512 bytes, filled here): H[0..8] (u32 LE at st)
//   || K[0..64] (u32 LE, st + 32) || block count (u32 at st + 288, >= 1) ||
//   the big-endian byte shuffle (16 bytes at st + 304). src = the first of
//   count consecutive 64-byte blocks (any alignment). H += compress(block)
//   for each; K and the shuffle are left as they are. The schedule is
//   Linux's arch/x86/crypto/sha256_ni_asm.S: xmm0 = MSG (sha256rnds2's
//   implicit operand), xmm1/xmm2 = ABEF/CDGH, xmm3-6 the message schedule,
//   xmm7 temp, xmm8 the shuffle, xmm9/xmm10 the saved state. No branch or
//   address depends on the data (constant time). Run it only when
//   xjn_have() == 1 (SIGILL otherwise); building it needs no CPU support.

var xjn_code: u64;
var xjn_len: u64;
var xjn_st: u64;
var xjn_probe: u64;
var xjn_probe_len: u64;
var xjn_ok: u64;
var xjn_nosha: u64;
var xjn_cpu: u64;          // 16-byte probe output buffer

const XJN_MSG = 0;
const XJN_S0 = 1;
const XJN_S1 = 2;
const XJN_TMP = 7;
const XJN_SHUF = 8;

// [pfx] [REX] 0F [esc] op ModRM(reg, rm), mod 11.
fn xjn_rr(pfx: u64, esc: u64, op: u64, reg: u64, rm: u64) -> u64 {
    if pfx != 0 {
        xj_b(pfx);
    }
    xj_rex(0, reg, rm);
    xj_b(0x0f);
    if esc != 0 {
        xj_b(esc);
    }
    xj_b(op);
    return xj_modrm_rr(reg, rm);
}

fn xjn_movdqa(d: u64, s: u64) -> u64 {
    return xjn_rr(0x66, 0, 0x6f, d, s);
}

fn xjn_paddd(d: u64, s: u64) -> u64 {
    return xjn_rr(0x66, 0, 0xfe, d, s);
}

fn xjn_punpckhqdq(d: u64, s: u64) -> u64 {
    return xjn_rr(0x66, 0, 0x6d, d, s);
}

fn xjn_pshufb(d: u64, s: u64) -> u64 {
    return xjn_rr(0x66, 0x38, 0x00, d, s);
}

fn xjn_pshufd(d: u64, s: u64, ib: u64) -> u64 {
    xjn_rr(0x66, 0, 0x70, d, s);
    return xj_b(ib);
}

fn xjn_palignr(d: u64, s: u64, ib: u64) -> u64 {
    xjn_rr(0x66, 0x3a, 0x0f, d, s);
    return xj_b(ib);
}

fn xjn_pblendw(d: u64, s: u64, ib: u64) -> u64 {
    xjn_rr(0x66, 0x3a, 0x0e, d, s);
    return xj_b(ib);
}

fn xjn_sha256rnds2(d: u64, s: u64) -> u64 {
    return xjn_rr(0, 0x38, 0xcb, d, s);
}

fn xjn_sha256msg1(d: u64, s: u64) -> u64 {
    return xjn_rr(0, 0x38, 0xcc, d, s);
}

fn xjn_sha256msg2(d: u64, s: u64) -> u64 {
    return xjn_rr(0, 0x38, 0xcd, d, s);
}

fn xjn_movdqu(op: u64, x: u64, base: u64, disp: u64) -> u64 {
    xj_b(0xf3);
    xj_rex(0, x, base);
    xj_b(0x0f);
    xj_b(op);
    return xj_modrm_m(x, base, disp);
}

fn xjn_movdqu_load(x: u64, base: u64, disp: u64) -> u64 {
    return xjn_movdqu(0x6f, x, base, disp);
}

fn xjn_movdqu_store(base: u64, disp: u64, x: u64) -> u64 {
    return xjn_movdqu(0x7f, x, base, disp);
}

fn xjn_cpuid() -> u64 {
    xj_b(0x0f);
    return xj_b(0xa2);
}

fn xjn_probe_build() -> u64 {
    if xjn_probe != 0 {
        return xjn_probe;
    }
    xj_begin();
    xj_asm_push(XJ_EBX);
    xj_asm_rr32(XJ_MOV, XJ_EAX, XJ_RDI);
    xj_asm_rr32(XJ_XOR, XJ_ECX, XJ_ECX);
    xjn_cpuid();
    xj_asm_m32(XJ_MOV, XJ_EAX, XJ_RSI, 0);
    xj_asm_m32(XJ_MOV, XJ_EBX, XJ_RSI, 4);
    xj_asm_m32(XJ_MOV, XJ_ECX, XJ_RSI, 8);
    xj_asm_m32(XJ_MOV, XJ_EDX, XJ_RSI, 12);
    xj_asm_pop(XJ_EBX);
    xj_asm_ret();
    xjn_probe_len = xj_pos;
    xjn_probe = xj_end();
    jm_fn(xjn_probe, xj_len, bufaddr(xj_jm_names), 2);
    return xjn_probe;
}

@span(a, 4)
fn xjn_get32(a: u64) -> u64 {
    return load8(a) | (load8(a + 1) << 8) | (load8(a + 2) << 16) | (load8(a + 3) << 24);
}

// One probe, the u32 at off (0, 4, 8 or 12) of what it writes: k 0 CPUID
// leaf (subleaf 0) through xjn_probe_build's page (eax ebx ecx edx at 0 4
// 8 12), k 1 XGETBV 0 through xjk_xgetbv_build's (XCR0's low and high
// words at 0 4).
@modifies_assumed("x86_jit.tl's CPUID and XGETBV probe pages store only through their arguments (tests/jit_stores)") @trusted("CPUID and XGETBV probes: runs xjn_probe_build's page (k 0) or xjk_xgetbv_build's (k 1) through call2, which writes to the 16-byte arena block xjn_cpu, and reads the u32 at off (at most 12) back") @pre(off <= 12)
fn xj_probe(k: u64, leaf: u64, off: u64) -> u64 {
    // wasm has no cpuid (and no JIT): no features, the portable paths
    if TL_WASM != 0 {
        return 0;
    }
    if xjn_cpu == 0 {
        xjn_cpu = arena_alloc(16);
    }
    if k == 0 {
        call2(xjn_probe_build(), leaf, xjn_cpu);
    } else {
        call2(xjk_xgetbv_build(), xjn_cpu, 0);
    }
    return xjn_get32(xjn_cpu + off);
}

@once fn xjn_have() -> u64 {
    if xjn_ok != 0 {
        return xjn_ok;
    }
    xjn_probe_build();
    xjn_ok = 2;
    if xjn_nosha != 0 {
        return xjn_ok;
    }
    if xj_probe(0, 0, 0) < 7 {
        return xjn_ok;
    }
    let c1 = xj_probe(0, 1, 8);
    let b7 = xj_probe(0, 7, 4);
    if ((b7 >> 29) & 1) == 1 && ((c1 >> 9) & 1) == 1 && ((c1 >> 19) & 1) == 1 {
        xjn_ok = 1;
    }
    return xjn_ok;
}

// Four rounds from i (Linux's do_4rounds) with schedule registers m0..m3.
fn xjn_4(i: u64, m0: u64, m1: u64, m2: u64, m3: u64) -> u64 {
    if i < 16 {
        xjn_movdqu_load(m0, XJ_RSI, 4 * i);
        xjn_pshufb(m0, XJN_SHUF);
    }
    xjn_movdqu_load(XJN_MSG, XJ_RDI, 32 + 4 * i);    // K[i..i+4]
    xjn_paddd(XJN_MSG, m0);
    xjn_sha256rnds2(XJN_S1, XJN_S0);
    if i >= 12 && i < 60 {
        xjn_movdqa(XJN_TMP, m0);
        xjn_palignr(XJN_TMP, m3, 4);
        xjn_paddd(m1, XJN_TMP);
        xjn_sha256msg2(m1, m0);
    }
    xjn_punpckhqdq(XJN_MSG, XJN_MSG);
    xjn_sha256rnds2(XJN_S0, XJN_S1);
    if i >= 4 && i < 52 {
        xjn_sha256msg1(m3, m0);
    }
    return 0;
}

// Allocates xjn_st and fills its K table (st + 32) and byte-swap mask (st + 304).
fn xjn_st_fill() -> u64 {
    let st = rt_alloc(512);
    xjn_st = st;
    let i = 0;
    while i < 64 fuel 64 {
        let k = xj_kv(i);
        store8(st + 32 + 4 * i, k & 255);
        store8(st + 32 + 4 * i + 1, (k >> 8) & 255);
        store8(st + 32 + 4 * i + 2, (k >> 16) & 255);
        store8(st + 32 + 4 * i + 3, (k >> 24) & 255);
        i = i + 1;
    }
    i = 0;
    while i < 16 fuel 16 {
        store8(st + 304 + i, (i & 12) + 3 - (i & 3));  // 3 2 1 0 7 6 5 4 ...
        i = i + 1;
    }
    return 0;
}

fn xjn_sha256_build() -> u64 {
    if xjn_code != 0 {
        return xjn_code;
    }
    xjn_st_fill();
    xj_begin();
    xjn_movdqu_load(XJN_S0, XJ_RDI, 0);
    xjn_movdqu_load(XJN_S1, XJ_RDI, 16);
    xjn_pshufd(XJN_S0, XJN_S0, 0xb1);                  // CDAB
    xjn_pshufd(XJN_S1, XJN_S1, 0x1b);                  // EFGH
    xjn_movdqa(XJN_TMP, XJN_S0);
    xjn_palignr(XJN_S0, XJN_S1, 8);                    // ABEF
    xjn_pblendw(XJN_S1, XJN_TMP, 0xf0);                // CDGH
    xjn_movdqu_load(XJN_SHUF, XJ_RDI, 304);
    let top = xj_pos;
    xjn_movdqa(9, XJN_S0);
    xjn_movdqa(10, XJN_S1);
    let i = 0;
    while i < 64 fuel 4 {
        xjn_4(i, 3, 4, 5, 6);
        xjn_4(i + 4, 4, 5, 6, 3);
        xjn_4(i + 8, 5, 6, 3, 4);
        xjn_4(i + 12, 6, 3, 4, 5);
        i = i + 16;
    }
    xjn_paddd(XJN_S0, 9);
    xjn_paddd(XJN_S1, 10);
    xj_asm_addi64(XJ_RSI, 64);
    xj_asm_dec32_m(XJ_RDI, 288);
    xj_asm_jnz32(top);
    xjn_pshufd(XJN_S0, XJN_S0, 0x1b);                  // FEBA
    xjn_pshufd(XJN_S1, XJN_S1, 0xb1);                  // DCHG
    xjn_movdqa(XJN_TMP, XJN_S0);
    xjn_pblendw(XJN_S0, XJN_S1, 0xf0);                 // DCBA
    xjn_palignr(XJN_S1, XJN_TMP, 8);                   // HGFE
    xjn_movdqu_store(XJ_RDI, 0, XJN_S0);
    xjn_movdqu_store(XJ_RDI, 16, XJN_S1);
    xj_asm_ret();
    xjn_len = xj_pos;
    xjn_code = xj_end();
    jm_fn(xjn_code, xj_len, bufaddr(xj_jm_names), 3);
    return xjn_code;
}


// ---- keccak-f[1600]

// xj_keccak_build() -> f, f(st, src): st = the 25 lanes A[x + 5y] (u64 LE
// at st + 8 i) || a 25-lane scratch (st + 200) || the 24 round constants
// (st + 400, the caller's: keccak.tl's krc) || block count (u64 at st +
// 600, >= 1); src = count consecutive 136-byte blocks. For each block: A
// ^= the block's 17 words, then the 24 rounds (theta, rho, pi, chi, iota)
// unrolled, ping-ponging between the lanes and the scratch (24 rounds end
// in the lanes). C and B in rax rcx rdx rbx rbp, D in r8..r12, the chi
// temp in r13, all-ones in r14 (chi's not). No branches but the block
// loop: constant time.
var xj_kc_fn: u64;
// rho offsets of A[x + 5y], two decimal digits each
var xj_krho: [u8; 51] = "00016228273644065520031043253941451521081802615614";
var xj_kcsaved: [u8; 5] = "35cde";

@total fn xj_kb(i: u64) -> u64 {
    if i < 4 {
        return i;
    }
    return 5;
}

fn xj_keccak_build() -> u64 {
    if xj_kc_fn != 0 {
        return xj_kc_fn;
    }
    xj_begin();
    let i = 0;
    while i < 5 fuel 5 {
        xj_asm_push(xj_hexv(xj_kcsaved[i]));
        i = i + 1;
    }
    xj_asm_rr64(XJ_XOR, 14, 14);
    xj_asm_addi64(14, 18446744073709551615);
    let top = xj_pos;
    i = 0;
    while i < 17 fuel 17 {
        xj_asm_m64(XJ_MOV + 2, 13, XJ_RSI, 8 * i);
        xj_asm_m64(XJ_XOR, 13, XJ_RDI, 8 * i);
        i = i + 1;
    }
    let r = 0;
    while r < 24 fuel 24 {
        let s = 200 * (r % 2);
        let d = 200 - s;
        // theta: C[x] in B regs, D[x] = C[x - 1] ^ rol(C[x + 1], 1)
        let x = 0;
        while x < 5 fuel 5 {
            xj_asm_m64(XJ_MOV + 2, xj_kb(x), XJ_RDI, s + 8 * x);
            let y = 1;
            while y < 5 fuel 4 {
                xj_asm_m64(XJ_XOR + 2, xj_kb(x), XJ_RDI, s + 8 * (x + 5 * y));
                y = y + 1;
            }
            x = x + 1;
        }
        x = 0;
        while x < 5 fuel 5 {
            xj_asm_rr64(XJ_MOV, 8 + x, xj_kb((x + 1) % 5));
            xj_asm_sh64(XJ_ROL, 8 + x, 1);
            xj_asm_rr64(XJ_XOR, 8 + x, xj_kb((x + 4) % 5));
            x = x + 1;
        }
        // output row q: B[p] = rol(A[x + 5p] ^ D[x], rho) with x = (3q + p)
        // mod 5 (pi), then chi into the other buffer, iota on lane 0
        let q = 0;
        while q < 5 fuel 5 {
            let pp = 0;
            while pp < 5 fuel 5 {
                let ax = (3 * q + pp) % 5;
                let li = ax + 5 * pp;
                xj_asm_m64(XJ_MOV + 2, xj_kb(pp), XJ_RDI, s + 8 * li);
                xj_asm_rr64(XJ_XOR, xj_kb(pp), 8 + ax);
                let ro = 10 * (xj_krho[2 * li] & 15) + (xj_krho[2 * li + 1] & 15);
                if ro != 0 {
                    xj_asm_sh64(XJ_ROL, xj_kb(pp), ro);
                }
                pp = pp + 1;
            }
            pp = 0;
            while pp < 5 fuel 5 {
                xj_asm_rr64(XJ_MOV, 13, xj_kb((pp + 1) % 5));
                xj_asm_rr64(XJ_XOR, 13, 14);
                xj_asm_rr64(XJ_AND, 13, xj_kb((pp + 2) % 5));
                xj_asm_rr64(XJ_XOR, 13, xj_kb(pp));
                if q == 0 && pp == 0 {
                    xj_asm_m64(XJ_XOR + 2, 13, XJ_RDI, 400 + 8 * r);
                }
                xj_asm_m64(XJ_MOV, 13, XJ_RDI, d + 8 * (pp + 5 * q));
                pp = pp + 1;
            }
            q = q + 1;
        }
        r = r + 1;
    }
    xj_asm_addi64(XJ_RSI, 136);
    xj_asm_dec64_m(XJ_RDI, 600);
    xj_asm_jnz32(top);
    i = 5;
    while i > 0 fuel 5 {
        i = i - 1;
        xj_asm_pop(xj_hexv(xj_kcsaved[i]));
    }
    xj_asm_ret();
    xj_kc_fn = xj_end();
    jm_fn(xj_kc_fn, xj_len, bufaddr(xj_jm_names), 4);
    return xj_kc_fn;
}


// ---- keccak-f[1600] on AVX-512 (F + VL): one lane per xmm register
//
// xjk_have() -> 1 when cpuid reports AVX-512F (leaf 7 ebx bit 16) and
//   AVX-512VL (bit 31) and the OS saves the opmask and zmm state (OSXSAVE,
//   leaf 1 ecx bit 27, then xgetbv XCR0 bits 1 2 5 6 7), else 2; cached in
//   xjk_ok (a caller may set 2 first to force xj_keccak_build's plain code).
//   It also sets xjk_ifma to cpuid's AVX512IFMA bit (leaf 7 ebx bit 21).
// xjk_build() -> f, f(ctl, src), ctl (XJK_CTL bytes, the caller's):
//     ctl + 0    iterations: nb + 1 for nb whole blocks at src (counts
//                down to 0)
//     ctl + 8    dst
//     ctl + 16   the 24 round constants (u64)
//     ctl + 208  a 136-byte block (the caller's padded last block)
//     ctl + 344  mode: 0 hash, 1 permute
//     ctl + 352  address of the last block (ctl + 208, or ctl + 360)
//     ctl + 360  136 zero bytes
//   Mode 0 starts from the zero state, mode 1 loads the 25 lanes A[x + 5y]
//   (u64 LE) at dst. Then each of the nb blocks at src and finally the
//   block at [ctl + 352] is xored into lanes 0..16 and keccak-f[1600]
//   applied. Mode 0 stores lanes 0..3 (keccak256's digest) at dst, mode 1
//   all 25 (with the zero block as the last block that is one permutation).
// The lanes live in xmm0..xmm31 (128-bit EVEX forms; only the low qword
// matters) and never touch memory inside the loop. A round: C[x] (a move
// and two vpternlogq xor3), all five D[x] = C[x - 1] ^ rol(C[x + 1], 1)
// in the C registers and two more, then row by row of the output: the five
// lanes pi brings there get ^= D and rho (vprolq), then chi (0xd2: a ^ (~b
// & c)), two lanes into fresh registers since the row's first two inputs
// are read again. pi itself is a renaming at generation time; the block
// loop moves the lanes back to xmm0..24 at its end (xjk_home). Run only
// when xjk_have() == 1 (SIGILL otherwise); building needs no CPU support.
// No branch but the mode and the public block loop, no data-dependent
// address: constant time. One 24-round body, about 18 KB.
//
// EVEX forms (W1; L'L from xjk_ll: 00 xmm, 10 zmm for the 8-way code; no
// masking; [base + disp32] memory operands; {1to2} is {1to8} on zmm):
//   xjk_vpxorq(d, a, b)              EVEX.66.0F EF      d = a ^ b
//   xjk_vpxorq_bc(d, a, base, disp)  same, b = the u64 at [base+disp]{1to2}
//   xjk_vpternlogq(d, a, b, imm)     EVEX.66.0F3A 25 ib
//   xjk_vprolq(d, s, n)              EVEX.66.0F 72 /1 ib
//   xjk_vmovdqa64(d, s)              EVEX.66.0F 6F
//   xjk_vmovq_load(x, base, disp)    EVEX.66.0F 6E (as GNU as picks)
//   xjk_vmovq_store(base, disp, x)   EVEX.66.0F 7E
// and xjk_xgetbv() (0F 01 D0), xj_asm_jz32(target) (0F 84 rel32),
// xj_asm_test64(a, b) (REX.W 85).

const XJK_CTL = 872;

var xjk_ok: u64;
var xjk_ifma: u64;         // xjk_have's cpuid leaf 7 AVX512IFMA bit (ebx 21)
var xjk_xg: u64;
var xjk_fn: u64;
var xjk_len: u64;          // its code size
@range(31) var xjk_lr: [u64; 25];     // register of lane i
@range(31) var xjk_nl: [u64; 25];     // chi's output registers, then xjk_lr
@range(31) var xjk_bv: [u64; 25];     // after rho and pi: register of B[j]
var xjk_used: [u64; 32];   // 1 while the register holds a lane or C/D
var xjk_c: [u64; 5];
var xjk_d: [u64; 5];
var xjk_ll: u64;           // EVEX L'L: 0 xmm (xjk_build), 2 zmm (xjk8_build)
var xjk_aaa: u64;          // EVEX opmask register (0: none)
var xjk_z: u64;            // EVEX z: 1 zeroes the masked-off elements
var xjk_w0: u64;           // 1: EVEX.W0 (vmovdqu8), else W1

fn xjk_evex(reg: u64, v: u64, rm: u64, mem: u64, mm: u64, pp: u64, bc: u64) -> u64 {
    xj_b(0x62);
    let x = 1;
    if mem == 0 {
        x = ((rm >> 4) & 1) ^ 1;
    }
    xj_b(((((reg >> 3) & 1) ^ 1) << 7) | (x << 6) | ((((rm >> 3) & 1) ^ 1) << 5) | ((((reg >> 4) & 1) ^ 1) << 4) | mm);
    xj_b(((1 - xjk_w0) << 7) | (((v & 15) ^ 15) << 3) | 4 | pp);
    return xj_b((xjk_z << 7) | (xjk_ll << 5) | (bc << 4) | ((((v >> 4) & 1) ^ 1) << 3) | xjk_aaa);
}

fn xjk_vpxorq(d: u64, a: u64, b: u64) -> u64 {
    xjk_evex(d, a, b, 0, 1, 1, 0);
    xj_b(0xef);
    return xj_modrm_rr(d, b);
}

fn xjk_vpxorq_bc(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    xjk_evex(d, a, base, 1, 1, 1, 1);
    xj_b(0xef);
    return xj_modrm_m(d, base, disp);
}

fn xjk_vpternlogq(d: u64, a: u64, b: u64, imm: u64) -> u64 {
    xjk_evex(d, a, b, 0, 3, 1, 0);
    xj_b(0x25);
    xj_modrm_rr(d, b);
    return xj_b(imm);
}

fn xjk_vprolq(d: u64, s: u64, n: u64) -> u64 {
    xjk_evex(1, d, s, 0, 1, 1, 0);
    xj_b(0x72);
    xj_modrm_rr(1, s);
    return xj_b(n);
}

fn xjk_vmovdqa64(d: u64, s: u64) -> u64 {
    xjk_evex(d, 0, s, 0, 1, 1, 0);
    xj_b(0x6f);
    return xj_modrm_rr(d, s);
}

fn xjk_vmovq_load(x: u64, base: u64, disp: u64) -> u64 {
    xjk_evex(x, 0, base, 1, 1, 1, 0);
    xj_b(0x6e);
    return xj_modrm_m(x, base, disp);
}

fn xjk_vmovq_store(base: u64, disp: u64, x: u64) -> u64 {
    xjk_evex(x, 0, base, 1, 1, 1, 0);
    xj_b(0x7e);
    return xj_modrm_m(x, base, disp);
}

fn xjk_xgetbv() -> u64 {
    xj_b(0x0f);
    xj_b(0x01);
    return xj_b(0xd0);
}

fn xj_asm_jz32(target: u64) -> u64 {
    xj_b(0x0f);
    xj_b(0x84);
    return xj_d32(wsub(target, xj_pos + 4));
}

fn xj_asm_test64(a: u64, b: u64) -> u64 {
    return xj_asm_rr64(0x85, a, b);
}

// A forward jz/jnz (jcc 0x84/0x85) whose target is set by xjk_land.
fn xjk_fwd(jcc: u64) -> u64 {
    let at = xj_pos;
    xj_b(0x0f);
    xj_b(jcc);
    xj_d32(0);
    return at;
}

// The 4 bytes at offset at of the JIT page set to v (little-endian): the
// rel32 of a forward branch xjk_fwd or xjk_fwd5 emitted, which xjk_land
// and xjk_land5 set.
@trusted("patches the 4 bytes at offset at (at + 4 <= xj_pos: the rel32 of a forward jcc xjk_fwd or jmp/call xjk_fwd5 emitted) in the JIT page xj_code") fn xj_patch32(at: u64, v: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        store8(xj_code + at + i, (v >> (8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// The forward jcc xjk_fwd emitted at offset at lands at xj_pos.
fn xjk_land(at: u64) -> u64 {
    return xj_patch32(wadd(at, 2), wsub(xj_pos, wadd(at, 6)));
}

// A forward jmp/call (op 0xe9/0xe8, rel32) whose target xjk_land5 sets.
fn xjk_fwd5(op: u64) -> u64 {
    let at = xj_pos;
    xj_b(op);
    xj_d32(0);
    return at;
}

// The forward jmp/call xjk_fwd5 emitted at offset at lands at xj_pos.
fn xjk_land5(at: u64) -> u64 {
    return xj_patch32(wadd(at, 1), wsub(xj_pos, wadd(at, 5)));
}

// jb rel32 (0F 82), jmp rel32 (E9), call rel32 (E8) to buffer offset
// target.
fn xj_asm_jb32(target: u64) -> u64 {
    xj_b(0x0f);
    xj_b(0x82);
    return xj_d32(wsub(target, xj_pos + 4));
}

fn xj_asm_jmp32(target: u64) -> u64 {
    xj_b(0xe9);
    return xj_d32(wsub(target, xj_pos + 4));
}

fn xj_asm_call32(target: u64) -> u64 {
    xj_b(0xe8);
    return xj_d32(wsub(target, xj_pos + 4));
}

// ALU op /ext with an immediate on a 64-bit register (low 32 bits of imm,
// sign-extended): 83 /ext ib when it fits a signed byte, the short rax
// form (ext << 3 | 5) id, else 81 /ext id. ext: 1 or, 5 sub, 7 cmp.
fn xj_alui64(ext: u64, r: u64, imm: u64) -> u64 {
    let v = imm & 4294967295;
    xj_rex(1, 0, r);
    if v < 128 || v >= 4294967168 {
        xj_b(0x83);
        xj_modrm_rr(ext, r);
        return xj_b(v);
    }
    if r == 0 {
        xj_b((ext << 3) | 5);
    } else {
        xj_b(0x81);
        xj_modrm_rr(ext, r);
    }
    return xj_d32(v);
}

fn xj_asm_ori64(r: u64, imm: u64) -> u64 {
    return xj_alui64(1, r, imm);
}

fn xj_asm_subi64(r: u64, imm: u64) -> u64 {
    return xj_alui64(5, r, imm);
}

fn xj_asm_cmpi64(r: u64, imm: u64) -> u64 {
    return xj_alui64(7, r, imm);
}

// cmovb d, s (REX.W 0F 42).
fn xj_asm_cmovb64(d: u64, s: u64) -> u64 {
    xj_rex(1, d, s);
    xj_b(0x0f);
    xj_b(0x42);
    return xj_modrm_rr(d, s);
}

// bzhi d, s, idx (BMI2, VEX.LZ.0F38.W1 F5): d = s with bits idx.. cleared.
fn xj_asm_bzhi64(d: u64, s: u64, idx: u64) -> u64 {
    xj_b(0xc4);
    xj_b(((((d >> 3) & 1) ^ 1) << 7) | 0x40 | ((((s >> 3) & 1) ^ 1) << 5) | 2);
    xj_b(0x80 | ((idx ^ 15) << 3));
    xj_b(0xf5);
    return xj_modrm_rr(d, s);
}

// kmovq k, r64 (VEX.L0.F2.0F.W1 92).
fn xjk_kmovq_kr(k: u64, r: u64) -> u64 {
    xj_b(0xc4);
    xj_b(0xc0 | ((((r >> 3) & 1) ^ 1) << 5) | 1);
    xj_b(0xfb);
    xj_b(0x92);
    return xj_modrm_rr(k, r);
}

// kxnorw d, a, b (VEX.L1.0F.W0 46; k registers).
fn xjk_kxnorw(d: u64, a: u64, b: u64) -> u64 {
    xj_b(0xc5);
    xj_b(0x80 | ((a ^ 15) << 3) | 4);
    xj_b(0x46);
    return xj_modrm_rr(d, b);
}

// kmovw k, [base + disp32] (VEX.L0.0F.W0 90).
fn xjk_kmovw_load(k: u64, base: u64, disp: u64) -> u64 {
    if base < 8 {
        xj_b(0xc5);
        xj_b(0xf8);
    } else {
        xj_b(0xc4);
        xj_b(0xc1);
        xj_b(0x78);
    }
    xj_b(0x90);
    return xj_modrm_m(k, base, disp);
}

fn xjk_vzeroupper() -> u64 {
    xj_b(0xc5);
    xj_b(0xf8);
    return xj_b(0x77);
}

// vmovdqu8 zmm x{k}{z}, [base + disp32] (EVEX.512.F2.0F.W0 6F, AVX512BW).
fn xjk_vmovdqu8_load_kz(x: u64, k: u64, base: u64, disp: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_aaa = k;
    xjk_z = 1;
    xjk_w0 = 1;
    xjk_evex(x, 0, base, 1, 1, 3, 0);
    xjk_aaa = 0;
    xjk_z = 0;
    xjk_w0 = 0;
    xjk_ll = ll;
    xj_b(0x6f);
    return xj_modrm_m(x, base, disp);
}

// vpxorq zmm d, zmm a, [base + disp32] (EVEX.512.66.0F.W1 EF, 64 bytes).
fn xjk_vpxorq_m(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_evex(d, a, base, 1, 1, 1, 0);
    xjk_ll = ll;
    xj_b(0xef);
    return xj_modrm_m(d, base, disp);
}

// vmovdqu64 zmm x, [base + disp32] (EVEX.512.F3.0F.W1 6F).
fn xjk_vmovdqu64_load(x: u64, base: u64, disp: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_evex(x, 0, base, 1, 1, 2, 0);
    xjk_ll = ll;
    xj_b(0x6f);
    return xj_modrm_m(x, base, disp);
}

// vmovdqu64 [base + disp32]{k}, zmm x (EVEX.512.F3.0F.W1 7F; k 0: all).
fn xjk_vmovdqu64_store_k(base: u64, disp: u64, x: u64, k: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_aaa = k;
    xjk_evex(x, 0, base, 1, 1, 2, 0);
    xjk_aaa = 0;
    xjk_ll = ll;
    xj_b(0x7f);
    return xj_modrm_m(x, base, disp);
}

// vpgatherqq zmm d{k}, [base + zmm idx * 1 + disp32] (EVEX.512.66.0F38.W1
// 91 /vsib); clears k. d, idx and k distinct, k != 0.
fn xjk_vpgatherqq(d: u64, k: u64, base: u64, idx: u64, disp: u64) -> u64 {
    xj_b(0x62);
    xj_b(((((d >> 3) & 1) ^ 1) << 7) | ((((idx >> 3) & 1) ^ 1) << 6) | ((((base >> 3) & 1) ^ 1) << 5) | ((((d >> 4) & 1) ^ 1) << 4) | 2);
    xj_b(0xfd);
    xj_b(0x40 | ((((idx >> 4) & 1) ^ 1) << 3) | k);
    xj_b(0x91);
    xj_b(0x80 | ((d & 7) << 3) | 4);
    xj_b(((idx & 7) << 3) | (base & 7));
    return xj_d32(disp);
}

// What xjk_have read (0 where it stopped before the read): CPUID.1 ECX,
// CPUID.7 EBX and XCR0's low word, for the start-up line that names the
// cipher path (node/val_glue.tl vg_cj_line).
var xjk_c1: u64;
var xjk_b7: u64;
var xjk_xcr0: u64;
// Keeps word v as xjk_c1 (k 1), xjk_b7 (k 7) or xjk_xcr0 (k 0); v.
fn xjk_note(k: u64, v: u64) -> u64 {
    if k == 1 {
        xjk_c1 = v;
    } else if k == 7 {
        xjk_b7 = v;
    } else {
        xjk_xcr0 = v;
    }
    return v;
}

// f(out): XCR0 as u32 LE at out[0..8] (eax, edx of xgetbv 0).
fn xjk_xgetbv_build() -> u64 {
    if xjk_xg != 0 {
        return xjk_xg;
    }
    xj_begin();
    xj_asm_rr32(XJ_XOR, XJ_ECX, XJ_ECX);
    xjk_xgetbv();
    xj_asm_m32(XJ_MOV, XJ_EAX, XJ_RDI, 0);
    xj_asm_m32(XJ_MOV, XJ_EDX, XJ_RDI, 4);
    xj_asm_ret();
    xjk_xg = xj_end();
    jm_fn(xjk_xg, xj_len, bufaddr(xj_jm_names), 5);
    return xjk_xg;
}

fn xjk_have() -> u64 {
    if xjk_ok != 0 {
        return xjk_ok;
    }
    xjn_probe_build();
    xjk_ok = 2;
    if xj_probe(0, 0, 0) < 7 {
        return xjk_ok;
    }
    let c1 = xjk_note(1, xj_probe(0, 1, 8));
    if ((c1 >> 27) & 1) == 0 {
        return xjk_ok;
    }
    let b7 = xjk_note(7, xj_probe(0, 7, 4));
    xjk_ifma = (b7 >> 21) & 1;
    // AVX512F, AVX512BW (xjk_tail's vmovdqu8), AVX512VL, BMI2 (bzhi)
    if ((b7 >> 16) & 1) == 0 || ((b7 >> 30) & 1) == 0 || ((b7 >> 31) & 1) == 0 || ((b7 >> 8) & 1) == 0 {
        return xjk_ok;
    }
    if (xjk_note(0, xj_probe(1, 0, 0)) & 0xe6) == 0xe6 {
        xjk_ok = 1;
    }
    return xjk_ok;
}

fn xjk_alloc() -> u64 {
    let r = 0;
    while r < 32 fuel 32 {
        if xjk_used[r] == 0 {
            xjk_used[r] = 1;
            return r;
        }
        r = r + 1;
    }
    rt_fatal(20);
    return 0;
}

// chi on output row y (B in xjk_bv[5y..5y+5]) into xjk_nl; iota on lane 0
// with the constant at [rcb + rcd + 8 r].
fn xjk_chi_row(y: u64, r: u64, rcb: u64, rcd: u64) -> u64 {
    let b0 = xjk_bv[5 * y];
    let b1 = xjk_bv[5 * y + 1];
    let b2 = xjk_bv[5 * y + 2];
    let b3 = xjk_bv[5 * y + 3];
    let b4 = xjk_bv[5 * y + 4];
    let f = xjk_alloc();
    xjk_vmovdqa64(f, b0);
    xjk_vpternlogq(f, b1, b2, 0xd2);
    let g = xjk_alloc();
    xjk_vmovdqa64(g, b1);
    xjk_vpternlogq(g, b2, b3, 0xd2);
    xjk_vpternlogq(b2, b3, b4, 0xd2);
    xjk_vpternlogq(b3, b4, b0, 0xd2);
    xjk_vpternlogq(b4, b0, b1, 0xd2);
    xjk_used[b0] = 0;
    xjk_used[b1] = 0;
    if y == 0 {
        xjk_vpxorq_bc(f, f, rcb, rcd + 8 * r);
    }
    xjk_nl[5 * y] = f;
    xjk_nl[5 * y + 1] = g;
    xjk_nl[5 * y + 2] = b2;
    xjk_nl[5 * y + 3] = b3;
    xjk_nl[5 * y + 4] = b4;
    return 0;
}

// Round r on the lanes in registers.
fn xjk_round(r: u64, rcb: u64, rcd: u64) -> u64 {
    let x = 0;
    while x < 5 fuel 5 {
        let c = xjk_alloc();
        xjk_c[x] = c;
        xjk_vmovdqa64(c, xjk_lr[x]);
        xjk_vpternlogq(c, xjk_lr[x + 5], xjk_lr[x + 10], 0x96);
        xjk_vpternlogq(c, xjk_lr[x + 15], xjk_lr[x + 20], 0x96);
        x = x + 1;
    }
    // D[x] = C[x - 1] ^ rol(C[x + 1], 1): D0, D1 in fresh registers, then
    // D4 over C0, D2 over C3, D3 over C4 (each after that C's last read)
    let c0 = xjk_c[0];
    let c1 = xjk_c[1];
    let c2 = xjk_c[2];
    let c3 = xjk_c[3];
    let c4 = xjk_c[4];
    let d0 = xjk_alloc();
    xjk_vprolq(d0, c1, 1);
    xjk_vpxorq(d0, d0, c4);
    let d1 = xjk_alloc();
    xjk_vprolq(d1, c2, 1);
    xjk_vpxorq(d1, d1, c0);
    xjk_vprolq(c0, c0, 1);
    xjk_vpxorq(c0, c0, c3);
    xjk_vprolq(c3, c3, 1);
    xjk_vpxorq(c3, c3, c1);
    xjk_vprolq(c4, c4, 1);
    xjk_vpxorq(c4, c4, c2);
    xjk_used[c1] = 0;
    xjk_used[c2] = 0;
    xjk_d[0] = d0;
    xjk_d[1] = d1;
    xjk_d[2] = c3;
    xjk_d[3] = c4;
    xjk_d[4] = c0;
    // B[Y + 5 ((2X + 3Y) mod 5)] = rol(A[X + 5Y] ^ D[X], rho): output row q
    // takes A[x + 5p] with x = (3q + p) mod 5 at p = 0..4
    let q = 0;
    while q < 5 fuel 5 {
        let pp = 0;
        while pp < 5 fuel 5 {
            let ax = (3 * q + pp) % 5;
            let li = ax + 5 * pp;
            let a = xjk_lr[li];
            xjk_vpxorq(a, a, xjk_d[ax]);
            let ro = 10 * (xj_krho[2 * li] & 15) + (xj_krho[2 * li + 1] & 15);
            if ro != 0 {
                xjk_vprolq(a, a, ro);
            }
            xjk_bv[pp + 5 * q] = a;
            pp = pp + 1;
        }
        if q == 4 {
            x = 0;
            while x < 5 fuel 5 {
                xjk_used[xjk_d[x]] = 0;
                x = x + 1;
            }
        }
        xjk_chi_row(q, r, rcb, rcd);
        q = q + 1;
    }
    let i = 0;
    while i < 25 fuel 25 {
        xjk_lr[i] = xjk_nl[i];
        i = i + 1;
    }
    return 0;
}

// Moves every lane back to register i (the block loop's entry map).
fn xjk_home() -> u64 {
    let n = 0;
    while n < 64 fuel 64 {
        let left = 25;
        let moved = 0;
        let i = 0;
        while i < 25 fuel 25 {
            let r = xjk_lr[i];
            if r != i {
                if left == 25 {
                    left = i;
                }
                if xjk_used[i] == 0 {
                    xjk_vmovdqa64(i, r);
                    xjk_used[r] = 0;
                    xjk_used[i] = 1;
                    xjk_lr[i] = i;
                    moved = 1;
                }
            }
            i = i + 1;
        }
        if left == 25 {
            return 0;
        }
        if moved == 0 {
            // a cycle: move the lane in register left out of the way
            let j = 0;
            while j < 25 && xjk_lr[j] != left fuel 25 {
                j = j + 1;
            }
            if j == 25 {
                rt_fatal(20);
            }
            let f = xjk_alloc();
            xjk_vmovdqa64(f, left);
            xjk_lr[j] = f;
            xjk_used[left] = 0;
        }
        n = n + 1;
    }
    rt_fatal(20);
    return 0;
}

// The 24 rounds and the move back to register i, as a subroutine (call
// it with lane i in register i; krc at [rdi + 16]; xjk_ll picks xmm or
// zmm).
fn xjk_perm_emit() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        xjk_used[i] = 0;
        if i < 25 {
            xjk_lr[i] = i;
            xjk_used[i] = 1;
        }
        i = i + 1;
    }
    let r = 0;
    while r < 24 fuel 24 {
        xjk_round(r, XJ_RDI, 16);
        r = r + 1;
    }
    return xjk_home();
}

// The padded last block of a message, built at [rdi + blk] (192 bytes
// written; the sponge reads 136): rsi = the tail, rcx = its length rem <
// 136. Three zero-masked byte loads (masks bzhi(-1, rem), bzhi(-1, rem -
// 64), bzhi(-1, rem - 128), counts clamped at 0) touch no byte past the
// message; each is xored with the 64 bytes at [rdi + zoff + 200 - rem + 64
// i] (zoff: 400 zero bytes but the pad byte at + 200, so the pad lands at
// byte rem) and the last also with the 64 bytes at [rdi + coff] (0x80 at
// byte 7: byte 135 of the block). No narrow store follows the wide ones,
// so the block's word loads forward from them. Clobbers rax rdx r8..r11,
// k1..k3 and zmm25..27.
fn xjk_tail(blk: u64, zoff: u64, coff: u64) -> u64 {
    xj_asm_ori64(XJ_EAX, wsub(0, 1));
    xj_asm_rr64(XJ_MOV, XJ_EDX, XJ_ECX);
    xj_asm_bzhi64(8, XJ_EAX, XJ_EDX);
    xj_asm_rr32(XJ_XOR, 9, 9);
    xj_asm_subi64(XJ_EDX, 64);
    xj_asm_cmovb64(XJ_EDX, 9);
    xj_asm_bzhi64(10, XJ_EAX, XJ_EDX);
    xj_asm_subi64(XJ_EDX, 64);
    xj_asm_cmovb64(XJ_EDX, 9);
    xj_asm_bzhi64(11, XJ_EAX, XJ_EDX);
    xjk_kmovq_kr(1, 8);
    xjk_kmovq_kr(2, 10);
    xjk_kmovq_kr(3, 11);
    xj_asm_rr64(XJ_MOV, XJ_EAX, XJ_RDI);
    xj_asm_rr64(XJ_SUB, XJ_EAX, XJ_ECX);
    let i = 0;
    while i < 3 fuel 3 {
        xjk_vmovdqu8_load_kz(25 + i, 1 + i, XJ_RSI, 64 * i);
        xjk_vpxorq_m(25 + i, 25 + i, XJ_EAX, zoff + 200 + 64 * i);
        i = i + 1;
    }
    xjk_vpxorq_m(27, 27, XJ_RDI, coff);
    i = 0;
    while i < 3 fuel 3 {
        xjk_vmovdqu64_store_k(XJ_RDI, blk + 64 * i, 25 + i, 0);
        i = i + 1;
    }
    return 0;
}

// xjk_build() -> f, f(ctl, src); ctl XJK_CTL bytes: + 0 n, + 8 dst, + 16
// krc[0..24], + 208 the last block (192 bytes), + 400 mode, + 408
// xjk_tail's pad window (400 bytes: the pad byte at + 608, else zeros),
// + 808 its 64 bytes with 0x80 at byte 7 (+ 815). Mode 0 hashes the n bytes at src (each
// whole block straight from src, then xjk_tail's padded block) into 32
// bytes at dst; mode 1 permutes the 25 u64 lanes at dst in place. The
// state stays in xmm0..24 (lane i in register i between permutations).
fn xjk_build() -> u64 {
    if xjk_fn != 0 {
        return xjk_fn;
    }
    xj_begin();
    let j0 = xjk_fwd5(0xe9);                      // over the subroutine
    let perm = xj_pos;
    xjk_perm_emit();
    xj_asm_ret();
    xjk_land5(j0);
    let i = 0;
    while i < 25 fuel 25 {
        xjk_vpxorq(i, i, i);
        i = i + 1;
    }
    xj_asm_m64(XJ_MOV + 2, XJ_ECX, XJ_RDI, 400);
    xj_asm_test64(XJ_ECX, XJ_ECX);
    let j1 = xjk_fwd(0x84);                       // mode 0: hash
    xj_asm_m64(XJ_MOV + 2, XJ_EAX, XJ_RDI, 8);
    i = 0;
    while i < 25 fuel 25 {
        xjk_vmovq_load(i, XJ_EAX, 8 * i);
        i = i + 1;
    }
    xj_asm_call32(perm);
    xj_asm_m64(XJ_MOV + 2, XJ_EAX, XJ_RDI, 8);
    i = 0;
    while i < 25 fuel 25 {
        xjk_vmovq_store(XJ_EAX, 8 * i, i);
        i = i + 1;
    }
    xj_asm_ret();
    xjk_land(j1);
    xj_asm_m64(XJ_MOV + 2, XJ_ECX, XJ_RDI, 0);
    let top = xj_pos;
    xj_asm_cmpi64(XJ_ECX, 136);
    let j2 = xjk_fwd(0x82);                       // under a block left
    i = 0;
    while i < 17 fuel 17 {
        xjk_vpxorq_bc(i, i, XJ_RSI, 8 * i);
        i = i + 1;
    }
    xj_asm_call32(perm);
    xj_asm_addi64(XJ_RSI, 136);
    xj_asm_subi64(XJ_ECX, 136);
    xj_asm_jmp32(top);
    xjk_land(j2);
    xjk_tail(208, 408, 808);
    i = 0;
    while i < 17 fuel 17 {
        xjk_vpxorq_bc(i, i, XJ_RDI, 208 + 8 * i);
        i = i + 1;
    }
    xj_asm_call32(perm);
    xj_asm_m64(XJ_MOV + 2, XJ_EAX, XJ_RDI, 8);
    i = 0;
    while i < 4 fuel 4 {
        xjk_vmovq_store(XJ_EAX, 8 * i, i);
        i = i + 1;
    }
    xj_asm_ret();
    if xj_pos > XJ_PAGE {
        rt_fatal(20);
    }
    xjk_len = xj_pos;
    xjk_fn = xj_end();
    jm_fn(xjk_fn, xj_len, bufaddr(xj_jm_names), 6);
    return xjk_fn;
}

// ---- 8-way keccak-f[1600]: one message per 64-bit lane of a zmm register
//
// xjk8_build() -> f, f(ctl): ctl (XJK8_CTL bytes, then the step table) =
// step count S (u64, counted down) || the step table's address T ||
// krc[0..24] (at + 16) || the digest words at + 208 (word i of lane m at
// + 208 + 64 i + 8 m) || 8 lane tails at + 480 (lane m: its last block's
// address and length < 136, 16 bytes) || 8 padded last blocks at + 608
// (192 bytes each, built by xjk_tail first) || a zero block at + 2144
// (136 bytes) || xjk_tail's pad window at + 2280 (0x01 at + 2480) and
// 0x80 vector at + 2680. Step b's table entry (T + 128
// b): the 8 lanes' block addresses (u64 each), then a u16 mask of the
// lanes whose last block that is. Each step xors the 17 words at each
// lane's block address into its state (gathers), permutes, and stores
// state words 0..3 of the masked lanes. The caller points a lane's last
// step at its padded block and the steps after at the zero block (an
// unused lane: tail length 0, every step the zero block).

const XJK8_CTL = 2744;

var xjk8_fn: u64;
var xjk8_len: u64;         // its code size

fn xjk8_build() -> u64 {
    if xjk8_fn != 0 {
        return xjk8_fn;
    }
    xj_begin();
    let i = 0;
    while i < 8 fuel 8 {
        xj_asm_m64(XJ_MOV + 2, XJ_RSI, XJ_RDI, 480 + 16 * i);
        xj_asm_m64(XJ_MOV + 2, XJ_ECX, XJ_RDI, 488 + 16 * i);
        xjk_tail(608 + 192 * i, 2280, 2680);
        i = i + 1;
    }
    xjk_ll = 2;
    i = 0;
    while i < 25 fuel 25 {
        xjk_vpxorq(i, i, i);
        i = i + 1;
    }
    xj_asm_rr32(XJ_XOR, XJ_EAX, XJ_EAX);
    xj_asm_m64(XJ_MOV + 2, XJ_RSI, XJ_RDI, 8);
    let top = xj_pos;
    xjk_vmovdqu64_load(25, XJ_RSI, 0);
    i = 0;
    while i < 17 fuel 17 {
        let t = 26 + i % 6;
        let k = 1 + i % 3;
        xjk_kxnorw(k, 0, 0);
        xjk_vpgatherqq(t, k, XJ_EAX, 25, 8 * i);
        xjk_vpxorq(i, i, t);
        i = i + 1;
    }
    xjk_perm_emit();
    xjk_kmovw_load(4, XJ_RSI, 64);
    i = 0;
    while i < 4 fuel 4 {
        xjk_vmovdqu64_store_k(XJ_RDI, 208 + 64 * i, i, 4);
        i = i + 1;
    }
    xj_asm_addi64(XJ_RSI, 128);
    xj_asm_dec64_m(XJ_RDI, 0);
    xj_asm_jnz32(top);
    xjk_vzeroupper();
    xj_asm_ret();
    xjk_ll = 0;
    if xj_pos > XJ_PAGE {
        rt_fatal(20);
    }
    xjk8_len = xj_pos;
    xjk8_fn = xj_end();
    jm_fn(xjk8_fn, xj_len, bufaddr(xj_jm_names), 7);
    return xjk8_fn;
}
// ---- AVX-512 IFMA forms for 8-lane field arithmetic on 52-bit limbs
// (crypto/secp256k1_jit.tl's recovery engine). zmm registers 0..31,
// EVEX.512.66, W1; [base + disp32] memory operands, {1to8} broadcasts of
// the u64 at [base + disp32] (bc forms):
//   xjz_rrr(mm, op, d, a, b)              d = a op b (mm 1: 0F, 2: 0F38)
//   xjz_rrm(mm, op, d, a, base, disp, bc) d = a op [base + disp] (bc 1: {1to8})
//   xjz_madd52lo / hi (d, a, b) and _m / _bc   EVEX.66.0F38.W1 B4 / B5
//                                         d += low / high 52 bits of a * b
//   xjz_vpaddq / vpsubq (d, a, b) and _m        EVEX.66.0F.W1 D4 / FB
//   xjz_vpandq_bc(d, a, base, disp)              EVEX.66.0F.W1 DB {1to8}
//   xjz_vpsrlq / vpsllq (d, s, n)               EVEX.66.0F.W1 73 /2 / 6 ib
//   xjz_vpsraq(d, s, n)                          EVEX.66.0F.W1 72 /4 ib
//   xjz_vporq / vpandq (d, a, b)                 EVEX.66.0F.W1 EB / DB
//   xjz_bc(op, d, a, base, disp)                 op {1to8}: vpaddq D4,
//                                                vpsubq FB, vporq EB,
//                                                vpxorq EF
//   xjz_vptestmq(k, a, base, disp)               EVEX.66.0F38.W1 27 {1to8}
//   xjz_mov(d, s) / xjz_movk(d, s, k)            vmovdqa64 zmm d{k}, zmm s
//   xjz_vpternlogq(d, a, b, imm)                 EVEX.66.0F3A.W1 25 ib
//   xjk_kmovw_store(base, disp, k)               VEX.L0.0F.W0 91
// Check with tests/crypto/x86/run.sh (the xjz forms there).

fn xjz_rrr(mm: u64, op: u64, d: u64, a: u64, b: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_evex(d, a, b, 0, mm, 1, 0);
    xjk_ll = ll;
    xj_b(op);
    return xj_modrm_rr(d, b);
}

fn xjz_rrm(mm: u64, op: u64, d: u64, a: u64, base: u64, disp: u64, bc: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_evex(d, a, base, 1, mm, 1, bc);
    xjk_ll = ll;
    xj_b(op);
    return xj_modrm_m(d, base, disp);
}

fn xjz_madd52lo(d: u64, a: u64, b: u64) -> u64 {
    return xjz_rrr(2, 0xb4, d, a, b);
}

fn xjz_madd52hi(d: u64, a: u64, b: u64) -> u64 {
    return xjz_rrr(2, 0xb5, d, a, b);
}

fn xjz_madd52lo_m(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(2, 0xb4, d, a, base, disp, 0);
}

fn xjz_madd52hi_m(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(2, 0xb5, d, a, base, disp, 0);
}

fn xjz_madd52lo_bc(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(2, 0xb4, d, a, base, disp, 1);
}

fn xjz_madd52hi_bc(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(2, 0xb5, d, a, base, disp, 1);
}

fn xjz_vpaddq(d: u64, a: u64, b: u64) -> u64 {
    return xjz_rrr(1, 0xd4, d, a, b);
}

fn xjz_vpsubq(d: u64, a: u64, b: u64) -> u64 {
    return xjz_rrr(1, 0xfb, d, a, b);
}

fn xjz_vpaddq_m(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(1, 0xd4, d, a, base, disp, 0);
}

fn xjz_vpsubq_m(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(1, 0xfb, d, a, base, disp, 0);
}

fn xjz_vpandq_bc(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(1, 0xdb, d, a, base, disp, 1);
}

fn xjz_shimm(ext: u64, d: u64, s: u64, n: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_evex(ext, d, s, 0, 1, 1, 0);
    xjk_ll = ll;
    xj_b(0x73);
    xj_modrm_rr(ext, s);
    return xj_b(n);
}

fn xjz_vpsrlq(d: u64, s: u64, n: u64) -> u64 {
    return xjz_shimm(2, d, s, n);
}

fn xjz_vpsllq(d: u64, s: u64, n: u64) -> u64 {
    return xjz_shimm(6, d, s, n);
}

fn xjz_vpsraq(d: u64, s: u64, n: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_evex(4, d, s, 0, 1, 1, 0);
    xjk_ll = ll;
    xj_b(0x72);
    xj_modrm_rr(4, s);
    return xj_b(n);
}

fn xjz_vporq(d: u64, a: u64, b: u64) -> u64 {
    return xjz_rrr(1, 0xeb, d, a, b);
}

fn xjz_vpandq(d: u64, a: u64, b: u64) -> u64 {
    return xjz_rrr(1, 0xdb, d, a, b);
}

// d = a op [base + disp]{1to8} for a 0F op (vpaddq, vpsubq, vporq, vpxorq).
fn xjz_bc(op: u64, d: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(1, op, d, a, base, disp, 1);
}

// k = lanes where a & [base + disp]{1to8} is not 0.
fn xjz_vptestmq(k: u64, a: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(2, 0x27, k, a, base, disp, 1);
}

// vmovdqa64 zmm d{k}, zmm s (k 0: all lanes).
fn xjz_movk(d: u64, s: u64, k: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_aaa = k;
    xjk_evex(d, 0, s, 0, 1, 1, 0);
    xjk_aaa = 0;
    xjk_ll = ll;
    xj_b(0x6f);
    return xj_modrm_rr(d, s);
}

fn xjz_mov(d: u64, s: u64) -> u64 {
    return xjz_movk(d, s, 0);
}

fn xjz_vpternlogq(d: u64, a: u64, b: u64, imm: u64) -> u64 {
    let ll = xjk_ll;
    xjk_ll = 2;
    xjk_evex(d, a, b, 0, 3, 1, 0);
    xjk_ll = ll;
    xj_b(0x25);
    xj_modrm_rr(d, b);
    return xj_b(imm);
}

// kmovw [base + disp32], k (VEX.L0.0F.W0 91).
fn xjk_kmovw_store(base: u64, disp: u64, k: u64) -> u64 {
    if base < 8 {
        xj_b(0xc5);
        xj_b(0xf8);
    } else {
        xj_b(0xc4);
        xj_b(0xc1);
        xj_b(0x78);
    }
    xj_b(0x91);
    return xj_modrm_m(k, base, disp);
}

// ---- zmm forms of crypto/chacha_jit.tl's 16-block ChaCha20 and IFMA
// Poly1305 (EVEX.512.66; [base + disp32] memory operands):
//   xjz_vpbroadcastd_m(d, base, disp)  EVEX.66.0F38.W0 58   the u32 at
//                                      [base + disp] into all 16 dwords
//   xjz_vpbroadcastq_m(d, base, disp)  EVEX.66.0F38.W1 59   the u64 into
//                                      all 8 qwords
//   xjz_vpaddd_bc(d, a, base, disp)    EVEX.66.0F.W0 FE {1to16}
//   xjz_vpunpckldq / hdq (d, a, b)     EVEX.66.0F.W0 62 / 6A (per 128-bit
//                                      lane: a0 b0 a1 b1 / a2 b2 a3 b3)
//   xjz_vpunpcklqdq / hqdq (d, a, b)   EVEX.66.0F.W1 6C / 6D (a0 b0 / a1 b1)
// Checked against GNU as by tests/crypto/x86/run.sh with the rest.

fn xjz_vpbroadcastd_m(d: u64, base: u64, disp: u64) -> u64 {
    xjk_w0 = 1;
    xjz_rrm(2, 0x58, d, 0, base, disp, 0);
    xjk_w0 = 0;
    return 0;
}

fn xjz_vpbroadcastq_m(d: u64, base: u64, disp: u64) -> u64 {
    return xjz_rrm(2, 0x59, d, 0, base, disp, 0);
}

fn xjz_vpaddd_bc(d: u64, a: u64, base: u64, disp: u64) -> u64 {
    xjk_w0 = 1;
    xjz_rrm(1, 0xfe, d, a, base, disp, 1);
    xjk_w0 = 0;
    return 0;
}

fn xjz_vpunpckldq(d: u64, a: u64, b: u64) -> u64 {
    xjk_w0 = 1;
    xjz_rrr(1, 0x62, d, a, b);
    xjk_w0 = 0;
    return 0;
}

fn xjz_vpunpckhdq(d: u64, a: u64, b: u64) -> u64 {
    xjk_w0 = 1;
    xjz_rrr(1, 0x6a, d, a, b);
    xjk_w0 = 0;
    return 0;
}

fn xjz_vpunpcklqdq(d: u64, a: u64, b: u64) -> u64 {
    return xjz_rrr(1, 0x6c, d, a, b);
}

fn xjz_vpunpckhqdq(d: u64, a: u64, b: u64) -> u64 {
    return xjz_rrr(1, 0x6d, d, a, b);
}
