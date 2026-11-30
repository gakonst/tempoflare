// Driver for src-tl/crypto/x86_crypto.tl and crypto/x86_jit.tl (build: tlc
// build0 rt.tl x86.tl crypto/x86_crypto.tl crypto/jit_map.tl
// crypto/x86_jit.tl crypto/drivers/x86_crypto.tl -o x). "x" prints a GNU
// as (AT&T) listing of pseudo-random instances of every form; "x hex" (any
// argument) prints the bytes this encoder produces for the same instances,
// as hex. tests/crypto/x86/run.sh assembles the listing and compares.

var rng: u64;
var gname: [u8; 32] = "raxrcxrdxrbxrsprbprsirdi";

@total fn next(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    rng = wadd(wmul(rng, 6364136223846793005), 1442695040888963407);
    return (rng >> 33) % n;
}

fn put_s3(a: u64, b: u64, c: u64) -> u64 {
    put(a);
    put(b);
    return put(c);
}

fn put_g(r: u64) -> u64 {
    put('%');
    if r < 8 {
        put(gname[3 * r]);
        put(gname[3 * r + 1]);
        return put(gname[3 * r + 2]);
    }
    put('r');
    return put_num(r);
}

fn put_z(r: u64) -> u64 {
    put('%');
    put_s3('z', 'm', 'm');
    return put_num(r);
}

fn put_imm(v: u64) -> u64 {
    put('$');
    return put_num(v);
}

fn cm() -> u64 {
    put(',');
    return put(' ');
}


// Every mnemonic the listings print, space-terminated: put_word(k) prints
// word k and a space (words 0..13 x86_crypto.tl's forms, then x86_jit.tl's
// SHA-NI forms from 14, AVX-512 keccak from 27, zmm from 37, IFMA from 58,
// its scalar code from 68 and the ChaCha20/Poly1305 zmm forms from 80).
const XC_WN = 702;
var xc_words: [u8; 702] = "mulx adcx adox vpmadd52luq vpmadd52huq vpxorq vpandq vpaddq vpternlogq vprolq vpsrlq vpsllq vmovdqu64 vmovdqu64 movdqa paddd punpckhqdq pshufb pshufd palignr pblendw sha256rnds2 sha256msg1 sha256msg2 movdqu movdqu cpuid vpxorq vpxorq vpternlogq vprolq vmovdqa64 vmovq vmovq xgetbv jz testq vpxorq vpxorq vpternlogq vprolq vmovdqa64 vpxorq vmovdqu64 vmovdqu64 vmovdqu8 vpgatherqq kxnorw kmovw kmovq vzeroupper bzhi cmovb orq jb jmp call sub vpmadd52luq vpmadd52huq vpmadd52luq vpmadd52huq vpaddq vpsubq vpandq vpsrlq vpsllq vpaddq vpsraq vporq vpandq vpaddq vpsubq vporq vpxorq vptestmq vmovdqa64 kmovw vpternlogq vmovdqa64 vpbroadcastd vpbroadcastq vpaddd vpunpckldq vpunpckhdq vpunpcklqdq vpunpckhqdq ";

fn put_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < XC_WN && w < k fuel 702 {
        if xc_words[i] == ' ' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < XC_WN && xc_words[i] != ' ' fuel 702 {
        put(xc_words[i]);
        i = i + 1;
    }
    return put(' ');
}

fn main() -> u64 {
    let asm = argc() < 2;
    rng = 12345;
    let n = 0;
    while n < 10700 fuel 10700 {
      if n >= 1400 {
        if !asm {
            xj_code = bufaddr(xc_buf);
            xj_pos = 0;
        }
        let xk = (n - 1400) % 20;
        if n >= 3400 {
            xk = 20 + (n - 3400) % 13;
        }
        if n >= 4700 {
            xk = 33 + (n - 4700) % 10;
        }
        if n >= 5700 {
            xk = 43 + (n - 5700) % 21;
        }
        if n >= 7800 {
            xk = 64 + (n - 7800) % 10;
        }
        if n >= 8800 {
            xk = 74 + (n - 8800) % 12;
        }
        if n >= 10000 {
            xk = 86 + (n - 10000) % 7;
        }
        xj_case(xk, asm);
        if !asm {
            let i = 0;
            while i < xj_pos && i < 32 fuel 32 {
                put(hexd(xc_buf[i] >> 4));
                put(hexd(xc_buf[i] & 15));
                i = i + 1;
            }
        }
      } else {
        let k = n % 14;
        let a = next(32);
        let b = next(32);
        let c = next(32);
        let imm = next(64);
        if !asm {
            asm_reset();
        }
        if k <= 2 {
            a = a % 16;
            b = b % 16;
            c = c % 16;
            if k == 0 {
                // mulx needs distinct hi and lo
                if a == b {
                    b = (b + 1) % 16;
                }
                if asm {
                    put_word(k);
                    put_g(c);
                    cm();
                    put_g(b);
                    cm();
                    put_g(a);
                } else {
                    asm_mulx(a, b, c);
                }
            } else if asm {
                put_word(k);
                put_g(b);
                cm();
                put_g(a);
            } else if k == 1 {
                asm_adcx(a, b);
            } else {
                asm_adox(a, b);
            }
        } else if k <= 8 {
            if asm {
                put_word(k);
                if k == 8 {
                    put_imm(imm);
                    cm();
                }
                put_z(c);
                cm();
                put_z(b);
                cm();
                put_z(a);
            } else if k == 3 {
                asm_vpmadd52luq(a, b, c);
            } else if k == 4 {
                asm_vpmadd52huq(a, b, c);
            } else if k == 5 {
                asm_vpxorq(a, b, c);
            } else if k == 6 {
                asm_vpandq(a, b, c);
            } else if k == 7 {
                asm_vpaddq(a, b, c);
            } else {
                asm_vpternlogq(a, b, c, imm);
            }
        } else if k <= 11 {
            if asm {
                put_word(k);
                put_imm(imm);
                cm();
                put_z(b);
                cm();
                put_z(a);
            } else if k == 9 {
                asm_vprolq(a, b, imm);
            } else if k == 10 {
                asm_vpsrlq(a, b, imm);
            } else {
                asm_vpsllq(a, b, imm);
            }
        } else {
            let base = c % 16;
            if base % 8 == 4 {
                base = base + 1;
            }
            let disp = imm * 64;
            if asm {
                put('{');
                put_s3('d', 'i', 's');
                put_s3('p', '3', '2');
                put('}');
                put(' ');
                put_word(k);
                if k == 12 {
                    put_num(disp);
                    put('(');
                    put_g(base);
                    put(')');
                    cm();
                    put_z(a);
                } else {
                    put_z(a);
                    cm();
                    put_num(disp);
                    put('(');
                    put_g(base);
                    put(')');
                }
            } else if k == 12 {
                asm_vmovdqu64_load(a, base, disp);
            } else {
                asm_vmovdqu64_store(base, disp, a);
            }
        }
        if !asm {
            let i = 0;
            while i < asm_len && i < 32 fuel 32 {
                put(hexd(asm_code[i] >> 4));
                put(hexd(asm_code[i] & 15));
                i = i + 1;
            }
        }
      }
        put('\n');
        n = n + 1;
    }
    flush();
    return 0;
}

fn hexd(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

// ---- crypto/x86_jit.tl forms (20 kinds, instances 1400..3399)

var xj_opn: [u8; 20] = "addor andxormov";
var xj_shn: [u8; 12] = "rolrorshlshr";
var r32n: [u8; 24] = "eaxecxedxebxespebpesiedi";
// the x86_jit.tl forms are encoded here (xj_code), one instruction each
var xc_buf: [u8; 64];

fn xj_opc(i: u64) -> u64 {
    if i == 0 {
        return 0x01;
    }
    if i == 1 {
        return 0x09;
    }
    if i == 2 {
        return 0x21;
    }
    if i == 3 {
        return 0x31;
    }
    return 0x89;
}

// shift ext of rol ror shl shr
fn xj_shext(i: u64) -> u64 {
    if i < 2 {
        return i;
    }
    return i + 2;
}

fn put_g32(r: u64) -> u64 {
    put('%');
    if r < 8 {
        put(r32n[3 * r]);
        put(r32n[3 * r + 1]);
        return put(r32n[3 * r + 2]);
    }
    put('r');
    put_num(r);
    return put('d');
}

fn put_gw(w: u64, r: u64) -> u64 {
    if w == 1 {
        return put_g(r);
    }
    return put_g32(r);
}

// op name i < 5 (add or and xor mov)
fn put_opn(i: u64) -> u64 {
    if i >= 5 {
        return 0;
    }
    put(xj_opn[3 * i]);
    put(xj_opn[3 * i + 1]);
    if xj_opn[3 * i + 2] != ' ' {
        put(xj_opn[3 * i + 2]);
    }
    return 0;
}

// shift name i < 4 (rol ror shl shr)
fn put_shn(i: u64) -> u64 {
    if i >= 4 {
        return 0;
    }
    return put_s3(xj_shn[3 * i], xj_shn[3 * i + 1], xj_shn[3 * i + 2]);
}

fn put_wsuf(w: u64) -> u64 {
    if w == 1 {
        return put('q');
    }
    return put('l');
}

// signed value: magnitude m, negative when neg.
fn put_sn(m: u64, neg: u64) -> u64 {
    if neg == 1 && m != 0 {
        put('-');
    }
    return put_num(m);
}

fn put_d32() -> u64 {
    put('{');
    put_s3('d', 'i', 's');
    put_s3('p', '3', '2');
    put('}');
    return put(' ');
}

fn put_mem(dm: u64, dneg: u64, base: u64) -> u64 {
    put_sn(dm, dneg);
    put('(');
    put_g(base);
    return put(')');
}

fn sval(m: u64, neg: u64) -> u64 {
    if neg == 1 {
        return wsub(0, m);
    }
    return m;
}

fn xj_case(k: u64, asm: u64) -> u64 {
    if k >= 86 {
        return xjc_case(k, asm);
    }
    if k >= 74 {
        return xjg_case(k, asm);
    }
    if k >= 64 {
        return xjf_case(k, asm);
    }
    if k >= 43 {
        return xjz_case(k, asm);
    }
    if k >= 33 {
        return xjk_case(k, asm);
    }
    if k >= 20 {
        return xjn_case(k, asm);
    }
    let a = next(16);
    let b = next(16);
    let w = 1 - (k % 2);           // even kinds 64-bit, odd 32-bit (k < 12)
    let oi = next(5);
    let op = xj_opc(oi);
    let dm = next(2147483648);
    let dneg = next(2);
    if next(4) == 0 {
        dm = next(256);
    }
    let disp = sval(dm, dneg);
    if k <= 1 {
        if asm {
            put_opn(oi);
            put_wsuf(w);
            put(' ');
            put_gw(w, b);
            cm();
            return put_gw(w, a);
        }
        if w == 1 {
            return xj_asm_rr64(op, a, b);
        }
        return xj_asm_rr32(op, a, b);
    }
    if k <= 5 {
        // k 2: load64, 3: store64, 4: load32, 5: store32
        let load = k % 2 == 0;
        w = 0;
        if k <= 3 {
            w = 1;
        }
        if asm {
            put_d32();
            put_opn(oi);
            put_wsuf(w);
            put(' ');
            if load {
                put_mem(dm, dneg, b);
                cm();
                return put_gw(w, a);
            }
            put_gw(w, a);
            cm();
            return put_mem(dm, dneg, b);
        }
        if load {
            op = op + 2;
        }
        if w == 1 {
            return xj_asm_m64(op, a, b, disp);
        }
        return xj_asm_m32(op, a, b, disp);
    }
    if k <= 9 {
        let si = next(4);
        let ext = xj_shext(si);
        if k == 6 || k == 8 {
            w = 1;
        } else {
            w = 0;
        }
        let n = 1 + next(31 + 32 * w);
        if asm {
            if k >= 8 {
                put_d32();
            }
            put_shn(si);
            put_wsuf(w);
            put(' ');
            put('$');
            put_num(n);
            cm();
            if k >= 8 {
                return put_mem(dm, dneg, b);
            }
            return put_gw(w, a);
        }
        if k == 6 {
            return xj_asm_sh64(ext, a, n);
        }
        if k == 7 {
            return xj_asm_sh32(ext, a, n);
        }
        if k == 8 {
            return xj_asm_sh64_m(ext, b, disp, n);
        }
        return xj_asm_sh32_m(ext, b, disp, n);
    }
    if k <= 11 {
        w = 11 - k;
        let im = next(2147483648);
        let sel = next(3);
        if sel == 0 {
            im = next(129);
        }
        if sel == 1 {
            im = next(40000);
        }
        let ineg = next(2);
        if asm {
            put_s3('a', 'd', 'd');
            put_wsuf(w);
            put(' ');
            put('$');
            put_sn(im, ineg);
            cm();
            return put_gw(w, a);
        }
        if w == 1 {
            return xj_asm_addi64(a, sval(im, ineg));
        }
        return xj_asm_addi32(a, sval(im, ineg) & 4294967295);
    }
    if k <= 13 {
        w = 13 - k;
        if asm {
            put_s3('b', 's', 'w');
            put_s3('a', 'p', ' ');
            return put_gw(w, a);
        }
        if w == 1 {
            return xj_asm_bswap64(a);
        }
        return xj_asm_bswap32(a);
    }
    if k <= 15 {
        if asm {
            if k == 14 {
                put_s3('p', 'u', 's');
                put_s3('h', 'q', ' ');
            } else {
                put_s3('p', 'o', 'p');
                put_s3('q', ' ', ' ');
            }
            return put_g(a);
        }
        if k == 14 {
            return xj_asm_push(a);
        }
        return xj_asm_pop(a);
    }
    if k <= 17 {
        w = 17 - k;
        if asm {
            put_d32();
            put_s3('d', 'e', 'c');
            put_wsuf(w);
            put(' ');
            return put_mem(dm, dneg, b);
        }
        if w == 1 {
            return xj_asm_dec64_m(b, disp);
        }
        return xj_asm_dec32_m(b, disp);
    }
    if k == 18 {
        let jm = next(1048576);
        let jneg = next(2);
        if asm {
            put_d32();
            put_s3('j', 'n', 'z');
            put_s3(' ', '.', '+');
            if jneg == 1 {
                put('0');
            }
            return put_sn(jm, jneg);
        }
        return xj_asm_jnz32(sval(jm, jneg));
    }
    if asm {
        return put_s3('r', 'e', 't');
    }
    return xj_asm_ret();
}

// register name without the leading '%'.
fn put_rn(r: u64) -> u64 {
    if r < 8 {
        put(gname[3 * r]);
        put(gname[3 * r + 1]);
        return put(gname[3 * r + 2]);
    }
    put('r');
    return put_num(r);
}

// ---- crypto/x86_jit.tl SHA-extension forms (13 kinds, instances
// 3400..4699): xmm reg-reg, imm8, movdqu [base + disp32] and cpuid.


fn put_x(r: u64) -> u64 {
    put('%');
    put_s3('x', 'm', 'm');
    return put_num(r);
}

fn xjn_case(k: u64, asm: u64) -> u64 {
    let a = next(16);
    let b = next(16);
    let ib = next(256);
    let dm = next(2147483648);
    let dneg = next(2);
    if next(4) == 0 {
        dm = next(256);
    }
    let disp = sval(dm, dneg);
    let j = k - 20;
    if asm {
        if j == 10 || j == 11 {
            put_d32();
        }
        put_word(14 + j);
        if j == 12 {
            return 0;
        }
        if j == 10 {
            put_mem(dm, dneg, b);
            cm();
            return put_x(a);
        }
        if j == 11 {
            put_x(a);
            cm();
            return put_mem(dm, dneg, b);
        }
        if j >= 4 && j <= 6 {
            put_imm(ib);
            cm();
        }
        put_x(b);
        cm();
        return put_x(a);
    }
    if j == 0 {
        return xjn_movdqa(a, b);
    }
    if j == 1 {
        return xjn_paddd(a, b);
    }
    if j == 2 {
        return xjn_punpckhqdq(a, b);
    }
    if j == 3 {
        return xjn_pshufb(a, b);
    }
    if j == 4 {
        return xjn_pshufd(a, b, ib);
    }
    if j == 5 {
        return xjn_palignr(a, b, ib);
    }
    if j == 6 {
        return xjn_pblendw(a, b, ib);
    }
    if j == 7 {
        return xjn_sha256rnds2(a, b);
    }
    if j == 8 {
        return xjn_sha256msg1(a, b);
    }
    if j == 9 {
        return xjn_sha256msg2(a, b);
    }
    if j == 10 {
        return xjn_movdqu_load(a, b, disp);
    }
    if j == 11 {
        return xjn_movdqu_store(b, disp, a);
    }
    return xjn_cpuid();
}

// "x fn": the generated SHA-NI sha256 function and the cpuid probe as two
// hex lines.



// ---- crypto/x86_jit.tl AVX-512 keccak forms (10 kinds, instances
// 4700..5699): EVEX xmm0..31 vpxorq (register and {1to2} broadcast
// memory), vpternlogq, vprolq, vmovdqa64, vmovq load/store; xgetbv, jz
// rel32, test.

var xjk_ev: [u8; 8] = "{evex} ";

fn xjk_case(k: u64, asm: u64) -> u64 {
    let a = next(32);
    let b = next(32);
    let d = next(32);
    let g = next(16);
    let ib = next(256);
    let dm = next(2147483648);
    let dneg = next(2);
    if next(4) == 0 {
        dm = next(256);
    }
    let disp = sval(dm, dneg);
    let j = k - 33;
    if asm {
        if j == 1 || j == 5 || j == 6 || j == 8 {
            put_d32();
        }
        if j == 5 || j == 6 {
            put_s3(xjk_ev[0], xjk_ev[1], xjk_ev[2]);
            put_s3(xjk_ev[3], xjk_ev[4], xjk_ev[5]);
            put(xjk_ev[6]);
        }
        put_word(27 + j);
        if j == 0 {
            put_x(b);
            cm();
            put_x(a);
            cm();
            return put_x(d);
        }
        if j == 1 {
            put_mem(dm, dneg, g);
            put('{');
            put_s3('1', 't', 'o');
            put('2');
            put('}');
            cm();
            put_x(a);
            cm();
            return put_x(d);
        }
        if j == 2 {
            put_imm(ib);
            cm();
            put_x(b);
            cm();
            put_x(a);
            cm();
            return put_x(d);
        }
        if j == 3 {
            put_imm(ib % 64);
            cm();
            put_x(b);
            cm();
            return put_x(d);
        }
        if j == 4 {
            put_x(b);
            cm();
            return put_x(d);
        }
        if j == 5 {
            put_mem(dm, dneg, g);
            cm();
            return put_x(d);
        }
        if j == 6 {
            put_x(d);
            cm();
            return put_mem(dm, dneg, g);
        }
        if j == 7 {
            return 0;
        }
        if j == 8 {
            put('.');
            put('+');
            if dneg == 1 {
                put('0');
            }
            return put_sn(dm % 1048576, dneg);
        }
        put_g(g);
        cm();
        return put_g(a % 16);
    }
    if j == 0 {
        return xjk_vpxorq(d, a, b);
    }
    if j == 1 {
        return xjk_vpxorq_bc(d, a, g, disp);
    }
    if j == 2 {
        return xjk_vpternlogq(d, a, b, ib);
    }
    if j == 3 {
        return xjk_vprolq(d, b, ib % 64);
    }
    if j == 4 {
        return xjk_vmovdqa64(d, b);
    }
    if j == 5 {
        return xjk_vmovq_load(d, g, disp);
    }
    if j == 6 {
        return xjk_vmovq_store(g, disp, d);
    }
    if j == 7 {
        return xjk_xgetbv();
    }
    if j == 8 {
        return xj_asm_jz32(sval(dm % 1048576, dneg));
    }
    return xj_asm_test64(a % 16, g);
}

// ---- crypto/x86_jit.tl 8-way keccak and xjk_tail forms (21 kinds,
// instances 5700..7799): EVEX zmm0..31 vpxorq (register, {1to8} broadcast
// and full memory), vpternlogq, vprolq, vmovdqa64, vmovdqu64 load and
// masked store, vmovdqu8 zero-masked load, vpgatherqq; kxnorw, kmovw
// load, kmovq from r64, vzeroupper; bzhi, cmovb, or/sub/cmp imm32, jb
// rel32, jmp rel32, call rel32, sub r64.


fn put_k(k: u64) -> u64 {
    put('%');
    put('k');
    return put_num(k);
}

fn put_mk(k: u64) -> u64 {
    put('{');
    put_k(k);
    return put('}');
}

fn xjz_case(k: u64, asm: u64) -> u64 {
    let a = next(32);
    let b = next(32);
    let d = next(32);
    let g = next(16);
    let ib = next(256);
    let kk = 1 + next(7);
    let dm = next(2147483648);
    let dneg = next(2);
    if next(4) == 0 {
        dm = next(256);
    }
    let disp = sval(dm, dneg);
    let j = k - 43;
    let ext = 1;
    let ai = 0;
    if j == 16 {
        ai = next(3);
        ext = 1;
        if ai == 1 { ext = 5; }
        if ai == 2 { ext = 7; }
        if next(2) == 0 {
            dm = next(128);
            disp = sval(dm, dneg);
        }
        if next(4) == 0 {
            g = 0;
        }
    }
    if j == 9 && d == b {
        d = (d + 1) % 32;
    }
    if asm {
        if j == 1 || j == 5 || j == 6 || j == 7 || j == 8 || j == 9 || j == 11 || j == 17 || j == 18 {
            put_d32();
        }
        if j == 16 {
            if ai == 0 {
                put_s3('o', 'r', 'q');
            } else if ai == 1 {
                put_s3('s', 'u', 'b');
                put('q');
            } else {
                put_s3('c', 'm', 'p');
                put('q');
            }
            put(' ');
        } else {
            put_word(37 + j);
        }
        if j == 0 {
            put_z(b);
            cm();
            put_z(a);
            cm();
            return put_z(d);
        }
        if j == 1 || j == 5 {
            put_mem(dm, dneg, g);
            if j == 1 {
                put('{');
                put_s3('1', 't', 'o');
                put('8');
                put('}');
            }
            cm();
            put_z(a);
            cm();
            return put_z(d);
        }
        if j == 2 {
            put_imm(ib);
            cm();
            put_z(b);
            cm();
            put_z(a);
            cm();
            return put_z(d);
        }
        if j == 3 {
            put_imm(ib % 64);
            cm();
            put_z(b);
            cm();
            return put_z(d);
        }
        if j == 4 {
            put_z(b);
            cm();
            return put_z(d);
        }
        if j == 6 {
            put_mem(dm, dneg, g);
            cm();
            return put_z(d);
        }
        if j == 7 {
            put_z(d);
            cm();
            put_mem(dm, dneg, g);
            if kk != 7 {
                put_mk(kk);
            }
            return 0;
        }
        if j == 8 {
            put_mem(dm, dneg, g);
            cm();
            put_z(d);
            put_mk(kk);
            put('{');
            put('z');
            return put('}');
        }
        if j == 9 {
            put_sn(dm, dneg);
            put('(');
            put_g(g);
            cm();
            put_z(b);
            put(',');
            put('1');
            put(')');
            cm();
            put_z(d);
            return put_mk(kk);
        }
        if j == 10 {
            put_k(a % 8);
            cm();
            put_k(b % 8);
            cm();
            return put_k(kk);
        }
        if j == 11 {
            put_mem(dm, dneg, g);
            cm();
            return put_k(kk);
        }
        if j == 12 {
            put_g(g);
            cm();
            return put_k(kk);
        }
        if j == 13 {
            return 0;
        }
        if j == 14 {
            put_g(a % 16);
            cm();
            put_g(b % 16);
            cm();
            return put_g(g);
        }
        if j == 15 {
            put_g(a % 16);
            cm();
            return put_g(g);
        }
        if j == 16 {
            put('$');
            put_sn(dm, dneg);
            cm();
            return put_g(g);
        }
        if j == 17 || j == 18 || j == 19 {
            put('.');
            put('+');
            if dneg == 1 {
                put('0');
            }
            return put_sn(dm % 1048576, dneg);
        }
        put_g(a % 16);
        cm();
        return put_g(g);
    }
    if j == 0 {
        xjk_ll = 2;
        xjk_vpxorq(d, a, b);
        xjk_ll = 0;
        return 0;
    }
    if j == 1 {
        xjk_ll = 2;
        xjk_vpxorq_bc(d, a, g, disp);
        xjk_ll = 0;
        return 0;
    }
    if j == 2 {
        xjk_ll = 2;
        xjk_vpternlogq(d, a, b, ib);
        xjk_ll = 0;
        return 0;
    }
    if j == 3 {
        xjk_ll = 2;
        xjk_vprolq(d, b, ib % 64);
        xjk_ll = 0;
        return 0;
    }
    if j == 4 {
        xjk_ll = 2;
        xjk_vmovdqa64(d, b);
        xjk_ll = 0;
        return 0;
    }
    if j == 5 {
        return xjk_vpxorq_m(d, a, g, disp);
    }
    if j == 6 {
        return xjk_vmovdqu64_load(d, g, disp);
    }
    if j == 7 {
        if kk == 7 {
            return xjk_vmovdqu64_store_k(g, disp, d, 0);
        }
        return xjk_vmovdqu64_store_k(g, disp, d, kk);
    }
    if j == 8 {
        return xjk_vmovdqu8_load_kz(d, kk, g, disp);
    }
    if j == 9 {
        return xjk_vpgatherqq(d, kk, g, b, disp);
    }
    if j == 10 {
        return xjk_kxnorw(kk, b % 8, a % 8);
    }
    if j == 11 {
        return xjk_kmovw_load(kk, g, disp);
    }
    if j == 12 {
        return xjk_kmovq_kr(kk, g);
    }
    if j == 13 {
        return xjk_vzeroupper();
    }
    if j == 14 {
        return xj_asm_bzhi64(g, b % 16, a % 16);
    }
    if j == 15 {
        return xj_asm_cmovb64(g, a % 16);
    }
    if j == 16 {
        return xj_alui64(ext, g, disp);
    }
    if j == 17 {
        return xj_asm_jb32(sval(dm % 1048576, dneg));
    }
    if j == 18 {
        return xj_asm_jmp32(sval(dm % 1048576, dneg));
    }
    if j == 19 {
        return xj_asm_call32(sval(dm % 1048576, dneg));
    }
    return xj_asm_rr64(XJ_SUB, g, a % 16);
}
// ---- crypto/x86_jit.tl AVX-512 IFMA forms of the secp256k1 engine (10
// kinds): vpmadd52luq/huq reg, memory and {1to8}, vpaddq/vpsubq reg and
// memory, vpandq {1to8}, vpsrlq/vpsllq imm.

fn put_bc8() -> u64 {
    put('{');
    put_s3('1', 't', 'o');
    put('8');
    return put('}');
}

fn xjf_case(k: u64, asm: u64) -> u64 {
    let a = next(32);
    let b = next(32);
    let d = next(32);
    let g = next(16);
    let ib = next(64);
    let dm = next(2147483648);
    let dneg = next(2);
    if next(4) == 0 {
        dm = next(256);
    }
    let disp = sval(dm, dneg);
    let j = k - 64;
    let mem = j == 2 || j == 3 || j == 5 || j == 6 || j == 9;
    if asm {
        if mem {
            put_d32();
        }
        put_word(58 + j);
        if j == 7 || j == 8 {
            put_imm(ib);
            cm();
            put_z(b);
            cm();
            return put_z(d);
        }
        if mem {
            put_mem(dm, dneg, g);
            if j == 3 || j == 6 {
                put_bc8();
            }
        } else {
            put_z(b);
        }
        cm();
        put_z(a);
        cm();
        return put_z(d);
    }
    if j == 0 {
        return xjz_madd52lo(d, a, b);
    }
    if j == 1 {
        return xjz_madd52hi(d, a, b);
    }
    if j == 2 {
        return xjz_madd52lo_m(d, a, g, disp);
    }
    if j == 3 {
        return xjz_madd52hi_bc(d, a, g, disp);
    }
    if j == 4 {
        return xjz_vpaddq(d, a, b);
    }
    if j == 5 {
        return xjz_vpsubq_m(d, a, g, disp);
    }
    if j == 6 {
        return xjz_vpandq_bc(d, a, g, disp);
    }
    if j == 7 {
        return xjz_vpsrlq(d, b, ib);
    }
    if j == 8 {
        return xjz_vpsllq(d, b, ib);
    }
    return xjz_vpaddq_m(d, a, g, disp);
}
// ---- crypto/x86_jit.tl forms of the secp256k1 engine's scalar and square
// root code (12 kinds): vpsraq imm, vporq / vpandq reg, vpaddq / vpsubq /
// vporq / vpxorq {1to8}, vptestmq {1to8} into k, vmovdqa64 zmm{k},
// kmovw store, vpternlogq, vmovdqa64 zmm.

fn xjg_case(k: u64, asm: u64) -> u64 {
    let a = next(32);
    let b = next(32);
    let d = next(32);
    let g = next(16);
    let ib = next(256);
    let kk = next(8);
    let dm = next(2147483648);
    let dneg = next(2);
    if next(4) == 0 {
        dm = next(256);
    }
    let disp = sval(dm, dneg);
    let j = k - 74;
    if j == 0 {
        ib = ib % 64;
    }
    if j == 8 {
        kk = 1 + kk % 7;
    }
    let op = 0xd4;
    if j == 4 {
        op = 0xfb;
    }
    if j == 5 {
        op = 0xeb;
    }
    if j == 6 {
        op = 0xef;
    }
    if asm {
        if (j >= 3 && j <= 7) || j == 9 {
            put_d32();
        }
        put_word(68 + j);
        if j == 0 {
            put_imm(ib);
            cm();
            put_z(b);
            cm();
            return put_z(d);
        }
        if j == 1 || j == 2 {
            put_z(b);
            cm();
            put_z(a);
            cm();
            return put_z(d);
        }
        if j >= 3 && j <= 7 {
            put_mem(dm, dneg, g);
            put_bc8();
            cm();
            put_z(a);
            cm();
            if j == 7 {
                return put_k(kk);
            }
            return put_z(d);
        }
        if j == 8 {
            put_z(b);
            cm();
            put_z(d);
            return put_mk(kk);
        }
        if j == 9 {
            put_k(kk);
            cm();
            return put_mem(dm, dneg, g);
        }
        if j == 10 {
            put_imm(ib);
            cm();
            put_z(b);
            cm();
            put_z(a);
            cm();
            return put_z(d);
        }
        put_z(b);
        cm();
        return put_z(d);
    }
    if j == 0 {
        return xjz_vpsraq(d, b, ib);
    }
    if j == 1 {
        return xjz_vporq(d, a, b);
    }
    if j == 2 {
        return xjz_vpandq(d, a, b);
    }
    if j >= 3 && j <= 6 {
        return xjz_bc(op, d, a, g, disp);
    }
    if j == 7 {
        return xjz_vptestmq(kk, a, g, disp);
    }
    if j == 8 {
        return xjz_movk(d, b, kk);
    }
    if j == 9 {
        return xjk_kmovw_store(g, disp, kk);
    }
    if j == 10 {
        return xjz_vpternlogq(d, a, b, ib);
    }
    return xjz_mov(d, b);
}

// ---- crypto/x86_jit.tl zmm forms of the 16-block ChaCha20 and IFMA
// Poly1305 kernels (7 kinds): vpbroadcastd / vpbroadcastq from memory,
// vpaddd {1to16}, vpunpckldq / hdq / lqdq / hqdq.

fn put_bc16() -> u64 {
    put('{');
    put_s3('1', 't', 'o');
    put('1');
    put('6');
    return put('}');
}

fn xjc_case(k: u64, asm: u64) -> u64 {
    let a = next(32);
    let b = next(32);
    let d = next(32);
    let g = next(16);
    let dm = next(2147483648);
    let dneg = next(2);
    if next(4) == 0 {
        dm = next(256);
    }
    let disp = sval(dm, dneg);
    let j = k - 86;
    if asm {
        if j <= 2 {
            put_d32();
        }
        put_word(80 + j);
        if j <= 2 {
            put_mem(dm, dneg, g);
            if j == 2 {
                put_bc16();
                cm();
                put_z(a);
            }
            cm();
            return put_z(d);
        }
        put_z(b);
        cm();
        put_z(a);
        cm();
        return put_z(d);
    }
    if j == 0 {
        return xjz_vpbroadcastd_m(d, g, disp);
    }
    if j == 1 {
        return xjz_vpbroadcastq_m(d, g, disp);
    }
    if j == 2 {
        return xjz_vpaddd_bc(d, a, g, disp);
    }
    if j == 3 {
        return xjz_vpunpckldq(d, a, b);
    }
    if j == 4 {
        return xjz_vpunpckhdq(d, a, b);
    }
    if j == 5 {
        return xjz_vpunpcklqdq(d, a, b);
    }
    return xjz_vpunpckhqdq(d, a, b);
}
