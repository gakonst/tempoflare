// P-384 / SHA-384 test driver (build: rt.tl lib/mem.tl sys.tl crypto/jit_map.tl crypto/x86_jit.tl node/pc_p384.tl node/pc_p384_jit.tl
// drivers/node_pc_p384.tl; see tests/node/pc/p384.sh). Each stdin line is
//
//   V <hash48> <r48> <s48> <x48> <y48> <expected>   p384_verify (0 valid, 2 invalid)
//   H <message hex, "-" if empty> <digest48>          sha384
//
// in hex; other lines ('#' comments, blank) are skipped. Prints one line per
// case ("V <line> got <g> exp <e> ok|BAD", "H <line> ok|BAD") and the
// summaries "p384 cases=N ok=N bad=N" and "sha384 cases=N ok=N bad=N";
// returns 1 on any mismatch. With the argument "nc" the V lines skip the
// cache (p384_verify_nc). With arguments "bench N" it verifies the first V
// line N times without the cache (p384_verify_nc: from the second on through
// the key's split table) and prints the verify count; "bench1 N" the same
// without key tables (p384_notab). With the argument "diff" it runs the
// differential test below and prints "p384 diff cases=N valid=N big=N
// hits=N bad=N jit=N tab=N built=N fb=N dig=D" (verifications through key
// tables, tables built, generated additions that hit equal x, the FNV-1a
// digest of the verdicts in order, which tests/node/pc/p384.sh compares
// with the frozen one); "diff0" runs it with the generated code off
// (node/pc_p384_jit.tl).

var p384d_pos: u64;
var p384d_line: u64;
// The inputs: a V line's e r s x y (0..240), an H line's digest (240..304),
// its SHA-384 (304..352) and message (512..).
const P384D_MN = 1048576;
var p384d_m: [u8; P384D_MN];
var p384d_lbl: [u8; 40] = "p384 sha384 cases= ok= bad= got exp BAD";

fn p384d_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

fn p384d_skip() -> u64 {
    let pos = p384d_pos;
    let it = 0;
    while it < MAX_SRC && pos < len && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r') fuel MAX_SRC {
        it = it + 1;
        pos = pos + 1;
    }
    p384d_pos = pos;
    return 0;
}

// Hex token -> bytes in the span (dst, cap); returns the byte count, or
// 1000000 if malformed or longer than cap.
@span(dst, cap) fn p384d_hex(dst: u64, cap: u64) -> u64 {
    p384d_skip();
    let pos = p384d_pos;
    if pos < len && src[pos] == '-' {
        p384d_pos = pos + 1;
        return 0;
    }
    let s = pos;
    let it = 0;
    while it < MAX_SRC && pos < len && p384d_hexv(src[pos]) < 16 fuel MAX_SRC {
        it = it + 1;
        pos = pos + 1;
    }
    p384d_pos = pos;
    if pos < s {
        return 1000000;
    }
    let n = pos - s;
    if n % 2 == 1 {
        return 1000000;
    }
    let nb = n / 2;
    if nb > cap {
        return 1000000;
    }
    let i = 0;
    while i < nb fuel MAX_SRC {
        let a = wadd(s, 2 * i);
        if a >= MAX_SRC - 1 {
            rt_fatal(70);
            return 0;
        }
        let hi = p384d_hexv(src[a]) & 15;
        let lo = p384d_hexv(src[a + 1]) & 15;
        if i >= cap {
            rt_fatal(70);
            return 0;
        }
        mem_st8(dst, cap, i, (hi * 16 + lo) & 255);
        i = i + 1;
    }
    return nb;
}

fn p384d_num() -> u64 {
    p384d_skip();
    let pos = p384d_pos;
    let v = 0;
    let n = 0;
    while n < 20 && pos < len fuel 20 {
        let c = src[pos];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        pos = pos + 1;
        n = n + 1;
    }
    p384d_pos = pos;
    return v;
}

fn p384d_eol() -> u64 {
    let pos = p384d_pos;
    let it = 0;
    while it < MAX_SRC && pos < len && src[pos] != '\n' fuel MAX_SRC {
        it = it + 1;
        pos = pos + 1;
    }
    p384d_pos = wadd(pos, 1);
    return 0;
}

fn p384d_word(s: u64, e: u64) -> u64 {
    let i = s;
    while i < e fuel 40 {
        if i >= 40 {
            rt_fatal(70);
            return 0;
        }
        put(p384d_lbl[i]);
        i = i + 1;
    }
    return 0;
}

fn p384d_ok(good: u64) -> u64 {
    if good == 1 {
        put('o');
        put('k');
    } else {
        p384d_word(36, 39);
    }
    put('\n');
    return 0;
}

fn p384d_summary(s: u64, e: u64, total: u64, pass: u64) -> u64 {
    p384d_word(s, e);
    put(' ');
    p384d_word(12, 18);
    put_num(total);
    put(' ');
    p384d_word(19, 22);
    put_num(pass);
    put(' ');
    p384d_word(23, 27);
    put_num(wsub(total, pass));
    put('\n');
    return 0;
}

// ---- differential mode ("diff"): the engine (p384_verify, cached, and
// p384_verify_nc with and without the key tables) against itself and the
// frozen verdicts (the digest; the deleted 32-bit reference agreed with
// every one) on every V line, on mutations of each
// (bit flips and edge values in every field, (r, n - s), e + n, -Q, swapped
// fields) and on signatures crafted from random scalars (u1 G + u2 Q
// computed by the engine): random keys, Q = +-G with u1 = u2 (the doubling
// inside the additions), e = 0, x(R) >= n (the r + n comparison), R at
// infinity, several signatures per key (its split table), and enough of
// them to cycle the cache, then re-verified and mutated after they were
// cached. The generated kernels and inversions are checked against the tl0
// bodies first.

// Driver slots of p384v (the engine leaves 320.. alone).
const PD_SV = 320;   // edge values 0, 1, n-1, n, n+1, p-1, p, p+1, 2^384-1, 2^383
const PD_ONE = 330;
const PD_SQE = 331;  // (p + 1) / 4
const PD_GX = 332;
const PD_GY = 333;
const PD_NGY = 334;  // p - Gy
const PD_A = 340;
const PD_B = 341;
const PD_C = 342;
const PD_BI = 343;
const PD_U1 = 344;
const PD_U2 = 345;
const PD_RX = 346;
const PD_RY = 347;
const PD_QX = 348;
const PD_QY = 349;
const PD_E = 350;
const PD_R = 351;
const PD_S = 352;
const PD_T = 353;
const PD_T2 = 354;
const PD_T3 = 355;
const PD_KA = 360;   // kernel check operands and results
const PD_KB = 361;
const PD_KJ = 362;
const PD_KT = 363;
const PD_KE = 370;   // 370..378: its edge values
const PD_NC = 300;   // crafted signatures kept for the cache pass

var pd_rng: u64;
var pd_lbl: [u8; 64] = "p384 diff cases= valid= big= hits= bad= jit= tab= built= fb=dig=";
var pd_n: u64;
var pd_valid: u64;
var pd_bad: u64;
var pd_dig: u64;    // FNV-1a over the verdicts, in order
var pd_wb: [u8; 240];       // the work input
const PD_KEEPN = 72000;     // pd_keepb: PD_NC kept inputs, 240 bytes each
var pd_keepb: [u8; PD_KEEPN];
@capacity(PD_NC, drop) var pd_nkeep: u64;

fn pd_rand() -> u64 {
    let x = pd_rng;
    x = x ^ (x >> 12);
    x = x ^ (x << 25);
    x = x ^ (x >> 27);
    pd_rng = x;
    return wmul(x, 0x2545f4914f6cdd1d);
}

// A random scalar below 2^383 < n, nonzero.
@pre(d < P384_NSLOT) fn pd_rscalar(d: u64) -> u64 {
    let o = d * 6;
    p384v[o] = pd_rand() | 1;
    p384v[o + 1] = pd_rand();
    p384v[o + 2] = pd_rand();
    p384v[o + 3] = pd_rand();
    p384v[o + 4] = pd_rand();
    p384v[o + 5] = pd_rand() >> 1;
    return 0;
}

// Slot a -> 48 big-endian bytes at addr.
@span(addr, 48) @pre(a < P384_NSLOT) fn pd_store(addr: u64, a: u64) -> u64 {
    let k = 0;
    while k < 6 fuel 6 {
        let v = p384v[a * 6 + k];
        let j = 0;
        while j < 8 fuel 8 {
            store8(addr + 47 - 8 * k - j, (v >> (8 * j)) & 255);
            j = j + 1;
        }
        k = k + 1;
    }
    return 0;
}

@span(d, n, s, n) fn pd_copy(d: u64, s: u64, n: u64) -> u64 {
    if n > 1000 {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 1000 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// d = a + b as integers; returns the carry.
@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn pd_addi(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * 6;
    let bo = b * 6;
    let a0 = p384v[ao];
    let a1 = p384v[ao + 1];
    let a2 = p384v[ao + 2];
    let a3 = p384v[ao + 3];
    let a4 = p384v[ao + 4];
    let a5 = p384v[ao + 5];
    let b0 = p384v[bo];
    let b1 = p384v[bo + 1];
    let b2 = p384v[bo + 2];
    let b3 = p384v[bo + 3];
    let b4 = p384v[bo + 4];
    let b5 = p384v[bo + 5];
    let r0 = adc(a0, b0, 0);
    let r1 = adc(a1, b1, carry());
    let r2 = adc(a2, b2, carry());
    let r3 = adc(a3, b3, carry());
    let r4 = adc(a4, b4, carry());
    let r5 = adc(a5, b5, carry());
    let c = carry();
    let dd = d * 6;
    p384v[dd] = r0;
    p384v[dd + 1] = r1;
    p384v[dd + 2] = r2;
    p384v[dd + 3] = r3;
    p384v[dd + 4] = r4;
    p384v[dd + 5] = r5;
    return c;
}

// d = a - b as integers (a >= b): p384_subi on any slots.
@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn pd_subi(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * 6;
    let a0 = p384v[ao];
    let a1 = p384v[ao + 1];
    let a2 = p384v[ao + 2];
    let a3 = p384v[ao + 3];
    let a4 = p384v[ao + 4];
    let a5 = p384v[ao + 5];
    let bo = b * 6;
    let b0 = p384v[bo];
    let b1 = p384v[bo + 1];
    let b2 = p384v[bo + 2];
    let b3 = p384v[bo + 3];
    let b4 = p384v[bo + 4];
    let b5 = p384v[bo + 5];
    let r0 = sbb(a0, b0, 0);
    let r1 = sbb(a1, b1, carry());
    let r2 = sbb(a2, b2, carry());
    let r3 = sbb(a3, b3, carry());
    let r4 = sbb(a4, b4, carry());
    let r5 = sbb(a5, b5, carry());
    let dd = d * 6;
    p384v[dd] = r0;
    p384v[dd + 1] = r1;
    p384v[dd + 2] = r2;
    p384v[dd + 3] = r3;
    p384v[dd + 4] = r4;
    p384v[dd + 5] = r5;
    return 0;
}

// 1 when slots a and b hold the same value: p384_eq on any slots.
@pre(a < P384_NSLOT && b < P384_NSLOT) fn pd_eq(a: u64, b: u64) -> u64 {
    let o = a * 6;
    let q = b * 6;
    let x = (p384v[o] ^ p384v[q]) | (p384v[o + 1] ^ p384v[q + 1]) | (p384v[o + 2] ^ p384v[q + 2]);
    x = x | (p384v[o + 3] ^ p384v[q + 3]) | (p384v[o + 4] ^ p384v[q + 4]) | (p384v[o + 5] ^ p384v[q + 5]);
    if x == 0 {
        return 1;
    }
    return 0;
}

// d = a b mod n, plain (a, b < n).
@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn pd_nmulp(d: u64, a: u64, b: u64) -> u64 {
    p384_nmul(d, a, b);
    p384_nmul(d, d, P384_R2N);
    return 0;
}

// d = 1 / a mod n, plain (0 < a < n).
@pre(d < P384_NSLOT && a < P384_NSLOT) fn pd_ninv(d: u64, a: u64) -> u64 {
    p384_nmul(d, a, P384_R2N);
    p384_pow(d, d, P384_NM2, 1);
    p384_nmul(d, d, PD_ONE);
    return 0;
}

// (dx, dy) = u1 G + u2 (qx, qy), plain affine (u1, u2 plain < n); returns 1
// (dx, dy untouched) at infinity.
@pre(dx < P384_NSLOT && dy < P384_NSLOT && u1 < P384_NSLOT && u2 < P384_NSLOT && qx < P384_NSLOT && qy < P384_NSLOT) fn pd_mul2(dx: u64, dy: u64, u1: u64, u2: u64, qx: u64, qy: u64) -> u64 {
    p384_fmul(P384_QTAB, qx, P384_R2P);
    p384_fmul(P384_QTAB + 1, qy, P384_R2P);
    p384_copy(P384_QTAB + 2, P384_ONEM);
    p384_mul2(u1, u2);
    if p384_iszero(P384_ACC + 2) == 1 {
        return 1;
    }
    p384_pow(PD_T, P384_ACC + 2, P384_PM2, 0);
    p384_fsqr(PD_T2, PD_T);
    p384_fmul(dx, P384_ACC, PD_T2);
    p384_fmul(PD_T2, PD_T2, PD_T);
    p384_fmul(dy, P384_ACC + 1, PD_T2);
    p384_fmul(dx, dx, PD_ONE);
    p384_fmul(dy, dy, PD_ONE);
    return 0;
}

// One input at w (e r s x y): engine through the cache (twice) and without
// it must agree, and match exp unless exp is 9; the verdict goes into the
// digest.
@span(w, 240) fn pd_check(w: u64, exp: u64) -> u64 {
    let e = mem_sl(w, 240, 0, 48);
    let r = mem_sl(w, 240, 48, 48);
    let s = mem_sl(w, 240, 96, 48);
    let x = mem_sl(w, 240, 144, 48);
    let y = mem_sl(w, 240, 192, 48);
    let b = p384_verify(e, r, s, x, y);
    let a = b;
    let c = p384_verify(e, r, s, x, y);
    let d = b;
    if pd_n % 2 == 0 {
        // without the cache: with the key tables, then without them
        p384_notab = (pd_n >> 1) & 1;
        d = p384_verify_nc(e, r, s, x, y);
        p384_notab = 0;
    }
    pd_n = wadd(pd_n, 1);
    if a == 0 {
        pd_valid = wadd(pd_valid, 1);
    }
    pd_dig = wmul(pd_dig ^ wadd(a, 1), 0x100000001b3);
    if a != b || a != c || a != d || (exp != 9 && a != exp) {
        pd_bad = wadd(pd_bad, 1);
        put('D');
        put(' ');
        put_num(pd_n);
        put(' ');
        put_num(a);
        put_num(b);
        put_num(c);
        put_num(d);
        put(' ');
        put_num(exp);
        put(' ');
        p384d_puthex(w, 240);
        put('\n');
    }
    return a;
}

@span(a, n) fn p384d_puthex(a: u64, n: u64) -> u64 {
    if n > 1000 {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 1000 {
        let b = load8(a + i);
        let hi = b >> 4;
        let lo = b & 15;
        if hi < 10 {
            put('0' + hi);
        } else {
            put('a' + hi - 10);
        }
        if lo < 10 {
            put('0' + lo);
        } else {
            put('a' + lo - 10);
        }
        i = i + 1;
    }
    return 0;
}

// Bit positions flipped in each field (the last one random).
fn pd_bit(i: u64) -> u64 {
    if i == 0 {
        return 0;
    }
    if i == 1 {
        return 64;
    }
    if i == 2 {
        return 191;
    }
    if i == 3 {
        return 255;
    }
    if i == 4 {
        return 383;
    }
    return pd_rand() % 384;
}

// Every mutation of the input at base (see the header of this section).
@span(base, 240) fn pd_mutate(base: u64) -> u64 {
    let w = bufaddr(pd_wb);
    pd_copy(w, base, 240);
    let r0 = pd_check(w, 9);
    let f = 0;
    while f < 5 fuel 5 {
        let fo = mem_sl(w, 240, 48 * f, 48);
        let i = 0;
        while i < 6 fuel 6 {
            pd_copy(w, base, 240);
            let bit = pd_bit(i);
            if bit >= 384 {
                rt_fatal(70);
                return 0;
            }
            let at = 47 - (bit >> 3);
            store8(fo + at, (load8(fo + at) ^ (1 << (bit & 7))) & 255);
            pd_check(w, 9);
            i = i + 1;
        }
        i = 0;
        while i < 10 fuel 10 {
            pd_copy(w, base, 240);
            pd_store(fo, PD_SV + i);
            pd_check(w, 9);
            i = i + 1;
        }
        f = f + 1;
    }
    // (r, n - s): the same R negated, same verdict
    pd_copy(w, base, 240);
    p384_load(PD_S, mem_sl(w, 240, 96, 48));
    if p384_iszero(PD_S) == 0 && p384_lt(PD_S, P384_N) == 1 {
        pd_subi(PD_S, P384_N, PD_S);
        pd_store(mem_sl(w, 240, 96, 48), PD_S);
        pd_check(w, r0);
    }
    // e + n (same e mod n), when it fits
    pd_copy(w, base, 240);
    p384_load(PD_E, mem_sl(w, 240, 0, 48));
    if p384_lt(PD_E, P384_N) == 1 && pd_addi(PD_E, PD_E, P384_N) == 0 {
        pd_store(mem_sl(w, 240, 0, 48), PD_E);
        pd_check(w, r0);
    }
    // -Q
    pd_copy(w, base, 240);
    p384_load(PD_QY, mem_sl(w, 240, 192, 48));
    if p384_iszero(PD_QY) == 0 && p384_lt(PD_QY, P384_P) == 1 {
        pd_subi(PD_QY, P384_P, PD_QY);
        pd_store(mem_sl(w, 240, 192, 48), PD_QY);
        pd_check(w, 9);
    }
    // swapped r, s and x, y
    pd_copy(w, base, 240);
    pd_copy(mem_sl(w, 240, 48, 48), mem_sl(base, 240, 96, 48), 48);
    pd_copy(mem_sl(w, 240, 96, 48), mem_sl(base, 240, 48, 48), 48);
    pd_check(w, 9);
    pd_copy(w, base, 240);
    pd_copy(mem_sl(w, 240, 144, 48), mem_sl(base, 240, 192, 48), 48);
    pd_copy(mem_sl(w, 240, 192, 48), mem_sl(base, 240, 144, 48), 48);
    pd_check(w, 9);
    return 0;
}

// Writes the signature (e, r, s) = (a s, x(R) mod n, x(R) mod n / b) for R
// at (PD_RX, PD_RY) and the key (PD_QX, PD_QY) to w; returns 1 if r = 0.
@span(w, 240) fn pd_sign(w: u64) -> u64 {
    p384_copy(PD_R, PD_RX);
    if p384_lt(PD_R, P384_N) == 0 {
        pd_subi(PD_R, PD_R, P384_N);
    }
    if p384_iszero(PD_R) == 1 {
        return 1;
    }
    pd_ninv(PD_BI, PD_B);
    pd_nmulp(PD_S, PD_R, PD_BI);
    pd_nmulp(PD_E, PD_A, PD_S);
    pd_store(mem_sl(w, 240, 0, 48), PD_E);
    pd_store(mem_sl(w, 240, 48, 48), PD_R);
    pd_store(mem_sl(w, 240, 96, 48), PD_S);
    pd_store(mem_sl(w, 240, 144, 48), PD_QX);
    pd_store(mem_sl(w, 240, 192, 48), PD_QY);
    return 0;
}

@span(w, 240) fn pd_keepit(w: u64) -> u64 {
    if pd_nkeep < PD_NC {
        pd_copy(mem_sl(bufaddr(pd_keepb), PD_KEEPN, 240 * pd_nkeep, 240), w, 240);
        pd_nkeep = pd_nkeep + 1;
    }
    return 0;
}

// Valid signatures from random scalars, kind i % 6: random key; Q = G with
// a = b; Q = -G; e = 0 (a = 0); random key with a = n - 1; Q = G, a = n - b.
@pre(count <= 100000) fn pd_craft(count: u64) -> u64 {
    let w = bufaddr(pd_wb);
    let i = 0;
    while i < count fuel 100000 {
        let kind = i % 6;
        pd_rscalar(PD_A);
        pd_rscalar(PD_B);
        if kind == 0 || kind == 4 {
            pd_rscalar(PD_C);
            pd_mul2(PD_QX, PD_QY, PD_C, P384_ZERO, PD_GX, PD_GY);
        } else {
            p384_copy(PD_QX, PD_GX);
            p384_copy(PD_QY, PD_GY);
        }
        if kind == 2 {
            p384_copy(PD_QY, PD_NGY);
        }
        if kind == 1 {
            p384_copy(PD_A, PD_B);
        }
        if kind == 3 {
            p384_copy(PD_A, P384_ZERO);
        }
        if kind == 4 {
            p384_copy(PD_A, PD_SV + 2);
        }
        if kind == 5 {
            pd_subi(PD_A, P384_N, PD_B);
        }
        if pd_mul2(PD_RX, PD_RY, PD_A, PD_B, PD_QX, PD_QY) == 0 {
            if pd_sign(w) == 0 {
                pd_check(w, 0);
                pd_keepit(w);
                // (r, n - s) and e + n stay valid
                pd_subi(PD_T, P384_N, PD_S);
                pd_store(mem_sl(w, 240, 96, 48), PD_T);
                pd_check(w, 0);
                pd_store(mem_sl(w, 240, 96, 48), PD_S);
                if pd_addi(PD_T, PD_E, P384_N) == 0 {
                    pd_store(mem_sl(w, 240, 0, 48), PD_T);
                    pd_check(w, 0);
                    pd_store(mem_sl(w, 240, 0, 48), PD_E);
                }
                // one flipped byte
                let at = pd_rand() % 240;
                store8(w + at, (load8(w + at) ^ 0x10) & 255);
                pd_check(w, 9);
                store8(w + at, (load8(w + at) ^ 0x10) & 255);
            }
        }
        i = i + 1;
    }
    return 0;
}

// Several signatures per random key (the key tables: built on its second
// verification, used after).
@pre(keys <= 1000 && per <= 1000) fn pd_craft_rep(keys: u64, per: u64) -> u64 {
    let w = bufaddr(pd_wb);
    let k = 0;
    while k < keys fuel 1000 {
        pd_rscalar(PD_C);
        pd_mul2(PD_QX, PD_QY, PD_C, P384_ZERO, PD_GX, PD_GY);
        let i = 0;
        while i < per fuel 1000 {
            pd_rscalar(PD_A);
            pd_rscalar(PD_B);
            if i == 1 {
                // u1 = u2 c: the additions meet equal x
                pd_nmulp(PD_A, PD_B, PD_C);
            }
            if pd_mul2(PD_RX, PD_RY, PD_A, PD_B, PD_QX, PD_QY) == 0 {
                if pd_sign(w) == 0 {
                    pd_check(w, 0);
                    let at = pd_rand() % 240;
                    store8(w + at, (load8(w + at) ^ 0x04) & 255);
                    pd_check(w, 9);
                }
            }
            i = i + 1;
        }
        k = k + 1;
    }
    return 0;
}

// x(R) >= n: R = (n + t, y) on the curve, Q = (R - a G) / b, so the
// signature only verifies through the r + n comparison.
fn pd_craft_big(count: u64) -> u64 {
    let w = bufaddr(pd_wb);
    let found = 0;
    let t = 1;
    while found < count && t < 2000 fuel 2000 {
        p384_set(PD_T3, t, 0, 0, 0, 0, 0);
        pd_addi(PD_RX, P384_N, PD_T3);
        // rhs = x^3 - 3x + b, Montgomery
        p384_fmul(PD_T, PD_RX, P384_R2P);
        p384_fsqr(PD_T2, PD_T);
        p384_fmul(PD_T2, PD_T2, PD_T);
        p384_fsub(PD_T2, PD_T2, PD_T);
        p384_fsub(PD_T2, PD_T2, PD_T);
        p384_fsub(PD_T2, PD_T2, PD_T);
        p384_fadd(PD_T2, PD_T2, P384_BM);
        p384_pow(PD_T3, PD_T2, PD_SQE, 0);
        p384_fsqr(PD_T, PD_T3);
        if pd_eq(PD_T, PD_T2) == 1 {
            p384_fmul(PD_RY, PD_T3, PD_ONE);
            pd_rscalar(PD_A);
            pd_rscalar(PD_B);
            pd_ninv(PD_BI, PD_B);
            pd_subi(PD_T, P384_N, PD_A);
            pd_nmulp(PD_U1, PD_T, PD_BI);
            if pd_mul2(PD_QX, PD_QY, PD_U1, PD_BI, PD_RX, PD_RY) == 0 {
                if pd_sign(w) == 0 {
                    pd_check(w, 0);
                    // r = x(R) itself is out of range
                    pd_store(mem_sl(w, 240, 48, 48), PD_RX);
                    pd_check(w, 2);
                    found = found + 1;
                }
            }
        }
        t = t + 1;
    }
    return found;
}

// R = a G + b Q at infinity (Q = c G, a = -b c): rejected.
@pre(count <= 1000) fn pd_craft_inf(count: u64) -> u64 {
    let w = bufaddr(pd_wb);
    let i = 0;
    while i < count fuel 1000 {
        pd_rscalar(PD_B);
        pd_rscalar(PD_C);
        pd_mul2(PD_QX, PD_QY, PD_C, P384_ZERO, PD_GX, PD_GY);
        pd_nmulp(PD_T, PD_B, PD_C);
        pd_subi(PD_A, P384_N, PD_T);
        pd_rscalar(PD_RX);
        pd_sign(w);
        pd_check(w, 2);
        i = i + 1;
    }
    return 0;
}

// A random field element: six random limbs, minus p when that is >= p.
@pre(d < P384_NSLOT) fn pd_rfe(d: u64) -> u64 {
    let o = d * 6;
    let i = 0;
    while i < 6 fuel 6 {
        p384v[o + i] = pd_rand();
        i = i + 1;
    }
    if (pd_rand() & 3) == 0 {
        // the top three limbs all ones (just below p or above)
        p384v[o + 3] = 0xffffffffffffffff;
        p384v[o + 4] = 0xffffffffffffffff;
        p384v[o + 5] = 0xffffffffffffffff;
    }
    if p384_lt(d, P384_P) == 0 {
        pd_subi(d, d, P384_P);
    }
    return 0;
}

var pd_kn: u64;

// One operand pair: each kernel (through the dispatching functions) against
// its tl0 body, also with d aliasing a; the mod-n product on a, b reduced
// mod n. Counts mismatches in pd_bad.
@pre(a < P384_NSLOT && b < P384_NSLOT) fn pd_kpair(a: u64, b: u64) -> u64 {
    let ka = PD_KA;
    let kb = PD_KB;
    p384_copy(ka, a);
    p384_copy(kb, b);
    let k = 0;
    while k < 6 fuel 6 {
        if k == 0 {
            p384_fmul(PD_KJ, ka, kb);
            p384_fmul_tl(PD_KT, ka, kb);
        } else if k == 1 {
            p384_fsqr(PD_KJ, ka);
            p384_fsqr_tl(PD_KT, ka);
        } else if k == 2 {
            p384_fadd(PD_KJ, ka, kb);
            p384_fadd_tl(PD_KT, ka, kb);
        } else if k == 3 {
            p384_fsub(PD_KJ, ka, kb);
            p384_fsub_tl(PD_KT, ka, kb);
        } else if k == 4 {
            p384_copy(PD_KJ, ka);
            p384_fmul(PD_KJ, PD_KJ, kb);
            p384_fmul_tl(PD_KT, ka, kb);
        } else {
            if p384_lt(ka, P384_N) == 0 {
                pd_subi(ka, ka, P384_N);
            }
            if p384_lt(kb, P384_N) == 0 {
                pd_subi(kb, kb, P384_N);
            }
            p384_nmul(PD_KJ, ka, kb);
            p384_nmul_tl(PD_KT, ka, kb);
        }
        pd_kn = wadd(pd_kn, 1);
        if pd_eq(PD_KJ, PD_KT) == 0 {
            pd_bad = wadd(pd_bad, 1);
            put('K');
            put(' ');
            put_num(k);
            put('\n');
        }
        k = k + 1;
    }
    return 0;
}

// The generated binary inversion mod p (m = 0) or n (m = 1) of slot a
// against a^(m - 2) on the tl0 bodies (a nonzero, below the modulus).
@pre(a < P384_NSLOT) fn pd_binv1(a: u64, m: u64) -> u64 {
    if m == 0 {
        rt_call2(p384j_binvp, PD_KJ, a);
        p384_fmul_tl(PD_KT, a, P384_R2P);
        p384_pow(PD_KT, PD_KT, P384_PM2, 0);
        p384_fmul_tl(PD_KT, PD_KT, PD_ONE);
    } else {
        rt_call2(p384j_binvn, PD_KJ, a);
        p384_nmul_tl(PD_KT, a, P384_R2N);
        p384_pow(PD_KT, PD_KT, P384_NM2, 1);
        p384_nmul_tl(PD_KT, PD_KT, PD_ONE);
    }
    pd_kn = wadd(pd_kn, 1);
    if pd_eq(PD_KJ, PD_KT) == 0 {
        pd_bad = wadd(pd_bad, 1);
        put('I');
        put(' ');
        put_num(m);
        put('\n');
    }
    return 0;
}

// The kernels of node/pc_p384_jit.tl against the tl0 bodies: every pair of
// edge values (0, 1, n - 1, n, n + 1, p - 1, 2^383, R mod p, R^2 mod p),
// then count random pairs. Returns the operations compared (0 when the
// kernels are off).
@pre(count <= 1000000) fn pd_jitdiff(count: u64) -> u64 {
    if p384j_mul == 0 {
        return 0;
    }
    p384_copy(PD_KE, PD_SV);
    p384_copy(PD_KE + 1, PD_SV + 1);
    p384_copy(PD_KE + 2, PD_SV + 2);
    p384_copy(PD_KE + 3, PD_SV + 3);
    p384_copy(PD_KE + 4, PD_SV + 4);
    p384_copy(PD_KE + 5, PD_SV + 5);
    p384_copy(PD_KE + 6, PD_SV + 9);
    p384_copy(PD_KE + 7, P384_ONEM);
    p384_copy(PD_KE + 8, P384_R2P);
    let i = 0;
    while i < 9 fuel 9 {
        let j = 0;
        while j < 9 fuel 9 {
            pd_kpair(PD_KE + i, PD_KE + j);
            j = j + 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < count fuel 1000000 {
        pd_rfe(PD_C);
        pd_rfe(PD_T3);
        pd_kpair(PD_C, PD_T3);
        i = i + 1;
    }
    // inversions: 1, m - 1, 2^383, then random operands
    i = 0;
    while i < 2 fuel 2 {
        pd_binv1(PD_SV + 1, i);
        pd_binv1(PD_SV + 9, i);
        if i == 0 {
            pd_binv1(PD_SV + 5, 0);
        } else {
            pd_binv1(PD_SV + 2, 1);
        }
        i = i + 1;
    }
    i = 0;
    let c20 = count / 20;
    if c20 > 1000000 {
        rt_fatal(70);
        return 0;
    }
    while i < c20 fuel 1000000 {
        pd_rfe(PD_C);
        if p384_iszero(PD_C) == 0 {
            pd_binv1(PD_C, 0);
            if p384_lt(PD_C, P384_N) == 1 {
                pd_binv1(PD_C, 1);
            }
        }
        i = i + 1;
    }
    return pd_kn;
}

fn pd_word(s: u64, e: u64) -> u64 {
    let i = s;
    while i < e fuel 64 {
        if i >= 64 {
            rt_fatal(70);
            return 0;
        }
        put(pd_lbl[i]);
        i = i + 1;
    }
    return 0;
}

fn pd_init() -> u64 {
    p384_init();
    p384_set(PD_SV + 0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0);
    p384_set(PD_SV + 1, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0);
    p384_set(PD_SV + 2, 0xecec196accc52972, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(PD_SV + 3, 0xecec196accc52973, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(PD_SV + 4, 0xecec196accc52974, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(PD_SV + 5, 0xfffffffe, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(PD_SV + 6, 0xffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(PD_SV + 7, 0x100000000, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(PD_SV + 8, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(PD_SV + 9, 0x0, 0x0, 0x0, 0x0, 0x0, 0x8000000000000000);
    p384_set(PD_ONE, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0);
    p384_set(PD_SQE, 0x40000000, 0xbfffffffc0000000, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff);
    p384_set(PD_GX, 0x3a545e3872760ab7, 0x5502f25dbf55296c, 0x59f741e082542a38, 0x6e1d3b628ba79b98, 0x8eb1c71ef320ad74, 0xaa87ca22be8b0537);
    p384_set(PD_GY, 0x7a431d7c90ea0e5f, 0xa60b1ce1d7e819d, 0xe9da3113b5f0b8c0, 0xf8f41dbd289a147c, 0x5d9e98bf9292dc29, 0x3617de4a96262c6f);
    p384_set(PD_NGY, 0x85bce2846f15f1a0, 0xf59f4e30e2817e62, 0x1625ceec4a0f473e, 0x70be242d765eb83, 0xa26167406d6d23d6, 0xc9e821b569d9d390);
    pd_rng = 0x9e3779b97f4a7c15;
    pd_dig = 0xcbf29ce484222325;
    return 0;
}

// After the V lines: crafted signatures, then the cache pass over the kept
// ones (re-verified and mutated after they were cached, more than
// P384_CN of them so entries were replaced). Prints the summary; 1 on any
// mismatch.
fn pd_finish() -> u64 {
    let kn = pd_jitdiff(20000);
    pd_craft(PD_NC);
    pd_craft_rep(8, 5);
    let big = pd_craft_big(6);
    pd_craft_inf(8);
    let i = 0;
    let w = bufaddr(pd_wb);
    while i < pd_nkeep fuel PD_NC {
        let k = mem_sl(bufaddr(pd_keepb), PD_KEEPN, 240 * i, 240);
        pd_copy(w, k, 240);
        pd_check(w, 0);
        let at = pd_rand() % 240;
        store8(w + at, (load8(w + at) ^ 1) & 255);
        pd_check(w, 9);
        i = i + 1;
    }
    pd_word(0, 16);
    put_num(pd_n);
    pd_word(16, 23);
    put_num(pd_valid);
    pd_word(23, 28);
    put_num(big);
    pd_word(28, 34);
    put_num(p384_nhit);
    pd_word(34, 39);
    put_num(pd_bad);
    pd_word(39, 44);
    put_num(kn);
    pd_word(44, 49);
    put_num(p384_ntab);
    pd_word(49, 56);
    put_num(p384_nbuild);
    pd_word(56, 60);
    put_num(p384_nfb);
    put(' ');
    pd_word(60, 64);
    put_num(pd_dig);
    put('\n');
    flush();
    if pd_bad != 0 || big == 0 || p384_nhit == 0 || p384_ntab == 0 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    read_all();
    let m = bufaddr(p384d_m);
    let hin = mem_sl(m, P384D_MN, 0, 240);
    let h = mem_sl(m, P384D_MN, 0, 48);
    let r = mem_sl(m, P384D_MN, 48, 48);
    let s = mem_sl(m, P384D_MN, 96, 48);
    let x = mem_sl(m, P384D_MN, 144, 48);
    let y = mem_sl(m, P384D_MN, 192, 48);
    let dg = mem_sl(m, P384D_MN, 240, 64);
    let hout = mem_sl(m, P384D_MN, 304, 48);
    let msg = mem_sl(m, P384D_MN, 512, P384D_MN - 512);
    let nbench = 0;
    let diff = 0;
    let nc = 0;
    if argc() == 2 {
        let a1 = sys_argv(1);
        // "nc": the V lines without the cache
        if mem_ld8(a1, 4097, 0) == 'n' {
            nc = 1;
        }
        if mem_ld8(a1, 4097, 0) == 'd' {
            diff = 1;
            // "diff0": the tl0 field bodies (kernels off)
            if mem_ld8(a1, 4097, 4) == '0' {
                p384_nojit = 1;
            }
            pd_init();
        }
    }
    if argc() >= 3 {
        let b1 = sys_argv(1);
        // "bench1": without the key tables (a key's first verification)
        if mem_ld8(b1, 4097, 5) == '1' {
            p384_notab = 1;
        }
        let a2 = sys_argv(2);
        let j = 0;
        while j < 16 fuel 16 {
            let c = mem_ld8(a2, 4097, j);
            if c < '0' || c > '9' {
                break;
            }
            nbench = wadd(wmul(nbench, 10), c - '0');
            j = j + 1;
        }
    }
    let vt = 0;
    let vp = 0;
    let ht = 0;
    let hp = 0;
    let it = 0;
    while it < MAX_SRC && p384d_pos < len fuel MAX_SRC {
        it = it + 1;
        p384d_line = wadd(p384d_line, 1);
        p384d_skip();
        let c = 0;
        let pos = p384d_pos;
        if pos < len {
            c = src[pos];
        }
        p384d_pos = wadd(pos, 1);
        if c == 'V' {
            let k = wadd(wadd(wadd(wadd(p384d_hex(h, 48), p384d_hex(r, 48)), p384d_hex(s, 48)), p384d_hex(x, 48)), p384d_hex(y, 48));
            let exp = p384d_num();
            if k != 240 {
                exit(5);
            }
            if diff == 1 {
                pd_mutate(hin);
                p384d_pos = wsub(p384d_pos, 1);
                p384d_eol();
                continue;
            }
            if nbench > 0 {
                let b = 0;
                while b < nbench && b < 100000000 fuel 100000000 {
                    p384_verify_nc(h, r, s, x, y);
                    b = b + 1;
                }
                put_num(p384_nver);
                put('\n');
                flush();
                return 0;
            }
            let got = 0;
            if nc == 1 {
                got = p384_verify_nc(h, r, s, x, y);
            } else {
                got = p384_verify(h, r, s, x, y);
            }
            vt = wadd(vt, 1);
            put('V');
            put(' ');
            put_num(p384d_line);
            put(' ');
            p384d_word(28, 31);
            put(' ');
            put_num(got);
            put(' ');
            p384d_word(32, 35);
            put(' ');
            put_num(exp);
            put(' ');
            if got == exp {
                vp = wadd(vp, 1);
                p384d_ok(1);
            } else {
                p384d_ok(0);
            }
        } else if c == 'H' {
            let mn = p384d_hex(msg, P384D_MN - 512);
            let dn = p384d_hex(dg, 64);
            if mn > 500000 || dn != 48 {
                exit(5);
            }
            sha384(mem_sl(msg, P384D_MN - 512, 0, mn), mn, hout);
            let good = 1;
            let i = 0;
            while i < 48 fuel 48 {
                if load8(hout + i) != load8(dg + i) {
                    good = 0;
                }
                i = i + 1;
            }
            ht = wadd(ht, 1);
            hp = wadd(hp, good);
            put('H');
            put(' ');
            put_num(p384d_line);
            put(' ');
            p384d_ok(good);
        }
        p384d_pos = wsub(p384d_pos, 1);
        p384d_eol();
    }
    if diff == 1 {
        return pd_finish();
    }
    p384d_summary(0, 4, vt, vp);
    p384d_summary(5, 11, ht, hp);
    flush();
    if vp != vt || hp != ht || vt == 0 || ht == 0 {
        return 1;
    }
    return 0;
}
