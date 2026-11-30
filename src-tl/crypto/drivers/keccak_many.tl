// keccak256_many (crypto/keccak.tl) against the reference permutation:
// pseudo-random messages of lengths 0..2000 (and every length around the
// rate's multiples up to 4500, past the 8-way code's 32-block limit) in
// batches of 1..300, digests compared with keccak256_mem on
// ct_keccak_f_ref; one batch hashes in place (dst = src). Built and run by
// src-tl/tests/crypto_keccak_many.files and .run (sys.tl for argv).
//   keccak_many        on keccak_use_jit() (8-way AVX-512 when cpuid has it)
//   keccak_many p      xjk_ok = 2 first: the plain fallback (one at a time)
//   keccak_many g      without keccak_use_jit(): ct_keccak_f one at a time
//   keccak_many b MS   hashes/s of keccak256 and keccak256_many at 32, 136,
//                      532 bytes and mixed 70..600 (MS CPU ms each)

const KM_CNT = 4300;
const KM_BUF = 8651192;
const KM_PG = 65536;

var km_rng: u64;
var km_m0: [u8; 32] = "keccak256_many: ";
var km_m1: [u8; 64] = " messages of 0..4492 bytes (301 ending at a PROT_NONE page) in ";
var km_m2: [u8; 48] = " batches, keccak256 and sha3-256 each, ";
var km_m3: [u8; 32] = "8-way AVX-512";
var km_m4: [u8; 32] = "one at a time (generated code)";
var km_m5: [u8; 32] = "one at a time (ct_keccak_f)";
var km_m6: [u8; 16] = ", mismatches ";
var km_ts: [u8; 16];

// The messages (data in km_buf at km_off), their addresses, lengths and
// digest destinations for keccak256_many (u64 words), and the reference
// digests.
var km_buf: [u8; KM_BUF];
@range(KM_BUF) var km_off: [u64; KM_CNT];
var km_srcs: [u8; 34400];
var km_lens: [u8; 34400];
var km_dsts: [u8; 34400];
var km_ref: [u8; 137600];
var km_ref3: [u8; 137600];
var km_got: [u8; 137600];
// The in-place batch: 64 copies of 32..2000 bytes.
var km_tmp: [u8; 128512];
var km_tsrc: [u8; 512];
var km_tlen: [u8; 512];
@range(KM_CNT) var km_tidx: [u64; 64];
var km_one: [u8; 32];
// Messages ending at the PROT_NONE page.
var km_es: [u8; 2408];
var km_el: [u8; 2408];
var km_ed: [u8; 2408];
var km_eo: [u8; 9632];
var km_cp: [u8; 304];
// The bench's 256 messages and their digests.
var km_bb: [u8; 172032];
var km_bs: [u8; 2048];
var km_bl: [u8; 2048];
var km_bd: [u8; 2048];

@pre(n >= 1)
fn km_next(n: u64) -> u64 {
    km_rng = wadd(wmul(km_rng, 6364136223846793005), 1442695040888963407);
    return (km_rng >> 33) % n;
}

fn km_ns() -> u64 {
    if syscall6(228, 2, bufaddr(km_ts), 0, 0, 0, 0) != 0 {
        exit(90);
    }
    let p = bufaddr(km_ts);
    return wadd(wmul(load64(p), 1000000000), load64(p + 8));
}

// The NUL-terminated string in the n bytes at a.
@span(a, n) fn km_puts(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && load8(a + i) != 0 fuel 64 {
        put(load8(a + i));
        i = i + 1;
    }
    return 0;
}

fn km_say(a: u64, b: u64, c: u64, d: u64) -> u64 {
    put(a);
    put(b);
    put(c);
    return put(d);
}

// 128 KiB mapped, its upper 64 KiB PROT_NONE: the readable lower half
// (mprotect returns 0).
@trusted("mmap(2) of 128 KiB (mmap halts when it fails) and mprotect(2) PROT_NONE of its upper 64 KiB: the lower KM_PG bytes stay mapped") @span(return, KM_PG) fn km_guard() -> u64 {
    let pg = mmap(131072);
    return pg + mprotect(pg + KM_PG, KM_PG, 0);
}

// The KM_CNT messages: lengths in km_lens, addresses in km_srcs, data in
// km_buf at km_off.
fn km_fill() -> u64 {
    let off = 0;
    let i = 0;
    while i < KM_CNT fuel KM_CNT {
        let n = km_next(2001);
        if i >= KM_CNT - 300 {
            // around the rate's multiples, up to 4488 (33 blocks):
            // 136 (r / 9) + r % 9 - 4 for r >= 4
            let r = i - (KM_CNT - 300);
            n = r;
            if r >= 4 {
                n = r - 4 + 127 * (r / 9);
            }
        }
        if off > KM_BUF - 8192 || n > 4500 {
            exit(6);
        }
        km_off[i] = off;
        store64(bufaddr(km_srcs) + 8 * i, bufaddr(km_buf) + off);
        store64(bufaddr(km_lens) + 8 * i, n);
        let j = 0;
        while j < n fuel 8192 {
            km_buf[off + j] = km_next(256) & 255;
            j = j + 1;
        }
        off = off + n + km_next(9);
        i = i + 1;
    }
    return off;
}

// Bytes of the digests at a and b (32 each) that differ: 0 or 1.
@span(a, 32, b, 32) fn km_diff(a: u64, b: u64) -> u64 {
    let j = 0;
    while j < 32 fuel 32 {
        if load8(a + j) != load8(b + j) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

fn km_test(mode: u64) -> u64 {
    km_rng = 7;
    km_fill();
    k_use_ref = 1;
    let i = 0;
    while i < KM_CNT fuel KM_CNT {
        keccak256_mem(load64(bufaddr(km_srcs) + 8 * i), load64(bufaddr(km_lens) + 8 * i));
        let j = 0;
        while j < 32 fuel 32 {
            km_ref[32 * i + j] = kout[j];
            j = j + 1;
        }
        sha3_256_mem(load64(bufaddr(km_srcs) + 8 * i), load64(bufaddr(km_lens) + 8 * i));
        j = 0;
        while j < 32 fuel 32 {
            km_ref3[32 * i + j] = kout[j];
            j = j + 1;
        }
        i = i + 1;
    }
    k_use_ref = 0;
    if mode == 'p' {
        xjk_ok = 2;
    }
    if mode != 'g' {
        keccak_use_jit();
    }
    if (mode == 'p' || mode == 'g') && k_jit8 != 0 {
        exit(3);
    }
    i = 0;
    while i < KM_CNT fuel KM_CNT {
        store64(bufaddr(km_dsts) + 8 * i, bufaddr(km_got) + 32 * i);
        km_got[32 * i] = 0;
        km_got[32 * i + 1] = 0;
        km_got[32 * i + 2] = 0;
        km_got[32 * i + 3] = 0;
        km_got[32 * i + 4] = 0;
        km_got[32 * i + 5] = 0;
        km_got[32 * i + 6] = 0;
        km_got[32 * i + 7] = 0;
        i = i + 1;
    }
    let batches = 0;
    i = 0;
    while i < KM_CNT && batches < KM_CNT fuel KM_CNT {
        let b = 1 + km_next(300);
        let left = KM_CNT - i;
        if b > left {
            b = left;
        }
        keccak256_many(b, bufaddr(km_srcs) + 8 * i, bufaddr(km_lens) + 8 * i, bufaddr(km_dsts) + 8 * i);
        batches = batches + 1;
        i = i + b;
    }
    // in place: 64 messages of 32..2000 bytes copied out, dst = src
    let k = 0;
    i = 0;
    while k < 64 && i < KM_CNT fuel KM_CNT {
        let n = load64(bufaddr(km_lens) + 8 * i);
        if n >= 32 && n <= 2008 {
            let base = km_off[i];
            let j = 0;
            while j < n fuel 2008 {
                let q = base + j;
                if q < KM_BUF {
                    km_tmp[2008 * k + j] = km_buf[q];
                }
                j = j + 1;
            }
            store64(bufaddr(km_tsrc) + 8 * k, bufaddr(km_tmp) + 2008 * k);
            store64(bufaddr(km_tlen) + 8 * k, n);
            km_tidx[k] = i;
            k = k + 1;
        }
        i = i + 1;
    }
    keccak256_many(64, bufaddr(km_tsrc), bufaddr(km_tlen), bufaddr(km_tsrc));
    batches = batches + 1;
    let bad = 0;
    // one at a time: keccak256 and sha3_256_mem
    let one = bufaddr(km_one);
    i = 0;
    while i < KM_CNT fuel KM_CNT {
        keccak256(load64(bufaddr(km_srcs) + 8 * i), load64(bufaddr(km_lens) + 8 * i), one);
        sha3_256_mem(load64(bufaddr(km_srcs) + 8 * i), load64(bufaddr(km_lens) + 8 * i));
        let j = 0;
        while j < 32 fuel 32 {
            if km_one[j] != km_ref[32 * i + j] || kout[j] != km_ref3[32 * i + j] {
                bad = wadd(bad, 1);
                break;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    // messages ending at an inaccessible page: n = 0..300 bytes before
    // it, hashed in place against copies hashed in km_cp
    let pg = km_guard();
    i = 0;
    while i < KM_PG fuel KM_PG {
        store8(pg + i, km_next(256) & 255);
        i = i + 1;
    }
    let cp = bufaddr(km_cp);
    i = 0;
    while i < 301 fuel 301 {
        let at = KM_PG - i;
        let p = wadd(pg, at);
        store64(bufaddr(km_es) + 8 * i, p);
        store64(bufaddr(km_el) + 8 * i, i);
        store64(bufaddr(km_ed) + 8 * i, bufaddr(km_eo) + 32 * i);
        let j = 0;
        while j < i fuel 301 {
            let q = at + j;
            if q < KM_PG {
                km_cp[j] = load8(pg + q);
            }
            j = j + 1;
        }
        keccak256(cp, i, one);
        keccak256(p, i, cp);
        bad = wadd(bad, km_diff(cp, one));
        j = 0;
        while j < 32 fuel 32 {
            km_cp[j] = km_one[j];
            km_ref3[32 * i + j] = km_one[j];
            j = j + 1;
        }
        i = i + 1;
    }
    keccak256_many(301, bufaddr(km_es), bufaddr(km_el), bufaddr(km_ed));
    i = 0;
    while i < 1204 fuel 1204 {
        if load64(bufaddr(km_eo) + 8 * i) != load64(bufaddr(km_ref3) + 8 * i) {
            bad = wadd(bad, 1);
        }
        i = i + 1;
    }
    i = 0;
    while i < KM_CNT fuel KM_CNT {
        bad = wadd(bad, km_diff(bufaddr(km_got) + 32 * i, bufaddr(km_ref) + 32 * i));
        i = i + 1;
    }
    k = 0;
    while k < 64 fuel 64 {
        let x = km_tidx[k];
        if x < KM_CNT {
            bad = wadd(bad, km_diff(bufaddr(km_tmp) + 2008 * k, bufaddr(km_ref) + 32 * x));
        }
        k = k + 1;
    }
    km_puts(bufaddr(km_m0), 32);
    put_num(KM_CNT + 64 + 301);
    km_puts(bufaddr(km_m1), 64);
    put_num(batches);
    km_puts(bufaddr(km_m2), 48);
    if k_jit8 != 0 {
        km_puts(bufaddr(km_m3), 32);
    } else if mode != 'g' {
        km_puts(bufaddr(km_m4), 32);
    } else {
        km_puts(bufaddr(km_m5), 32);
    }
    km_puts(bufaddr(km_m6), 16);
    put_num(bad);
    put('\n');
    flush();
    if bad != 0 {
        return 1;
    }
    return 0;
}

// rate of n-byte hashes (n = 0: mixed 70..600), batches of 256 when many
@pre(ms <= 1000000000)
fn km_rate(n: u64, many: u64, ms: u64) -> u64 {
    km_rng = 11;
    let i = 0;
    while i < 256 fuel 256 {
        let l = n;
        if n == 0 {
            l = 70 + km_next(531);
        }
        store64(bufaddr(km_bs) + 8 * i, bufaddr(km_bb) + 640 * i);
        store64(bufaddr(km_bl) + 8 * i, l);
        store64(bufaddr(km_bd) + 8 * i, bufaddr(km_bb) + 640 * 256 + 32 * i);
        i = i + 1;
    }
    let c = 0;
    let t0 = km_ns();
    let el = 0;
    let it = 0;
    while el < ms * 1000000 && it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        if many {
            keccak256_many(256, bufaddr(km_bs), bufaddr(km_bl), bufaddr(km_bd));
        } else {
            i = 0;
            while i < 256 fuel 256 {
                keccak256(load64(bufaddr(km_bs) + 8 * i), load64(bufaddr(km_bl) + 8 * i), load64(bufaddr(km_bd) + 8 * i));
                i = i + 1;
            }
        }
        c = wadd(c, 256);
        el = wsub(km_ns(), t0);
    }
    if el == 0 {
        el = 1;
    }
    return wmul(c, 1000000000) / el;
}

@pre(ms <= 1000000000)
fn km_bench(ms: u64) -> u64 {
    keccak_use_jit();
    let i = 0;
    while i < 163840 fuel 163840 {
        km_bb[i] = (i * 7) & 255;
        i = i + 1;
    }
    let s = 0;
    while s < 4 fuel 4 {
        let n = 32;
        if s == 1 { n = 136; }
        if s == 2 { n = 532; }
        if s == 3 { n = 0; }
        put_num(n);
        km_say(' ', 'B', ':', ' ');
        put_num(km_rate(n, 0, ms));
        km_say(' ', '/', 's', ' ');
        km_say('s', 'i', 'n', 'g');
        km_say('l', 'e', ',', ' ');
        put_num(km_rate(n, 1, ms));
        km_say(' ', '/', 's', ' ');
        km_say('m', 'a', 'n', 'y');
        put('\n');
        flush();
        s = s + 1;
    }
    return 0;
}

fn main() -> u64 {
    let m = 0;
    if argc() >= 2 {
        let a1 = sys_argv(1);
        m = load8(a1);
    }
    if m == 'b' {
        let ms = 300;
        if argc() >= 3 {
            let a2 = sys_argv(2);
            ms = 0;
            let j = 0;
            while j < 8 && ms < 100000000 fuel 8 {
                let d = load8(a2 + j);
                if d < '0' || d > '9' {
                    break;
                }
                ms = ms * 10 + d - '0';
                j = j + 1;
            }
        }
        return km_bench(ms);
    }
    return km_test(m);
}
