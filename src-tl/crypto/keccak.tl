// Keccak-256 (Ethereum) and SHA3-256 (FIPS 202) in tl0.
//
// The sponge over Keccak-f[1600]: rate 136 bytes, capacity 512 bits, 32-byte
// output. Ethereum's keccak256 pads with 0x01 .. 0x80 (the original Keccak
// submission); FIPS 202 SHA3-256 pads with 0x06 .. 0x80. Same permutation.
//
// Two permutations: ct_keccak_f_ref below is the readable spec (FIPS 202
// steps theta, rho, pi, chi, iota over the state array); ct_keccak_f in
// keccak_f.tl is the unrolled fast path. src-tl/crypto/drivers/keccak.tl
// runs both on every vector and requires equal output.
//
// Build: tlc build0 rt.tl crypto/keccak.tl crypto/keccak_f.tl YOUR.tl -o out
// (rt.tl only if YOUR.tl uses it; keccak.tl itself needs nothing else).
//
// API (lane-wide; inputs are public lengths, data may be secret):
//   keccak256_mem(addr, len)  hash len bytes at an arena address (load64/
//                             load8), the fast path
//   keccak256_buf(off, len)   hash kmsg[off..off+len] (a global byte buffer
//                             callers fill when they have no arena address)
//   keccak256(src, n, dst)    arena in, 32 digest bytes stored at arena dst
//   sha3_256_mem(addr, len)   FIPS 202 SHA3-256, same input convention
//   keccak256_many(cnt, srcs, lens, dsts)  cnt independent messages (u64
//                             arrays of addresses, lengths, digest
//                             addresses); 8 at a time on AVX-512 after
//                             keccak_use_jit(), else one keccak256 each
// The digest lands in kout[0..32] (bytes, big-endian as printed) and in
// kh[0..4] (u64 limbs, kh[0] the most significant 8 bytes, big-endian like
// a U256 read from the digest).
//
// Constant time: the permutation has no branches and only constant or
// loop-counter indices; the sponge branches only on the public length.

const KECCAK_RATE = 136;
const KMSG_CAP = 65536;

var kst: [u64; 25];
var krc: [u64; 24];
var krho: [u64; 25];
var kblk: [u8; 200];
var kmsg: [u8; KMSG_CAP];
var kout: [u8; 32];
var kh: [u64; 4];
var k_ready: u64;
var k_use_ref: u64;
var kb: [u64; 25];
var kc: [u64; 5];
var k_jit_fn: u64;   // 0: ct_keccak_f; else x86_jit.tl's xj_keccak_build()
// ct-public: the JIT's state; the lanes it computes are those ct_keccak_f computes beside it
var k_jit_st: u64;   // its state (lanes || scratch || krc || count), then
                     // a 136-byte block at + 608 and zeros at + 744
var k_jit_avx: u64;  // 0, or x86_jit.tl's AVX-512 xjk_build(): f(ctl, src)
// ct-public: the JIT's control block (addresses, lengths, the padded last block it hashes as the tl0 sponge beside it does)
var k_jit_ctl: u64;  // its control block (XJK_CTL bytes: iterations, dst,
                     // krc, the padded last block at + 208, mode, the
                     // last block's address, zeros at + 360)
var k_jit8: u64;     // 0, or x86_jit.tl's 8-way xjk8_build(): f(ctl)
// ct-public: the 8-way JIT's control block (addresses and lengths)
var k8_ctl: u64;     // its control block (K8_CTL bytes), then the step
                     // table (K8_STEPS entries of 128 bytes)
var k8_ord: [u64; 256];
var k8_cnt: [u64; 34];
const K8_CTL = 2744;    // x86_jit.tl's XJK8_CTL
const K8_STEPS = 32;
const K8_SIZE = 6840;  // K8_CTL + 128 K8_STEPS
const K8_MIN = 2;      // smaller groups hash one message at a time

// What one call into each generated page runs, in instructions on its
// longest path, for T >= 1 trips of its loop: the consts the @jit forms
// below are written in. keccak_use_jit halts unless each page it builds
// decodes within them (crypto/jit_bound.tl jb_check, on x86dec.tl, the
// decoder tl0c's @insns budgets use); tests/jit_bound keeps them within 5%
// of the decoded bounds.
//   KJ_C + KJ_K * T     the plain page (T: the block count at + 600) and
//                       the AVX-512 page (T: n / 136 + 1 in mode 0; mode 1,
//                       one permutation, within T = 1)
//   KJ8_C + KJ8_K * T   the 8-way page (T: the step count at + 0)
const KJ_C = 13;
const KJ_K = 5797;
const KJ8_C = 245;
const KJ8_K = 2725;
// A call that hashes n bytes runs T = n / 136 + 1 trips at most, so
// KJ_C + KJ_K * T <= KJ_C + KJ_K + KJ_KB * n (KJ_KB = ceil(KJ_K / 136)).
const KJ_KB = (KJ_K + KECCAK_RATE - 1) / KECCAK_RATE;

@total fn keccak_init() -> u64 {
    krc[0] = 0x0000000000000001;
    krc[1] = 0x0000000000008082;
    krc[2] = 0x800000000000808a;
    krc[3] = 0x8000000080008000;
    krc[4] = 0x000000000000808b;
    krc[5] = 0x0000000080000001;
    krc[6] = 0x8000000080008081;
    krc[7] = 0x8000000000008009;
    krc[8] = 0x000000000000008a;
    krc[9] = 0x0000000000000088;
    krc[10] = 0x0000000080008009;
    krc[11] = 0x000000008000000a;
    krc[12] = 0x000000008000808b;
    krc[13] = 0x800000000000008b;
    krc[14] = 0x8000000000008089;
    krc[15] = 0x8000000000008003;
    krc[16] = 0x8000000000008002;
    krc[17] = 0x8000000000000080;
    krc[18] = 0x000000000000800a;
    krc[19] = 0x800000008000000a;
    krc[20] = 0x8000000080008081;
    krc[21] = 0x8000000000008080;
    krc[22] = 0x0000000080000001;
    krc[23] = 0x8000000080008008;
    // r[x][y] at x + 5y (FIPS 202 table 2).
    let x = 1;
    let y = 0;
    let t = 0;
    while t < 24 fuel 24 {
        krho[x % 5 + 5 * (y % 5)] = ((t + 1) * (t + 2) / 2) % 64;
        let nx = y;
        y = (2 * x + 3 * y) % 5;
        x = nx;
        t = t + 1;
    }
    k_ready = 1;
    return 0;
}

// x rotated left by n, 0 <= n <= 63, without a shift by 64.
@total @pre(n <= 63)
fn ct_rotl(x: u64, n: u64) -> u64 {
    return (x << n) | ((x >> 1) >> (63 - n));
}
// The readable spec permutation, FIPS 202 section 3.2, over kst: run only when
// k_use_ref is set (the test drivers' differential runs), so an @event.
@event("reference keccak-f, only under k_use_ref: tests and differential runs") @total fn ct_keccak_f_ref() -> u64 {
    let rnd = 0;
    while rnd < 24 fuel 24 {
        // theta
        let x = 0;
        while x < 5 fuel 5 {
            kc[x] = kst[x] ^ kst[x + 5] ^ kst[x + 10] ^ kst[x + 15] ^ kst[x + 20];
            x = x + 1;
        }
        x = 0;
        while x < 5 fuel 5 {
            let d = kc[(x + 4) % 5] ^ ct_rotl(kc[(x + 1) % 5], 1);
            let y = 0;
            while y < 5 fuel 5 {
                kst[x + 5 * y] = kst[x + 5 * y] ^ d;
                y = y + 1;
            }
            x = x + 1;
        }
        // rho and pi: B[y][2x+3y] = rot(A[x][y], r[x][y])
        x = 0;
        while x < 5 fuel 5 {
            let y = 0;
            while y < 5 fuel 5 {
                kb[y + 5 * ((2 * x + 3 * y) % 5)] = ct_rotl(kst[x + 5 * y], krho[x + 5 * y]);
                y = y + 1;
            }
            x = x + 1;
        }
        // chi
        let y = 0;
        while y < 5 fuel 5 {
            x = 0;
            while x < 5 fuel 5 {
                kst[x + 5 * y] = kb[x + 5 * y] ^ ((kb[(x + 1) % 5 + 5 * y] ^ 0xffffffffffffffff) & kb[(x + 2) % 5 + 5 * y]);
                x = x + 1;
            }
            y = y + 1;
        }
        // iota
        kst[0] = kst[0] ^ krc[rnd];
        rnd = rnd + 1;
    }
    return 0;
}

@total fn keccak_permute() -> u64 {
    if k_use_ref == 1 {
        return ct_keccak_f_ref();
    }
    if k_jit_fn != 0 {
        return keccak_permute_jit();
    }
    return ct_keccak_f();
}

// kst through the generated code: in, permute (AVX-512) or absorb the
// zero block and permute (plain), out.
// ct-trusted: the keccak-f JIT (keccak_jit.tl: straight-line rounds, a block loop on the public length)
@jit(KJ_C + KJ_K, "one permutation: the plain page on one block (1 at + 600) or the AVX-512 page in mode 1 (1 at + 400)") @modifies_assumed("x86_jit.tl's keccak pages (keccak_jit.tl) store only through their arguments and their own stack (tests/jit_stores)") @trusted("runs the generated permutation on kst through k_jit_st and k_jit_ctl, which keccak_jit maps at setup") fn keccak_permute_jit() -> u64 {
    let st = k_jit_st;
    let i = 0;
    while i < 25 fuel 25 {
        store64(st + 8 * i, kst[i]);
        i = i + 1;
    }
    if k_jit_avx != 0 {
        let c = k_jit_ctl;
        store64(c + 8, st);
        store64(c + 400, 1);
        call2(k_jit_avx, c, 0);
        store64(c + 400, 0);
    } else {
        store64(st + 600, 1);
        call2(k_jit_fn, st, st + 744);
    }
    i = 0;
    while i < 25 fuel 25 {
        kst[i] = load64(st + 8 * i);
        i = i + 1;
    }
    return 0;
}

// keccak256(src, n, dst) on the generated code: the whole blocks straight
// from src, then the padded last block, built at st + 608.
// ct-trusted: the keccak-f JIT (keccak_jit.tl: straight-line rounds, a block loop on the public length)
@jit(KJ_C + KJ_K + KJ_KB * n, "each call runs at most n / 136 + 1 trips: the AVX-512 page n / 136 + 1 (n at + 0), the plain page n / 136 >= 1 blocks, then 1 (at + 600)") @modifies_assumed("x86_jit.tl's keccak pages (keccak_jit.tl) store only through their arguments and their own stack (tests/jit_stores)") @trusted("hashes n bytes at caller memory src into the 32 bytes at dst through the generated code and its state at k_jit_st/k_jit_ctl, mapped by keccak_jit at setup") fn keccak256_jit(src: u64, n: u64, dst: u64) -> u64 {
    if k_jit_avx != 0 {
        let c = k_jit_ctl;
        store64(c, n);
        store64(c + 8, dst);
        call2(k_jit_avx, c, src);
        return 0;
    }
    let st = k_jit_st;
    let i = 0;
    while i < 25 fuel 25 {
        store64(st + 8 * i, 0);
        i = i + 1;
    }
    let nb = n / KECCAK_RATE;
    if nb != 0 {
        store64(st + 600, nb);
        call2(k_jit_fn, st, src);
    }
    let off = nb * KECCAK_RATE;
    let rem = n - off;
    let blk = st + 608;
    i = 0;
    while i < 17 fuel 17 {
        store64(blk + 8 * i, 0);
        i = i + 1;
    }
    i = 0;
    while i + 8 <= rem fuel 17 {
        store64(blk + i, load64(src + off + i));
        i = i + 8;
    }
    while i < rem fuel 8 {
        store8(blk + i, load8(src + off + i));
        i = i + 1;
    }
    store8(blk + rem, 0x01);
    store8(blk + KECCAK_RATE - 1, load8(blk + KECCAK_RATE - 1) | 0x80);
    store64(st + 600, 1);
    call2(k_jit_fn, st, blk);
    store64(dst, load64(st));
    store64(dst + 8, load64(st + 8));
    store64(dst + 16, load64(st + 16));
    store64(dst + 24, load64(st + 24));
    return 0;
}

// The sponge (pad 0x01 keccak256, 0x06 sha3-256) on xjk_build()'s code
// (mode 0), 32 digest bytes to arena dst: the state never leaves registers
// and the generated code pads the last block itself.
// ct-reset: dst: the generated sponge writes all 32 digest bytes at dst
// ct-trusted: the keccak-f JIT (keccak_jit.tl: straight-line rounds, a block loop on the public length)
@jit(KJ_C + KJ_K + KJ_KB * n, "the AVX-512 page in mode 0 runs n / 136 + 1 trips (n at + 0); one call on each path") @modifies_assumed("x86_jit.tl's keccak pages (keccak_jit.tl) store only through their arguments and their own stack (tests/jit_stores)") @trusted("runs the AVX-512 sponge on n bytes at caller memory src into 32 bytes at dst through the k_jit_ctl block") fn keccak_jit_sponge(src: u64, n: u64, dst: u64, pad: u64) -> u64 {
    let c = k_jit_ctl;
    store64(c, n);
    store64(c + 8, dst);
    if pad != 0x01 {
        store8(c + 608, pad);
        call2(k_jit_avx, c, src);
        store8(c + 608, 0x01);
        return 0;
    }
    call2(k_jit_avx, c, src);
    return 0;
}

// keccak256 of cnt messages: message i is lens[i] bytes at srcs[i], its
// digest stored at dsts[i] (srcs, lens and dsts arena addresses of cnt u64
// each; any lengths; a dst may equal its own src but must not overlap
// another message). Same digests as keccak256. After
// keccak_use_jit() on an AVX-512 CPU, x86_jit.tl's 8-way code hashes 8
// messages at once, grouped by block count; otherwise, and for messages
// over K8_STEPS blocks, one keccak256 each. Lengths are public.
@trusted("reads the caller arrays srcs, lens and dsts of cnt words and the messages they name; k8_ord/k8_cnt indexed by block counts below K8_STEPS + 2") fn keccak256_many(cnt: u64, srcs: u64, lens: u64, dsts: u64) -> u64 {
    if k_ready == 0 {
        keccak_init();
    }
    if k_jit8 == 0 || k_use_ref != 0 {
        let i = 0;
        while i < cnt fuel 1099511627776 {
            keccak256(load64(srcs + 8 * i), load64(lens + 8 * i), load64(dsts + 8 * i));
            i = i + 1;
        }
        return 0;
    }
    let base = 0;
    while base < cnt fuel 1099511627776 {
        let m = cnt - base;
        if m > 256 {
            m = 256;
        }
        // counting sort of base .. base + m by block count into k8_ord
        let b = 0;
        while b < 34 fuel 34 {
            k8_cnt[b] = 0;
            b = b + 1;
        }
        let j = 0;
        while j < m fuel 256 {
            let nb = load64(lens + 8 * (base + j)) / KECCAK_RATE + 1;
            if nb > K8_STEPS {
                nb = 0;
            }
            k8_cnt[nb + 1] = k8_cnt[nb + 1] + 1;
            j = j + 1;
        }
        b = 1;
        while b < 34 fuel 34 {
            k8_cnt[b] = k8_cnt[b] + k8_cnt[b - 1];
            b = b + 1;
        }
        j = 0;
        while j < m fuel 256 {
            let nb = load64(lens + 8 * (base + j)) / KECCAK_RATE + 1;
            if nb > K8_STEPS {
                nb = 0;
            }
            k8_ord[k8_cnt[nb]] = base + j;
            k8_cnt[nb] = k8_cnt[nb] + 1;
            j = j + 1;
        }
        // k8_cnt[0] is now the count of long messages, first in k8_ord
        let g = 0;
        while g < m fuel 256 {
            let k = m - g;
            if k > 8 {
                k = 8;
            }
            if g < k8_cnt[0] {
                k = 1;
            }
            if k < K8_MIN {
                let i = 0;
                while i < k fuel 8 {
                    let x = k8_ord[g + i];
                    keccak256(load64(srcs + 8 * x), load64(lens + 8 * x), load64(dsts + 8 * x));
                    i = i + 1;
                }
            } else {
                keccak8_group(srcs, lens, dsts, g, k);
            }
            g = g + k;
        }
        base = base + m;
    }
    return 0;
}

// keccak256_many for at most 256 messages of len bytes each, one block
// (len below KECCAK_RATE; every lens[i] the caller filled is len): the same
// digests, and an instruction bound in cnt alone, since no length read from
// memory sets a loop's count. All of one block count, they go through the
// 8-way code in order, 8 at a time.
@span(srcs, cnt * 8, lens, cnt * 8, dsts, cnt * 8) @pre(cnt <= 256 && len < KECCAK_RATE) fn keccak256_many_short(cnt: u64, srcs: u64, lens: u64, dsts: u64, len: u64) -> u64 {
    if k_ready == 0 {
        keccak_init();
    }
    let i = 0;
    while i < cnt fuel 256 {
        k8_ord[i] = i;
        i = i + 1;
    }
    let g = 0;
    while g < cnt fuel 32 {
        let k = cnt - g;
        if k > 8 {
            k = 8;
        }
        if k < K8_MIN || k_jit8 == 0 || k_use_ref != 0 {
            let j = 0;
            while j < k fuel 8 {
                let x = g + j;
                if x >= cnt {
                    break;
                }
                keccak256(load64(srcs + 8 * x), len, load64(dsts + 8 * x));
                j = j + 1;
            }
        } else {
            keccak8_group(srcs, lens, dsts, g, k);
        }
        g = g + 8;
    }
    return 0;
}

// k (2..8) messages k8_ord[g .. g + k], in ascending block count, through
// the 8-way code: each lane's whole blocks straight from its message, its
// last block padded by the generated code (tail address and length at
// + 480), the zero block after; unused lanes hash an empty tail and read
// the zero block.
@jit(KJ8_C + KJ8_K * K8_STEPS, "the 8-way page runs s steps (s at + 0), s <= K8_STEPS: the step-table loop before it traps past K8_STEPS (its fuel)") @modifies_assumed("x86_jit.tl's keccak pages (keccak_jit.tl) store only through their arguments and their own stack (tests/jit_stores)") @trusted("fills the 8-way control block k8_ctl (K8_SIZE bytes, mapped at setup) from the caller arrays for k8_ord[g .. g + k], k <= 8") fn keccak8_group(srcs: u64, lens: u64, dsts: u64, g: u64, k: u64) -> u64 {
    let c = k8_ctl;
    let tab = c + K8_CTL;
    let zero = c + 2144;
    let s = load64(lens + 8 * k8_ord[g + k - 1]) / KECCAK_RATE + 1;
    let b = 0;
    while b < s fuel K8_STEPS {
        store64(tab + 128 * b + 64, 0);
        b = b + 1;
    }
    let m = 0;
    while m < 8 fuel 8 {
        let nb = 0;
        let d = c + 480 + 16 * m;
        if m < k {
            let x = k8_ord[g + m];
            let src = load64(srcs + 8 * x);
            let n = load64(lens + 8 * x);
            nb = n / KECCAK_RATE + 1;
            let e = tab + 8 * m;
            b = 1;
            while b < nb fuel K8_STEPS {
                store64(e, src);
                src = src + KECCAK_RATE;
                e = e + 128;
                b = b + 1;
            }
            store64(d, src);
            store64(d + 8, n - KECCAK_RATE * (nb - 1));
            store64(e, c + 608 + 192 * m);
            e = e - 8 * m + 64;
            store64(e, load64(e) | (1 << m));
        } else {
            store64(d + 8, 0);
        }
        b = nb;
        while b < s fuel K8_STEPS {
            store64(tab + 128 * b + 8 * m, zero);
            b = b + 1;
        }
        m = m + 1;
    }
    store64(c, s);
    store64(c + 8, tab);
    call2(k_jit8, c, 0);
    m = 0;
    while m < k fuel 8 {
        let d = load64(dsts + 8 * k8_ord[g + m]);
        store64(d, load64(c + 208 + 8 * m));
        store64(d + 8, load64(c + 272 + 8 * m));
        store64(d + 16, load64(c + 336 + 8 * m));
        store64(d + 24, load64(c + 400 + 8 * m));
        m = m + 1;
    }
    return 0;
}

fn keccak_reset() -> u64 {
    if k_ready == 0 {
        keccak_init();
    }
    let i = 0;
    while i < 25 fuel 25 {
        kst[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 200 fuel 200 {
        kblk[i] = 0;
        i = i + 1;
    }
    return 0;
}

// Absorb the final partial block kblk[0..rem] with padding byte pad.
@total @pre(rem < KECCAK_RATE && pad <= 255)
fn keccak_final(rem: u64, pad: u64) -> u64 {
    kblk[rem] = kblk[rem] ^ pad;
    kblk[KECCAK_RATE - 1] = kblk[KECCAK_RATE - 1] ^ 0x80;
    let j = 0;
    while j < 17 fuel 17 {
        let w = 0;
        let k = 8;
        while k > 0 fuel 8 {
            k = k - 1;
            w = (w << 8) | kblk[8 * j + k];
        }
        kst[j] = kst[j] ^ w;
        j = j + 1;
    }
    keccak_permute();
    // Squeeze 32 bytes: lanes 0..3 little-endian.
    j = 0;
    while j < 4 fuel 4 {
        let w = kst[j];
        let k = 0;
        let be = 0;
        while k < 8 fuel 8 {
            kout[8 * j + k] = (w >> (8 * k)) & 255;
            be = (be << 8) | ((w >> (8 * k)) & 255);
            k = k + 1;
        }
        kh[j] = be;
        j = j + 1;
    }
    return 0;
}

// kh[j] = lane j of kout read big-endian (after keccak_jit_sponge).
@total fn keccak_kh_from_kout() -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        let be = 0;
        let k = 0;
        while k < 8 fuel 8 {
            be = (be << 8) | kout[8 * j + k];
            k = k + 1;
        }
        kh[j] = be;
        j = j + 1;
    }
    return 0;
}

@trusted("absorbs len bytes of caller memory at addr; the tail below KECCAK_RATE bytes goes to kblk") fn keccak_sponge_mem(addr: u64, len: u64, pad: u64) -> u64 {
    if k_jit_avx != 0 && k_use_ref == 0 {
        if k_ready == 0 {
            keccak_init();
        }
        keccak_jit_sponge(addr, len, bufaddr(kout), pad);
        return keccak_kh_from_kout();
    }
    keccak_reset();
    let pos = 0;
    while len - pos >= KECCAK_RATE fuel 1099511627776 {
        let p = addr + pos;
        kst[0] = kst[0] ^ load64(p);
        kst[1] = kst[1] ^ load64(p + 8);
        kst[2] = kst[2] ^ load64(p + 16);
        kst[3] = kst[3] ^ load64(p + 24);
        kst[4] = kst[4] ^ load64(p + 32);
        kst[5] = kst[5] ^ load64(p + 40);
        kst[6] = kst[6] ^ load64(p + 48);
        kst[7] = kst[7] ^ load64(p + 56);
        kst[8] = kst[8] ^ load64(p + 64);
        kst[9] = kst[9] ^ load64(p + 72);
        kst[10] = kst[10] ^ load64(p + 80);
        kst[11] = kst[11] ^ load64(p + 88);
        kst[12] = kst[12] ^ load64(p + 96);
        kst[13] = kst[13] ^ load64(p + 104);
        kst[14] = kst[14] ^ load64(p + 112);
        kst[15] = kst[15] ^ load64(p + 120);
        kst[16] = kst[16] ^ load64(p + 128);
        keccak_permute();
        pos = pos + KECCAK_RATE;
    }
    let rem = len - pos;
    let i = 0;
    while i < rem fuel KECCAK_RATE {
        kblk[i] = load8(addr + pos + i);
        i = i + 1;
    }
    return keccak_final(rem, pad);
}

@trusted("absorbs kmsg[off .. off + len], callers keep off + len within KMSG_CAP (each kmsg index is bounds-checked); @pre cannot state the sum") fn keccak_sponge_buf(off: u64, len: u64, pad: u64) -> u64 {
    if k_jit_avx != 0 && k_use_ref == 0 {
        keccak_jit_sponge(bufaddr(kmsg) + off, len, bufaddr(kout), pad);
        return keccak_kh_from_kout();
    }
    keccak_reset();
    let pos = 0;
    while len - pos >= KECCAK_RATE fuel KMSG_CAP {
        let j = 0;
        while j < KECCAK_RATE / 8 fuel 17 {
            let w = 0;
            let k = 8;
            while k > 0 fuel 8 {
                k = k - 1;
                w = (w << 8) | kmsg[off + pos + 8 * j + k];
            }
            kst[j] = kst[j] ^ w;
            j = j + 1;
        }
        keccak_permute();
        pos = pos + KECCAK_RATE;
    }
    let rem = len - pos;
    let i = 0;
    while i < rem fuel KECCAK_RATE {
        kblk[i] = kmsg[off + pos + i];
        i = i + 1;
    }
    return keccak_final(rem, pad);
}

fn keccak256_mem(addr: u64, len: u64) -> u64 {
    return keccak_sponge_mem(addr, len, 0x01);
}

fn keccak256_buf(off: u64, len: u64) -> u64 {
    return keccak_sponge_buf(off, len, 0x01);
}

// keccak256 of n bytes at arena address src, digest stored at arena
// address dst (32 bytes). Returns 0. The adapter other lanes call.
//
// Word-wise absorb, pad and squeeze: the trie's 20..64-byte inputs spent
// most of their time in keccak_reset's 200 byte stores, keccak_final's
// byte-wise word assembly and the byte-wise squeeze. Leaves kout/kh as they
// were (callers wanting them use keccak256_mem). src may equal dst.
@trusted("hashes n bytes at src into the 32 bytes at dst; raw sponge state in its own buffers") fn keccak256(src: u64, n: u64, dst: u64) -> u64 {
    if k_ready == 0 {
        keccak_init();
    }
    if k_jit_fn != 0 {
        return keccak256_jit(src, n, dst);
    }
    let i = 0;
    while i < 25 fuel 25 {
        kst[i] = 0;
        i = i + 1;
    }
    let off = 0;
    while n - off >= KECCAK_RATE fuel 1099511627776 {
        let p = src + off;
        kst[0] = kst[0] ^ load64(p);
        kst[1] = kst[1] ^ load64(p + 8);
        kst[2] = kst[2] ^ load64(p + 16);
        kst[3] = kst[3] ^ load64(p + 24);
        kst[4] = kst[4] ^ load64(p + 32);
        kst[5] = kst[5] ^ load64(p + 40);
        kst[6] = kst[6] ^ load64(p + 48);
        kst[7] = kst[7] ^ load64(p + 56);
        kst[8] = kst[8] ^ load64(p + 64);
        kst[9] = kst[9] ^ load64(p + 72);
        kst[10] = kst[10] ^ load64(p + 80);
        kst[11] = kst[11] ^ load64(p + 88);
        kst[12] = kst[12] ^ load64(p + 96);
        kst[13] = kst[13] ^ load64(p + 104);
        kst[14] = kst[14] ^ load64(p + 112);
        kst[15] = kst[15] ^ load64(p + 120);
        kst[16] = kst[16] ^ load64(p + 128);
        keccak_permute();
        off = off + KECCAK_RATE;
    }
    // last partial block: whole words, then word w's bytes little-endian,
    // then the 0x01 .. 0x80 padding xored in as words
    let rem = n - off;
    let w = rem / 8;
    i = 0;
    while i < w fuel 17 {
        kst[i] = kst[i] ^ load64(src + off + 8 * i);
        i = i + 1;
    }
    let t = 0;
    let j = rem;
    while j > 8 * w fuel 8 {
        j = j - 1;
        t = (t << 8) | load8(src + off + j);
    }
    kst[w] = kst[w] ^ t ^ (1 << (8 * (rem - 8 * w)));
    kst[16] = kst[16] ^ 0x8000000000000000;
    keccak_permute();
    store64(dst, kst[0]);
    store64(dst + 8, kst[1]);
    store64(dst + 16, kst[2]);
    store64(dst + 24, kst[3]);
    return 0;
}

fn sha3_256_mem(addr: u64, len: u64) -> u64 {
    return keccak_sponge_mem(addr, len, 0x06);
}
