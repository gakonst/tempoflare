// Run-time check of crypto/x86_jit.tl's generated blake2b, sha256 and
// SHA-NI sha256 code (build: tlc build0 rt.tl crypto/sha256.tl
// crypto/blake2f.tl crypto/jit_map.tl crypto/x86_jit.tl
// crypto/sha256_shani.tl crypto/drivers/x86_jit_rt.tl -o x), on LCG-random
// inputs against the tl0 code: 400 EIP-152 F calls blake2f(...) with
// b2f_jit set to xj_blake2b_build's code vs unset (rounds 0..50: whole JIT
// blocks plus a tl0 rest); 300 random messages (0..1200 bytes at a random
// unaligned start, fed in 3 random pieces) through crypto/sha256_shani.tl's
// sha256_use_x86 vs the tl0 rounds; and when cpuid reports SHA-NI
// (x86_jit.tl's xjn_have), 300 more through sha256_use_shani, else
// "sha-ni: skipped (no cpu support)" ("x z", any argument, forces that
// path). Prints MISMATCH lines and "x86_jit: N blake2b + M sha256 run-time
// checks ok"; exit 1 on any mismatch. Throughput: drivers/hash_bench.tl
// (blake2fjit, sha256jit, sha256ni).

var xr_rng: u64;
var xr_bad: u64;

fn xr_next() -> u64 {
    xr_rng = wadd(wmul(xr_rng, 6364136223846793005), 1442695040888963407);
    let hi = xr_rng >> 32;
    xr_rng = wadd(wmul(xr_rng, 6364136223846793005), 1442695040888963407);
    return (hi << 32) | (xr_rng >> 32);
}

// messages, '|'-terminated; put_msg(k) prints the k-th.
const XR_MN = 199;
var xr_msgs: [u8; 200] = "MISMATCH blake2f jit vs tl0 rounds=|MISMATCH sha256 len=|x86_jit: FAIL|x86_jit: | blake2b + | sha256 run-time checks ok|sha-ni: skipped (no cpu support)|sha-ni: | messages vs tl0 rounds ok| (sha-ni)|";

fn put_msg(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < XR_MN && w < k fuel 199 {
        if xr_msgs[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < XR_MN && xr_msgs[i] != '|' fuel 199 {
        put(xr_msgs[i]);
        i = i + 1;
    }
    return 0;
}

var xr_h: [u8; 64];
var xr_h2: [u8; 64];
var xr_m: [u8; 128];
var xr_t: [u8; 16];

// One EIP-152 F check: blake2f with b2f_jit = f (the JIT) vs b2f_jit = 0,
// on random h, m, t, final flag and rounds 0..50.
fn xr_f_check(f: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let x = xr_next();
        store64(bufaddr(xr_h) + 8 * i, x);
        store64(bufaddr(xr_h2) + 8 * i, x);
        i = i + 1;
    }
    i = 0;
    while i < 16 fuel 16 {
        store64(bufaddr(xr_m) + 8 * i, xr_next());
        i = i + 1;
    }
    store64(bufaddr(xr_t), xr_next());
    store64(bufaddr(xr_t) + 8, xr_next());
    let rounds = xr_next() % 51;
    let fin = xr_next() & 1;
    b2f_jit = 0;
    blake2f(rounds, bufaddr(xr_h), bufaddr(xr_m), bufaddr(xr_t), fin);
    b2f_jit = f;
    blake2f(rounds, bufaddr(xr_h2), bufaddr(xr_m), bufaddr(xr_t), fin);
    b2f_jit = 0;
    i = 0;
    while i < 8 fuel 8 {
        if load64(bufaddr(xr_h) + 8 * i) != load64(bufaddr(xr_h2) + 8 * i) {
            put_msg(0);
            put_num(rounds);
            put('\n');
            xr_bad = 1;
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

var xr_buf: [u8; 1216];
var xr_dig: [u8; 32];

// One message check: sha256 of a random message (pieces of 0..400 bytes
// each, at a random unaligned start) on the generated code sha256_use_jit
// picked (ni: 1 SHA-NI, 0 plain x86-64) vs the tl0 rounds.
fn xr_msg_check(ni: u64) -> u64 {
    let a = xr_next() % 401;
    let b = xr_next() % 401;
    let c = xr_next() % 401;
    let n = a + b + c;
    let off = xr_next() % 16;
    let i = 0;
    while i < n fuel 1200 {
        xr_buf[off + i] = xr_next() & 255;
        i = i + 1;
    }
    let p = bufaddr(xr_buf) + off;
    sha256_use_generic();
    sha256_mem(p, n);
    i = 0;
    while i < 32 fuel 32 {
        xr_dig[i] = s2out[i];
        i = i + 1;
    }
    if ni == 1 {
        sha256_use_shani();
    } else {
        sha256_use_x86();
    }
    sha256_init();
    sha256_update(p, a);
    sha256_update(p + a, b);
    sha256_update(p + a + b, c);
    sha256_final();
    sha256_use_generic();
    i = 0;
    while i < 32 fuel 32 {
        if s2out[i] != xr_dig[i] {
            put_msg(1);
            put_num(n);
            if ni == 1 {
                put_msg(9);
            }
            put('\n');
            xr_bad = 1;
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The SHA-NI checks (300 messages), or the skip line when cpuid lacks the
// extensions.
fn xr_shani() -> u64 {
    if xjn_have() != 1 {
        put_msg(6);
        put('\n');
        return 0;
    }
    let nm = 0;
    while nm < 300 fuel 300 {
        xr_msg_check(1);
        nm = nm + 1;
    }
    if xr_bad == 0 {
        put_msg(7);
        put_num(nm);
        put_msg(8);
        put('\n');
    }
    return 0;
}

fn main() -> u64 {
    xr_rng = 20261112;
    if argc() > 1 {
        xjn_nosha = 1;              // as if cpuid lacked the SHA extensions
    }
    let fb = xj_blake2b_build();
    let nb2 = 0;
    while nb2 < 400 fuel 400 {
        xr_f_check(fb);
        nb2 = nb2 + 1;
    }
    let ns2 = 0;
    while ns2 < 300 fuel 300 {
        xr_msg_check(0);
        ns2 = ns2 + 1;
    }
    xr_shani();
    if xr_bad != 0 {
        put_msg(2);
        put('\n');
        flush();
        return 1;
    }
    put_msg(3);
    put_num(nb2);
    put_msg(4);
    put_num(ns2);
    put_msg(5);
    put('\n');
    flush();
    return 0;
}
