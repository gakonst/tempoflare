// Hash throughput in CPU time (CLOCK_PROCESS_CPUTIME_ID), no Python: run by
// tests/crypto/bench.sh. Build: tlc build0 rt.tl sys.tl crypto/keccak.tl
// crypto/keccak_f.tl crypto/sha256.tl crypto/jit_map.tl crypto/x86_jit.tl
// crypto/keccak_jit.tl x86dec.tl crypto/jit_bound.tl crypto/sha256_shani.tl crypto/sha512.tl
// crypto/ripemd160.tl crypto/blake2f.tl crypto/blake3.tl
// crypto/drivers/hash_bench.tl
//
//   hash_bench ALG [MS]   ALG: keccak256 keccak256jit sha256 sha256jit
//                         sha256ni sha512 ripemd160 blake3 blake2f
//                         blake2fjit; MS: CPU milliseconds per
//                         measurement (default 300). The *jit ones run
//                         x86_jit.tl's generated code (keccak_use_jit,
//                         sha256_use_x86, b2f_jit).
//
// Prints "ALG: 32 B N hashes/s, 64 B N hashes/s, 1 KiB R MiB/s, 1 MiB R
// MiB/s" (blake2f: 12-round F calls/s and MiB/s of 128-byte blocks).
// sha256ni switches crypto/sha256_shani.tl's SHA-NI path on (x86_jit.tl's
// generated code, which tl-exec's sha256 precompile shares) and prints
// "skipped" without cpu support. Each rate repeats its hash until MS of CPU
// time has passed. Public data, not constant time.

const HB_SIZE = 1048640;

var hb_ts: [u8; 16];
var hb_arg: [u8; 32];
var hb_alg: u64;
var hb_target: u64;
var hb_el: u64;
var hb_buf: [u8; HB_SIZE];
var hb_out: [u8; 256];

var hb_n0: [u8; 16] = "keccak256";
var hb_n1: [u8; 16] = "sha256";
var hb_n2: [u8; 16] = "sha256ni";
var hb_n3: [u8; 16] = "sha512";
var hb_n4: [u8; 16] = "ripemd160";
var hb_n5: [u8; 16] = "blake3";
var hb_n6: [u8; 16] = "blake2f";
var hb_n7: [u8; 16] = "blake2fjit";
var hb_n8: [u8; 16] = "keccak256jit";
var hb_n9: [u8; 16] = "sha256jit";
var hb_m_hs: [u8; 16] = " hashes/s, ";
var hb_m_cs: [u8; 32] = "12-round F calls/s, ";
var hb_m_mib: [u8; 16] = " MiB/s";
var hb_m_skip: [u8; 32] = ": skipped (no cpu support)";
var hb_m_use: [u8; 128] = "usage: hash_bench keccak256|keccak256jit|sha256|sha256jit|sha256ni|sha512|ripemd160|blake3|blake2f|blake2fjit [MS]";

fn hb_ns() -> u64 {
    if syscall6(228, 2, bufaddr(hb_ts), 0, 0, 0, 0) != 0 {
        exit(90);
    }
    let p = bufaddr(hb_ts);
    return wadd(wmul(load64(p), 1000000000), load64(p + 8));
}

// The NUL-terminated string in the n bytes at a.
@span(a, n) fn hb_puts(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && load8(a + i) != 0 fuel 4096 {
        put(load8(a + i));
        i = i + 1;
    }
    return 0;
}

// Argument i into hb_arg, NUL-terminated (at most 31 bytes).
fn hb_argv(i: u64) -> u64 {
    let a = sys_argv(i);
    let j = 0;
    while j < 32 fuel 32 {
        hb_arg[j] = 0;
        j = j + 1;
    }
    j = 0;
    while j < 31 fuel 31 {
        hb_arg[j] = load8(a + j);
        j = j + 1;
    }
    return 0;
}

// hb_arg equals the NUL-terminated name in the 16 bytes at a.
@span(a, 16) fn hb_is(a: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        if hb_arg[i] != load8(a + i) {
            return 0;
        }
        if hb_arg[i] == 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// One hash of n bytes at hb_buf + o.
@pre(n <= 1048576 && o < 32)
fn hb_one(n: u64, o: u64) -> u64 {
    let a = hb_alg;
    let p = bufaddr(hb_buf) + o;
    let out = bufaddr(hb_out);
    if a == 0 {
        keccak256(p, n, out);
    } else if a == 1 || a == 2 {
        sha256_to(p, n, out);
    } else if a == 3 {
        sha512_to(p, n, out);
    } else if a == 4 {
        ripemd160_to(p, n, out);
    } else if a == 5 {
        b3_hash(p, n, out, 32);
    } else {
        // n / 128 compressions of 12 rounds; h at hb_out, t after the block
        let nb = n / 128;
        let k = 0;
        while k < nb fuel 8192 {
            blake2f(12, out, p + 128 * k, out + 64, 0);
            k = k + 1;
        }
    }
    return 0;
}

// Repeat hashes of n bytes until hb_target ns of CPU time; returns the
// count, hb_el the CPU ns taken.
@pre(n <= 1048576)
fn hb_run(n: u64) -> u64 {
    let c = 0;
    let batch = 1;
    let t0 = hb_ns();
    let it = 0;
    while it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        let i = 0;
        while i < batch && i < 65536 fuel 65536 {
            hb_one(n, wadd(c, i) & 31);
            i = i + 1;
        }
        c = wadd(c, batch);
        hb_el = wsub(hb_ns(), t0);
        if hb_el >= hb_target {
            break;
        }
        if batch < 65536 && batch * n < 4194304 {
            batch = batch * 2;
        }
    }
    return c;
}

// v / 10 "." v % 10
fn hb_dec1(v: u64) -> u64 {
    put_num(v / 10);
    put('.');
    put('0' + v % 10);
    return 0;
}

@pre(n <= 1048576)
fn hb_rate(n: u64) -> u64 {
    let c = hb_run(n);
    let el = hb_el;
    if el == 0 {
        el = 1;
    }
    return wmul(c, 1000000000) / el;
}

// MiB/s x 10 for n-byte hashes
@pre(n <= 1048576)
fn hb_mib10(n: u64) -> u64 {
    let c = hb_run(n);
    return wmul(wmul(wmul(c, n), 10) / 1024, 1000000) / (hb_el / 1000 + 1) / 1024;
}

fn main() -> u64 {
    if argc() < 2 {
        hb_puts(bufaddr(hb_m_use), 128);
        put('\n');
        flush();
        return 2;
    }
    hb_argv(1);
    let alg = 99;
    if hb_is(bufaddr(hb_n0)) { alg = 0; }
    if hb_is(bufaddr(hb_n1)) { alg = 1; }
    if hb_is(bufaddr(hb_n2)) { alg = 2; }
    if hb_is(bufaddr(hb_n3)) { alg = 3; }
    if hb_is(bufaddr(hb_n4)) { alg = 4; }
    if hb_is(bufaddr(hb_n5)) { alg = 5; }
    if hb_is(bufaddr(hb_n6)) { alg = 6; }
    if hb_is(bufaddr(hb_n7)) { alg = 7; }
    if hb_is(bufaddr(hb_n8)) { alg = 8; }
    if hb_is(bufaddr(hb_n9)) { alg = 9; }
    if alg == 99 {
        hb_puts(bufaddr(hb_m_use), 128);
        put('\n');
        flush();
        return 2;
    }
    hb_target = 300000000;
    if argc() >= 3 {
        hb_argv(2);
        let v = 0;
        let j = 0;
        while j < 16 && v < 100000000 fuel 16 {
            let d = hb_arg[j];
            if d < '0' || d > '9' {
                break;
            }
            v = v * 10 + d - '0';
            j = j + 1;
        }
        hb_target = v * 1000000;
        hb_argv(1);
    }
    if alg == 2 && sha256_use_shani() != 1 {
        hb_puts(bufaddr(hb_n2), 16);
        hb_puts(bufaddr(hb_m_skip), 32);
        put('\n');
        flush();
        return 0;
    }
    if alg == 7 {
        b2f_jit = xj_blake2b_build();
    }
    if alg == 9 {
        sha256_use_x86();
        alg = 1;
    }
    if alg == 8 {
        keccak_use_jit();
        alg = 0;
    }
    hb_alg = alg;
    let i = 0;
    while i < 131080 fuel 131080 {
        store64(bufaddr(hb_buf) + 8 * i, wmul(i + 1, 0x9e3779b97f4a7c15));
        i = i + 1;
    }
    hb_puts(bufaddr(hb_arg), 32);
    put(':');
    put(' ');
    if alg >= 6 {
        let r = hb_rate(128);
        put_num(r);
        put(' ');
        hb_puts(bufaddr(hb_m_cs), 32);
        hb_dec1(wmul(r, 1280) / 1048576);
        hb_puts(bufaddr(hb_m_mib), 16);
    } else {
        put('3');
        put('2');
        put(' ');
        put('B');
        put(' ');
        put_num(hb_rate(32));
        hb_puts(bufaddr(hb_m_hs), 16);
        put('6');
        put('4');
        put(' ');
        put('B');
        put(' ');
        put_num(hb_rate(64));
        hb_puts(bufaddr(hb_m_hs), 16);
        put('1');
        put(' ');
        put('K');
        put('i');
        put('B');
        put(' ');
        hb_dec1(hb_mib10(1024));
        hb_puts(bufaddr(hb_m_mib), 16);
        put(',');
        put(' ');
        put('1');
        put(' ');
        put('M');
        put('i');
        put('B');
        put(' ');
        hb_dec1(hb_mib10(1048576));
        hb_puts(bufaddr(hb_m_mib), 16);
    }
    put('\n');
    flush();
    return 0;
}
