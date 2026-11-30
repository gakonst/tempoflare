// Test driver for src-tl/crypto/keccak.tl, linked by tests/crypto_keccak.tl.
// Reads one hex message per line on stdin (an empty line is the empty
// message, at most KMSG_CAP bytes) and prints "k <keccak256> s <sha3-256>"
// per line. Each keccak256 is computed four ways (arena fast path, kmsg
// buffer path, and both with the reference permutation) plus once through
// the word-wise keccak256(src, n, dst) and once sponged over kst and
// keccak_permute; any disagreement prints "MISMATCH" and exits 1.

var dig: [u8; 32];
var kad: [u8; 32];

fn hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    exit(4);
    return 0;
}

fn hexdig(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

fn put_kout() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        put(hexdig(kout[i] >> 4));
        put(hexdig(kout[i] & 15));
        i = i + 1;
    }
    return 0;
}

fn save_dig() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        dig[i] = kout[i];
        i = i + 1;
    }
    return 0;
}

fn same_dig() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if dig[i] != kout[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// keccak256(src, n, dst), the word-wise adapter, against dig.
fn same_adapter(mem: u64, n: u64) -> u64 {
    keccak256(mem, n, bufaddr(kad));
    let i = 0;
    while i < 32 fuel 32 {
        if kad[i] != dig[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// keccak256 sponged here over kst and keccak_permute (the path a caller
// with its own absorb takes, such as store/mpt.tl), against dig.
@span(mem, MAX_SRC) @pre(n <= KMSG_CAP)
fn same_permute(mem: u64, n: u64) -> u64 {
    keccak_reset();
    let off = 0;
    while off <= KMSG_CAP && off + KECCAK_RATE <= n fuel KMSG_CAP {
        let j = 0;
        while j < 17 fuel 17 {
            kst[j] = kst[j] ^ load64(mem + off + 8 * j);
            j = j + 1;
        }
        keccak_permute();
        off = off + KECCAK_RATE;
    }
    let rem = 0;
    if off <= n {
        let r = n - off;
        if r < KECCAK_RATE {
            rem = r;
        }
    }
    let i = 0;
    while i < rem fuel KECCAK_RATE {
        kblk[i] = load8(mem + off + i);
        i = i + 1;
    }
    keccak_final(rem, 0x01);
    return same_dig();
}

fn keccak_drv_main() -> u64 {
    read_all();
    let mem = rt_alloc(MAX_SRC);
    let pos = 0;
    let bad = 0;
    let ln = 0;
    while pos < len && ln < MAX_SRC fuel MAX_SRC {
        ln = ln + 1;
        let e = pos;
        while e < len && src[e] != '\n' fuel MAX_SRC {
            e = e + 1;
        }
        let n = 0;
        if e > pos {
            n = (e - pos) / 2;
        }
        if n > KMSG_CAP {
            exit(5);
        }
        let i = 0;
        while i < n fuel KMSG_CAP {
            let a = pos + 2 * i;
            if a + 1 >= len {
                exit(5);
            }
            let b = hexv(src[a]) * 16 + hexv(src[a + 1]);
            store8(mem + i, b);
            kmsg[i] = b;
            i = i + 1;
        }
        k_use_ref = 0;
        keccak256_mem(mem, n);
        save_dig();
        keccak256_buf(0, n);
        bad = bad | (1 - same_dig());
        bad = bad | (1 - same_adapter(mem, n));
        bad = bad | (1 - same_permute(mem, n));
        k_use_ref = 1;
        keccak256_mem(mem, n);
        bad = bad | (1 - same_dig());
        keccak256_buf(0, n);
        bad = bad | (1 - same_dig());
        k_use_ref = 0;
        put('k');
        put(' ');
        put_kout();
        sha3_256_mem(mem, n);
        put(' ');
        put('s');
        put(' ');
        put_kout();
        put('\n');
        pos = e + 1;
    }
    if bad != 0 {
        put('M');
        put('I');
        put('S');
        put('M');
        put('A');
        put('T');
        put('C');
        put('H');
        put('\n');
        flush();
        return 1;
    }
    flush();
    return 0;
}
