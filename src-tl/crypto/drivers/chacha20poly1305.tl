// Test driver for src-tl/crypto/chacha20poly1305.tl, linked by
// src-tl/tests/crypto_chacha20poly1305.tl (crypto_chacha20poly1305.files) and
// by drivers/chacha20poly1305_jit.tl. Self-checking vector lines on stdin
// (drivers/vecfile.tl):
//   b KEY NONCE CTR BLOCK           ChaCha20 block (RFC 8439 2.3, A.1)
//   c KEY NONCE CTR PT CT           ChaCha20 stream (2.4, A.2)
//   k KEY NONCE OTK                 Poly1305 key generation (2.6, A.4)
//   p KEY MSG TAG                   Poly1305 (2.5, A.3)
//   s KEY NONCE AAD PT CT||TAG      seal must give CT||TAG, open it back
//                                   to PT, and in place too
//   o KEY NONCE AAD CT||TAG PT|fail open (Wycheproof invalid tags: fail)
// Prints MISMATCH lines and "chacha20poly1305: ok / total vectors"; exit 1
// unless all pass; an unknown case exits 5.

var cd_name: [u8; 24] = "chacha20poly1305";

// b, and k (only the first 32 bytes of the block, the one-time key).
fn cd_block(ctr: u64, n: u64, want: u64) -> u64 {
    let o = rt_alloc(64);
    let key = vf_get(1, 32);
    let nonce = vf_get(2, 12);
    cp_block(key, nonce, ctr, o);
    if n > 64 {
        return vf_check(0, o, 0);
    }
    return vf_check(vf_eq(o, n, want), o, n);
}

fn cd_stream() -> u64 {
    let n = vf_blen(4);
    let o = rt_alloc(n);
    let key = vf_get(1, 32);
    let nonce = vf_get(2, 12);
    let pt = vf_get(4, n);
    cp_chacha20(key, nonce, vf_num(3), pt, n, o);
    return vf_check(vf_eq(o, n, 5), o, n);
}

fn cd_poly() -> u64 {
    let o = rt_alloc(16);
    let n = vf_blen(2);
    let key = vf_get(1, 32);
    let msg = vf_get(2, n);
    cp_poly1305(key, msg, n, o);
    return vf_check(vf_eq(o, 16, 3), o, 16);
}

// 1 when field 5 is CT || TAG: the n bytes at ct, then the 16 at tag.
@span(ct, n, tag, 16)
fn cd_ctag(ct: u64, n: u64, tag: u64) -> u64 {
    return vf_blen(5) == n + 16 && vf_eq_at(ct, n, 5, 0) && vf_eq_at(tag, 16, 5, n);
}

fn cd_seal() -> u64 {
    let key = vf_get(1, 32);
    let nonce = vf_get(2, 12);
    let an = vf_blen(3);
    let aad = vf_get(3, an);
    let n = vf_blen(4);
    let pt = vf_get(4, n);
    let o = rt_alloc(n);
    let tag = rt_alloc(16);
    let r = cp_seal(key, nonce, aad, an, pt, n, o, tag);
    let good = r == n + 16 && cd_ctag(o, n, tag);
    let back = rt_alloc(n);
    let m = cp_open(key, nonce, aad, an, o, n, tag, back);
    good = good && m == n && vf_eq(back, n, 4);
    // in place: seal over pt, open over it again
    let tag2 = rt_alloc(16);
    cp_seal(key, nonce, aad, an, pt, n, pt, tag2);
    good = good && cd_ctag(pt, n, tag2);
    m = cp_open(key, nonce, aad, an, pt, n, tag2, pt);
    good = good && m == n && vf_eq(pt, n, 4);
    return vf_check(good, o, n);
}

fn cd_open() -> u64 {
    let key = vf_get(1, 32);
    let nonce = vf_get(2, 12);
    let an = vf_blen(3);
    let aad = vf_get(3, an);
    let n = vf_blen(4);
    if n < 16 {
        return vf_check(vf_isfail(5), aad, 0);
    }
    let m = n - 16;
    let ct = vf_get(4, m);
    let tag = vf_get_at(4, m, 16);
    let o = rt_alloc(m);
    if cp_open(key, nonce, aad, an, ct, m, tag, o) == CP_FAIL {
        return vf_check(vf_isfail(5), o, 0);
    }
    if vf_isfail(5) {
        return vf_check(0, o, 0);
    }
    return vf_check(vf_eq(o, m, 5), o, m);
}

fn cd_vec() -> u64 {
    let c = vf_op();
    if c == 'b' {
        return cd_block(vf_num(3), 64, 4);
    }
    if c == 'c' {
        return cd_stream();
    }
    if c == 'k' {
        return cd_block(0, 32, 3);
    }
    if c == 'p' {
        return cd_poly();
    }
    if c == 's' {
        return cd_seal();
    }
    if c == 'o' {
        return cd_open();
    }
    exit(5);
    return 0;
}

fn chacha20poly1305_drv_main() -> u64 {
    read_all();
    let it = 0;
    while it < MAX_SRC && vf_next() == 1 fuel MAX_SRC {
        it = it + 1;
        cd_vec();
    }
    return vf_done(bufaddr(cd_name), 24);
}
