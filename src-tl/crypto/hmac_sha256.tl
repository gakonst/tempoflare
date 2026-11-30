// HMAC-SHA256 (RFC 2104 / FIPS 198-1) and HKDF-SHA256 (RFC 5869) in tl0,
// over crypto/sha256.tl. (commonware-stream 2026.10.0 itself derives its
// keys with BLAKE3 transcripts; these serve other protocols and tests.)
//
// Build: crypto/sha256.tl crypto/hmac_sha256.tl YOURS.tl.
// API (arena addresses; lengths public, keys and data secret):
//   hm_sha256(key, klen, msg, n, out)     out[0..32] = HMAC-SHA256
//   streaming: hm_begin(key, klen); hm_update(addr, n) any number of
//   times; hm_end(out). Uses (and clobbers) sha256.tl's single state, so
//   no other SHA-256 may run between hm_begin and hm_end.
//   hk_extract(salt, salt_n, ikm, ikm_n, prk)   prk[0..32] (salt_n may be 0)
//   hk_expand(prk, prk_n, info, info_n, l, out) out[0..l]; returns 0, or 1
//                                         (nothing written) when l > 8160
// The key schedule (key copy, its digest, the ipad/opad blocks, the inner
// digest and the output copy) is ct_ and passes ctlint; the compression is
// sha256.tl's ct_sha256_block.

var hm_k: [u8; 64];
var hm_pad: [u8; 64];
var hm_ih: [u8; 32];
var hm_t: [u8; 32];
var hm_c: [u8; 8];

// hm_k = the klen <= 64 bytes at key, zero padded.
// ct-public: key klen
@span(key, klen)
@pre(klen <= 64)
fn ct_hm_key(key: u64, klen: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        hm_k[i] = 0;
        i = i + 1;
    }
    let j = 0;
    while j < klen fuel 64 {
        hm_k[j] = load8(key + j);
        j = j + 1;
    }
    return 0;
}

// hm_k = the digest in s2out, zero padded (a key longer than a block).
@total fn ct_hm_key_digest() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        hm_k[i] = s2out[i];
        hm_k[32 + i] = 0;
        i = i + 1;
    }
    return 0;
}

// ct-public: x
@pre(x <= 255)
fn ct_hm_pad(x: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        hm_pad[i] = hm_k[i] ^ x;
        i = i + 1;
    }
    return 0;
}

@total fn ct_hm_inner() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        hm_ih[i] = s2out[i];
        i = i + 1;
    }
    return 0;
}

// ct-public: out n
@span(out, n)
@pre(n <= 32)
fn ct_hm_out(out: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        store8(out + i, s2out[i]);
        i = i + 1;
    }
    return 0;
}

// ct-entry
// ct-public: key klen
@span(key, klen)
fn hm_begin(key: u64, klen: u64) -> u64 {
    if klen > 64 {
        sha256_mem(key, klen);
        ct_hm_key_digest();
    } else {
        ct_hm_key(key, klen);
    }
    ct_hm_pad(0x36);
    sha256_init();
    sha256_update(bufaddr(hm_pad), 64);
    return 0;
}

// The tag into s2out: the inner digest, then the outer hash over it.
// ct-entry
fn hm_outer() -> u64 {
    sha256_final();
    ct_hm_inner();
    ct_hm_pad(0x5c);
    sha256_init();
    sha256_update(bufaddr(hm_pad), 64);
    sha256_update(bufaddr(hm_ih), 32);
    return sha256_final();
}

// ct-entry
// ct-public: addr n
fn hm_update(addr: u64, n: u64) -> u64 {
    return sha256_update(addr, n);
}

// The tag's first n <= 32 bytes into out.
// ct-entry
// ct-public: out n
@span(out, n)
@pre(n <= 32)
fn hm_end_n(out: u64, n: u64) -> u64 {
    hm_outer();
    return ct_hm_out(out, n);
}

// ct-entry
// ct-public: out
@span(out, 32)
fn hm_end(out: u64) -> u64 {
    return hm_end_n(out, 32);
}

// ct-secret: key
// ct-entry
// ct-public: key klen msg n out
@span(key, klen, msg, n, out, 32)
fn hm_sha256(key: u64, klen: u64, msg: u64, n: u64, out: u64) -> u64 {
    hm_begin(key, klen);
    hm_update(msg, n);
    return hm_end(out);
}

// An empty salt is HMAC's all-zero key, which a zero-length key already is.
// ct-secret: ikm
// ct-entry
// ct-public: salt salt_n ikm ikm_n prk
@span(salt, salt_n, ikm, ikm_n, prk, 32)
fn hk_extract(salt: u64, salt_n: u64, ikm: u64, ikm_n: u64, prk: u64) -> u64 {
    return hm_sha256(salt, salt_n, ikm, ikm_n, prk);
}

// ct-entry
// ct-public: prk prk_n info info_n l out
// Block i (1 to ceil(l / 32)) is T(i), its bytes out[32 (i - 1)..] up to l.
// ct-secret: prk
@span(prk, prk_n, info, info_n, out, l)
fn hk_expand(prk: u64, prk_n: u64, info: u64, info_n: u64, l: u64, out: u64) -> u64 {
    if l > 255 * 32 {
        return 1;
    }
    let nb = (l + 31) / 32;
    let done = 0;
    let i = 1;
    while i <= nb fuel 255 {
        hm_begin(prk, prk_n);
        if i > 1 {
            hm_update(bufaddr(hm_t), 32);
        }
        hm_update(info, info_n);
        hm_c[0] = i;
        hm_update(bufaddr(hm_c), 1);
        hm_outer();
        let j = 0;
        while j < 32 fuel 32 {
            hm_t[j] = s2out[j];
            if done < l {
                store8(out + done, s2out[j]);
                done = done + 1;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}
