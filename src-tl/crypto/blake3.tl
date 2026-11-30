// BLAKE3 (https://github.com/BLAKE3-team/BLAKE3-specs) in tl0: hash,
// keyed_hash, derive_key and the extendable output, one-shot or streamed
// (chunks of 1024 bytes merged up a stack of chaining values, as in the
// reference implementation). commonware-cryptography's Transcript, which
// derives commonware-stream's handshake confirmations and record keys, runs
// on it (crypto/transcript.tl).
//
// Build: crypto/blake3.tl YOURS.tl (needs nothing else).
// API (arena addresses; lengths public, keys and data secret):
//   b3_hash(src, n, out, outn)               out[0..outn] = BLAKE3(src[0..n])
//   b3_keyed(key, src, n, out, outn)         keyed_hash, key[0..32]
//   b3_derive(ctx, ctxn, src, n, out, outn)  derive_key(context, material)
//   streaming: b3_init() / b3_init_keyed(key) / b3_init_derive(ctx, ctxn);
//   b3_update(src, n) any number of times; b3_finalize(out, outn) or
//   b3_finalize_seek(out, outn, seek) (output bytes seek..seek+outn of the
//   XOF stream). Finalizing does not change the state: more b3_update calls
//   may follow and a later finalize covers all the input.
//   There is one hasher state (the b3_ globals); ct_b3_save(a) and
//   ct_b3_load(a) copy it to and from B3_BYTES bytes at a, so several
//   hashers can be interleaved (crypto/transcript.tl keeps one per slot).
// Words are u64 holding 32-bit values (additions masked to 32 bits). The
// compression function and every helper that touches key, data, chaining
// values or output is ct_ and passes ctlint; the tree walk depends only on
// lengths.

const B3_M32 = 4294967295;
const B3_CHUNK_START = 1;
const B3_CHUNK_END = 2;
const B3_PARENT = 4;
const B3_ROOT = 8;
const B3_KEYED_HASH = 16;
const B3_DERIVE_CONTEXT = 32;
const B3_DERIVE_MATERIAL = 64;
// saved state: key 8, flags 1, chunk cv 8, chunk block 64 (a word per
// byte), block length, blocks done, chunk counter, stack depth, stack 54 x 8
const B3_STW = 517;
const B3_BYTES = 4136;

var b3_ivw: [u64; 8];
var b3_cvin: [u64; 8];
var b3_bw: [u64; 16];
var b3_m: [u64; 16];
var b3_mt: [u64; 16];
var b3_v: [u64; 16];
var b3_o: [u64; 16];
var b3_key: [u64; 8];
// ct-public
var b3_flags: u64;
var b3_ccv: [u64; 8];
var b3_cblk: [u8; 64];
// ct-public
var b3_cblen: u64;
// ct-public
var b3_cnb: u64;
// ct-public
var b3_cctr: u64;
// ct-public
var b3_sn: u64;
var b3_stk: [u64; 432];
var b3_ncv: [u64; 8];
var b3_ocv: [u64; 8];
var b3_obw: [u64; 16];
// ct-public
var b3_octr: u64;
// ct-public
var b3_oblen: u64;
// ct-public
var b3_oflg: u64;
var b3_ctxk: [u8; 32];

@total fn b3_ivs() -> u64 {
    b3_ivw[0] = 0x6A09E667;
    b3_ivw[1] = 0xBB67AE85;
    b3_ivw[2] = 0x3C6EF372;
    b3_ivw[3] = 0xA54FF53A;
    b3_ivw[4] = 0x510E527F;
    b3_ivw[5] = 0x9B05688C;
    b3_ivw[6] = 0x1F83D9AB;
    b3_ivw[7] = 0x5BE0CD19;
    return 0;
}

// 32-bit x rotated right by n, 1 <= n <= 31.
// ct-public: n
fn ct_b3_rotr(x: u64, n: u64) -> u64 {
    return ((x >> n) | (x << (32 - n))) & B3_M32;
}

// ct-public: a b c d x y
fn ct_b3_g(a: u64, b: u64, c: u64, d: u64, x: u64, y: u64) -> u64 {
    let va = b3_v[a];
    let vb = b3_v[b];
    let vc = b3_v[c];
    let vd = b3_v[d];
    // wadd: 32-bit words, every sum masked to 32 bits
    va = wadd(wadd(va, vb), b3_m[x]) & B3_M32;
    vd = ct_b3_rotr(vd ^ va, 16);
    vc = wadd(vc, vd) & B3_M32;
    vb = ct_b3_rotr(vb ^ vc, 12);
    va = wadd(wadd(va, vb), b3_m[y]) & B3_M32;
    vd = ct_b3_rotr(vd ^ va, 8);
    vc = wadd(vc, vd) & B3_M32;
    vb = ct_b3_rotr(vb ^ vc, 7);
    b3_v[a] = va;
    b3_v[b] = vb;
    b3_v[c] = vc;
    b3_v[d] = vd;
    return 0;
}

// The message schedule: m = m permuted by 2 6 3 10 7 0 4 13 1 11 12 5 9 14 15 8.
@total fn ct_b3_permute() -> u64 {
    b3_mt[0] = b3_m[2];
    b3_mt[1] = b3_m[6];
    b3_mt[2] = b3_m[3];
    b3_mt[3] = b3_m[10];
    b3_mt[4] = b3_m[7];
    b3_mt[5] = b3_m[0];
    b3_mt[6] = b3_m[4];
    b3_mt[7] = b3_m[13];
    b3_mt[8] = b3_m[1];
    b3_mt[9] = b3_m[11];
    b3_mt[10] = b3_m[12];
    b3_mt[11] = b3_m[5];
    b3_mt[12] = b3_m[9];
    b3_mt[13] = b3_m[14];
    b3_mt[14] = b3_m[15];
    b3_mt[15] = b3_m[8];
    let i = 0;
    while i < 16 fuel 16 {
        b3_m[i] = b3_mt[i];
        i = i + 1;
    }
    return 0;
}

// The compression function: b3_o[0..16] = compress(b3_cvin, b3_bw, ctr,
// blen, flags) (b3_o[0..8] is the new chaining value).
// ct-public: ctr blen flags
fn ct_b3_compress(ctr: u64, blen: u64, flags: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        b3_v[i] = b3_cvin[i];
        i = i + 1;
    }
    b3_v[8] = b3_ivw[0];
    b3_v[9] = b3_ivw[1];
    b3_v[10] = b3_ivw[2];
    b3_v[11] = b3_ivw[3];
    b3_v[12] = ctr & B3_M32;
    b3_v[13] = ctr >> 32;
    b3_v[14] = blen;
    b3_v[15] = flags;
    let j = 0;
    while j < 16 fuel 16 {
        b3_m[j] = b3_bw[j];
        j = j + 1;
    }
    let r = 0;
    while r < 7 fuel 7 {
        ct_b3_g(0, 4, 8, 12, 0, 1);
        ct_b3_g(1, 5, 9, 13, 2, 3);
        ct_b3_g(2, 6, 10, 14, 4, 5);
        ct_b3_g(3, 7, 11, 15, 6, 7);
        ct_b3_g(0, 5, 10, 15, 8, 9);
        ct_b3_g(1, 6, 11, 12, 10, 11);
        ct_b3_g(2, 7, 8, 13, 12, 13);
        ct_b3_g(3, 4, 9, 14, 14, 15);
        ct_b3_permute();
        r = r + 1;
    }
    let k = 0;
    while k < 8 fuel 8 {
        b3_o[k] = b3_v[k] ^ b3_v[k + 8];
        b3_o[k + 8] = b3_v[k + 8] ^ b3_cvin[k];
        k = k + 1;
    }
    return 0;
}

// b3_bw = the k <= 64 bytes at a as little-endian words, zero padded.
// ct-public: a k
@span(a, k) @pre(k <= 64)
fn ct_b3_ldblk(a: u64, k: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        b3_bw[i] = 0;
        i = i + 1;
    }
    let j = 0;
    while j < k fuel 64 {
        b3_bw[j >> 2] = b3_bw[j >> 2] | (load8(a + j) << (8 * (j & 3)));
        j = j + 1;
    }
    return 0;
}

// b3_key = the 32 bytes at a as little-endian words.
// ct-public: a
fn ct_b3_ldkey(a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let p = a + 4 * i;
        b3_key[i] = load8(p) | (load8(p + 1) << 8) | (load8(p + 2) << 16) | (load8(p + 3) << 24);
        i = i + 1;
    }
    return 0;
}

@total fn ct_b3_ivkey() -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        b3_key[i] = b3_ivw[i];
        i = i + 1;
    }
    return 0;
}

// The chunk's chaining value starts as the key.
@total fn ct_b3_cvkey() -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        b3_ccv[i] = b3_key[i];
        i = i + 1;
    }
    return 0;
}

// Compress the chunk's full buffered block into its chaining value.
// ct-public: a ctr flags
@span(a, 64)
fn ct_b3_chunk_block(a: u64, ctr: u64, flags: u64) -> u64 {
    ct_b3_ldblk(a, 64);
    let i = 0;
    while i < 8 fuel 8 {
        b3_cvin[i] = b3_ccv[i];
        i = i + 1;
    }
    ct_b3_compress(ctr, 64, flags);
    let j = 0;
    while j < 8 fuel 8 {
        b3_ccv[j] = b3_o[j];
        j = j + 1;
    }
    return 0;
}

// b3_cblk[at..at+k] = src[p..p+k] of the n bytes at src; 1 (the rest
// uncopied) when at + k > 64 or p + k > n, which no caller passes.
// ct-entry
// ct-public: src n p at k
@span(src, n) @pre(k <= 64 && at <= 64 && p <= n)
fn b3_fill(src: u64, n: u64, p: u64, at: u64, k: u64) -> u64 {
    let i = 0;
    while i < k fuel 64 {
        let d = at + i;
        let s = p + i;
        if d >= 64 || s >= n {
            return 1;
        }
        b3_cblk[d] = load8(src + s);
        i = i + 1;
    }
    return 0;
}

// The output node of the current chunk into b3_ocv/b3_obw/... .
// ct-public: a blen
@span(a, blen) @pre(blen <= 64)
fn ct_b3_chunk_node(a: u64, blen: u64) -> u64 {
    ct_b3_ldblk(a, blen);
    let i = 0;
    while i < 8 fuel 8 {
        b3_ocv[i] = b3_ccv[i];
        i = i + 1;
    }
    let j = 0;
    while j < 16 fuel 16 {
        b3_obw[j] = b3_bw[j];
        j = j + 1;
    }
    return 0;
}

// b3_ncv = the output node's chaining value.
// ct-public: ctr blen flags
fn ct_b3_node_cv(ctr: u64, blen: u64, flags: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        b3_cvin[i] = b3_ocv[i];
        i = i + 1;
    }
    let j = 0;
    while j < 16 fuel 16 {
        b3_bw[j] = b3_obw[j];
        j = j + 1;
    }
    ct_b3_compress(ctr, blen, flags);
    let k = 0;
    while k < 8 fuel 8 {
        b3_ncv[k] = b3_o[k];
        k = k + 1;
    }
    return 0;
}

// The output node becomes the parent of stack entry s and b3_ncv.
// ct-public: s
@pre(s < 54)
fn ct_b3_parent_node(s: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        b3_ocv[i] = b3_key[i];
        b3_obw[i] = b3_stk[8 * s + i];
        b3_obw[8 + i] = b3_ncv[i];
        i = i + 1;
    }
    return 0;
}

// ct-public: s
@pre(s < 54)
fn ct_b3_push(s: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        b3_stk[8 * s + i] = b3_ncv[i];
        i = i + 1;
    }
    return 0;
}

// The root output node's 64-byte block for counter ctr into b3_o.
// ct-public: ctr blen flags
fn ct_b3_root_block(ctr: u64, blen: u64, flags: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        b3_cvin[i] = b3_ocv[i];
        i = i + 1;
    }
    let j = 0;
    while j < 16 fuel 16 {
        b3_bw[j] = b3_obw[j];
        j = j + 1;
    }
    return ct_b3_compress(ctr, blen, flags);
}

// out[p..p+k] = bytes off..off+k of b3_o (little-endian), of the n bytes
// at out; 1 (the rest unwritten) when off + k > 64 or p + k > n, which no
// caller passes.
// ct-entry
// ct-public: out n p off k
@span(out, n) @pre(k <= 64 && off <= 64 && p <= n)
fn b3_emit(out: u64, n: u64, p: u64, off: u64, k: u64) -> u64 {
    let i = 0;
    while i < k fuel 64 {
        let b = off + i;
        let s = p + i;
        if b >= 64 || s >= n {
            return 1;
        }
        store8(out + s, (b3_o[b >> 2] >> (8 * (b & 3))) & 255);
        i = i + 1;
    }
    return 0;
}

// ct-public: a
@span(a, B3_BYTES)
fn ct_b3_save(a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store64(a + 8 * i, b3_key[i]);
        store64(a + 72 + 8 * i, b3_ccv[i]);
        i = i + 1;
    }
    store64(a + 64, b3_flags);
    let j = 0;
    while j < 64 fuel 64 {
        store64(a + 136 + 8 * j, b3_cblk[j]);
        j = j + 1;
    }
    store64(a + 648, b3_cblen);
    store64(a + 656, b3_cnb);
    store64(a + 664, b3_cctr);
    store64(a + 672, b3_sn);
    let k = 0;
    while k < 432 fuel 432 {
        store64(a + 680 + 8 * k, b3_stk[k]);
        k = k + 1;
    }
    return 0;
}

// ct-public: a
@span(a, B3_BYTES)
fn ct_b3_load(a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        b3_key[i] = load64(a + 8 * i);
        b3_ccv[i] = load64(a + 72 + 8 * i);
        i = i + 1;
    }
    b3_flags = load64(a + 64);
    let j = 0;
    while j < 64 fuel 64 {
        b3_cblk[j] = load8(a + 136 + 8 * j);
        j = j + 1;
    }
    b3_cblen = load64(a + 648);
    b3_cnb = load64(a + 656);
    b3_cctr = load64(a + 664);
    b3_sn = load64(a + 672);
    let k = 0;
    while k < 432 fuel 432 {
        b3_stk[k] = load64(a + 680 + 8 * k);
        k = k + 1;
    }
    return 0;
}

// ct-reset: b3_cblk: a new chunk; its bytes below b3_cblen (0 here) are written by b3_chunk_update before they are compressed
@total fn b3_chunk_reset(ctr: u64) -> u64 {
    ct_b3_cvkey();
    b3_cblen = 0;
    b3_cnb = 0;
    b3_cctr = ctr;
    return 0;
}

@total fn b3_start_flag() -> u64 {
    if b3_cnb == 0 {
        return B3_CHUNK_START;
    }
    return 0;
}

// Feed src[p..e] of the n bytes at src (e <= n: the caller's chunk room).
@span(src, n) @pre(p <= n)
fn b3_chunk_update(src: u64, n: u64, p: u64, e: u64) -> u64 {
    let q = p;
    let it = 0;
    while q < e && q < n && it < 2048 fuel 2048 {
        let bl = b3_cblen;
        if bl >= 64 {
            if bl > 64 {
                rt_fatal(70);
                return 0;
            }
            ct_b3_chunk_block(bufaddr(b3_cblk), b3_cctr, b3_flags | b3_start_flag());
            // wadd: at most 15 blocks per chunk (b3_update), no wrap
            b3_cnb = wadd(b3_cnb, 1);
            b3_cblen = 0;
            bl = 0;
        }
        let k = 64 - bl;
        let r = e - q;
        if r < k {
            k = r;
        }
        if b3_fill(src, n, q, bl, k) != 0 {
            rt_fatal(70);
            return 0;
        }
        b3_cblen = bl + k;
        q = q + k;
        it = it + 1;
    }
    return 0;
}

// Push the finished chunk's chaining value (b3_ncv), merging completed
// subtrees: total is the number of chunks so far.
fn b3_add_cv(total: u64) -> u64 {
    let t = total;
    let d = 0;
    while d < 64 && (t & 1) == 0 fuel 64 {
        let s = b3_sn;
        if s == 0 || s > 54 {
            rt_fatal(70);
            return 0;
        }
        b3_sn = s - 1;
        ct_b3_parent_node(s - 1);
        ct_b3_node_cv(0, 64, b3_flags | B3_PARENT);
        t = t >> 1;
        d = d + 1;
    }
    let top = b3_sn;
    if top >= 54 {
        rt_fatal(70);
        return 0;
    }
    ct_b3_push(top);
    b3_sn = top + 1;
    return 0;
}

// The hasher globals keep b3_cnb <= 15, b3_cblen <= 64 and b3_sn <= 54
// between calls (b3_init, b3_init_keyed and every writer); a state that
// breaks them (a bad ct_b3_load) halts with 70.
@span(src, n)
fn b3_update(src: u64, n: u64) -> u64 {
    let p = 0;
    let it = 0;
    while p < n && it < 1099511627776 fuel 1099511627776 {
        let nb = b3_cnb;
        let bl = b3_cblen;
        if nb > 15 || bl > 64 {
            rt_fatal(70);
            return 0;
        }
        if nb * 64 + bl == 1024 {
            ct_b3_chunk_node(bufaddr(b3_cblk), bl);
            ct_b3_node_cv(b3_cctr, bl, b3_flags | b3_start_flag() | B3_CHUNK_END);
            // wadd: the chunk counter stays far below 2^64, no wrap
            let total = wadd(b3_cctr, 1);
            b3_add_cv(total);
            b3_chunk_reset(total);
            nb = 0;
            bl = 0;
        }
        let k = 1024 - (nb * 64 + bl);
        let r = n - p;
        if r < k {
            k = r;
        }
        b3_chunk_update(src, n, p, p + k);
        p = p + k;
        it = it + 1;
    }
    return 0;
}

// Output bytes seek..seek+outn of the XOF stream into out. Leaves the
// hasher state as it was.
@span(out, outn)
fn b3_finalize_seek(out: u64, outn: u64, seek: u64) -> u64 {
    let bl = b3_cblen;
    let sn = b3_sn;
    if bl > 64 || sn > 54 {
        rt_fatal(70);
        return 0;
    }
    ct_b3_chunk_node(bufaddr(b3_cblk), bl);
    let ctr = b3_cctr;
    let blen = bl;
    let flg = b3_flags | b3_start_flag() | B3_CHUNK_END;
    let d = 1;
    while d <= sn && d < 65 fuel 64 {
        ct_b3_node_cv(ctr, blen, flg);
        ct_b3_parent_node(sn - d);
        ctr = 0;
        blen = 64;
        flg = b3_flags | B3_PARENT;
        d = d + 1;
    }
    let bc = seek / 64;
    let off = seek % 64;
    let p = 0;
    let it = 0;
    while p < outn && it < 1099511627776 fuel 1099511627776 {
        ct_b3_root_block(bc, blen, flg | B3_ROOT);
        let k = 64 - off;
        let r = outn - p;
        if r < k {
            k = r;
        }
        if b3_emit(out, outn, p, off, k) != 0 {
            rt_fatal(70);
            return 0;
        }
        p = p + k;
        off = 0;
        // wadd: seek / 64 plus the blocks written stays below 2^59, no wrap
        bc = wadd(bc, 1);
        it = it + 1;
    }
    return 0;
}

@total @span(out, outn) fn b3_finalize(out: u64, outn: u64) -> u64 {
    return b3_finalize_seek(out, outn, 0);
}

// ct-reset: b3_stk: a new hash; the stack's entries below b3_sn (0 here) are pushed by b3_add_cv before they are read
@total fn b3_init() -> u64 {
    b3_ivs();
    ct_b3_ivkey();
    b3_flags = 0;
    b3_sn = 0;
    return b3_chunk_reset(0);
}

// ct-reset: b3_stk: a new hash; the stack's entries below b3_sn (0 here) are pushed by b3_add_cv before they are read
@span(key, 32)
fn b3_init_keyed(key: u64) -> u64 {
    b3_ivs();
    ct_b3_ldkey(key);
    b3_flags = B3_KEYED_HASH;
    b3_sn = 0;
    return b3_chunk_reset(0);
}

// derive_key: the context string is hashed into the key of a second hasher
// that takes the key material through b3_update.
// ct-reset: b3_stk: a new hash; the stack's entries below b3_sn (0 here) are pushed by b3_add_cv before they are read
@span(ctx, ctxn)
fn b3_init_derive(ctx: u64, ctxn: u64) -> u64 {
    b3_ivs();
    ct_b3_ivkey();
    b3_flags = B3_DERIVE_CONTEXT;
    b3_sn = 0;
    b3_chunk_reset(0);
    b3_update(ctx, ctxn);
    b3_finalize(bufaddr(b3_ctxk), 32);
    ct_b3_ldkey(bufaddr(b3_ctxk));
    b3_flags = B3_DERIVE_MATERIAL;
    b3_sn = 0;
    return b3_chunk_reset(0);
}

@span(src, n, out, outn)
fn b3_hash(src: u64, n: u64, out: u64, outn: u64) -> u64 {
    b3_init();
    b3_update(src, n);
    return b3_finalize(out, outn);
}

@span(key, 32, src, n, out, outn)
fn b3_keyed(key: u64, src: u64, n: u64, out: u64, outn: u64) -> u64 {
    b3_init_keyed(key);
    b3_update(src, n);
    return b3_finalize(out, outn);
}

@span(ctx, ctxn, src, n, out, outn)
fn b3_derive(ctx: u64, ctxn: u64, src: u64, n: u64, out: u64, outn: u64) -> u64 {
    b3_init_derive(ctx, ctxn);
    b3_update(src, n);
    return b3_finalize(out, outn);
}
