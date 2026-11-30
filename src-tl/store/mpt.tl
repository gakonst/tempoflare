// Merkle Patricia Trie root (Ethereum's, as reth computes it with
// alloy-trie's HashBuilder: sorted keys, nodes built bottom-up, a child
// embedded when its RLP is under 32 bytes, else referenced by keccak) in tl0.
// Prefix mpt_. Needs crypto/keccak.tl, crypto/keccak_f.tl and rlp.tl before it.
//
// Usage: mpt_init() once at startup (it allocates; run paths never call it); m = mpt_mark(); mpt_put(k, kl, v, vl) any number of
// times (vl == 0 deletes; later puts of a key win); mpt_root(m, out) writes
// the 32-byte root of the entries added since m; mpt_truncate(m) drops them.
// Marks nest, so a storage trie can be rooted in the middle of collecting
// the account trie.
//
// Checked by default: the entry tables, the key and value bytes (mpt_data)
// and the scratch stack (mpt_scr) are span globals of constant size, read
// through accessors that halt on an entry or address outside them
// (mpt_kl, mpt_kp, mpt_e, ...); a node is written at offsets into its span
// with rlp.tl's checked writers. Every halt is a state the old code never
// reached (it read or wrote outside its buffers instead), except that
// mpt_build's recursion stops (exit 75) for keys over MPT_KEY_MAX bytes.

@deterministic;

// The trie key of a new slot record (store/state.tl st_smk): its keccak,
// except in a TL_PARX worker (st_hlazy, set by exec/par_ahead.tl
// pax_worker), whose state takes no root and ships nothing: there it stays
// the zeroes st_snew wrote.
var st_hlazy: u64;
@span(slot32, 32, dst, 32) fn st_hslot(slot32: u64, dst: u64) -> u64 {
    if st_hlazy == 1 {
        return 0;
    }
    return st_keccak256(slot32, 32, dst);
}

// A one-pair hint for the store's next keccak of a 32-byte slot key:
// st_hk_hint(slot32, hk32) leaves the pair (slot32, hk32 = keccak256 of
// slot32's 32 bytes), which its caller derived from those same bytes
// (node/handler.tl hd_seen_at: a recovery worker hashed them off the
// validator's thread). st_hk_take(slot32, out32): 1 with hk32 in out32 when
// the hint's slot is slot32's bytes exactly, else 0; either way the hint is
// gone: taken once, and dropped by a take of any other slot, so a pair
// never survives into a later lookup (node/state_disk3_hot.tl d3h_answer1,
// which TL_D3H_CHECK=1 recomputes it in).
var st_hkv: u64;                   // 1: st_hks, st_hkk hold a hint
var st_hks: [u8; 32];
var st_hkk: [u8; 32];
@total @span(slot32, 32, hk32, 32) fn st_hk_hint(slot32: u64, hk32: u64) -> u64 {
    let s = bufaddr(st_hks);
    let k = bufaddr(st_hkk);
    store64(s, load64(slot32));
    store64(s + 8, load64(slot32 + 8));
    store64(s + 16, load64(slot32 + 16));
    store64(s + 24, load64(slot32 + 24));
    store64(k, load64(hk32));
    store64(k + 8, load64(hk32 + 8));
    store64(k + 16, load64(hk32 + 16));
    store64(k + 24, load64(hk32 + 24));
    st_hkv = 1;
    return 0;
}
@total @span(slot32, 32, out32, 32) fn st_hk_take(slot32: u64, out32: u64) -> u64 {
    if st_hkv == 0 {
        return 0;
    }
    st_hkv = 0;
    let s = bufaddr(st_hks);
    let d = (load64(s) ^ load64(slot32)) | (load64(s + 8) ^ load64(slot32 + 8));
    if (d | (load64(s + 16) ^ load64(slot32 + 16)) | (load64(s + 24) ^ load64(slot32 + 24))) != 0 {
        return 0;
    }
    let k = bufaddr(st_hkk);
    store64(out32, load64(k));
    store64(out32 + 8, load64(k + 8));
    store64(out32 + 16, load64(k + 16));
    store64(out32 + 24, load64(k + 24));
    return 1;
}

// st_keccak256(src, n, dst): keccak256 of n bytes at arena address src, the
// 32-byte digest stored at dst (src may equal dst). The store's hash entry:
// crypto/keccak.tl's state (kst) and unrolled permutation (ct_keccak_f) with
// a word-wise absorb, pad and squeeze. crypto's keccak256(src, n, dst) gives
// the same digest but pads and squeezes byte by byte (1.7x slower on the
// 20..64-byte inputs the trie hashes); once crypto takes this tail, this
// becomes a one-line wrapper. drivers/keccak_test.tl checks it against
// crypto's keccak256 with the reference permutation on 601 lengths.
@span(src, n, dst, 32) fn st_keccak256(src: u64, n: u64, dst: u64) -> u64 {
    if k_ready == 0 {
        keccak_init();
    }
    if k_jit_fn != 0 && k_use_ref == 0 {
        // crypto/keccak_jit.tl's code takes every block in one call
        return keccak256_jit(src, n, dst);
    }
    let i = 0;
    while i < 25 fuel 25 {
        kst[i] = 0;
        i = i + 1;
    }
    let off = 0;
    // nb counts the blocks: n < 2^47 bytes are under 2^40 blocks
    let nb = 0;
    while off + 136 <= n && nb < 1099511627776 fuel 1099511627776 {
        let p = src + off;
        kst[0] = load64(p) ^ kst[0];
        kst[1] = load64(p + 8) ^ kst[1];
        kst[2] = load64(p + 16) ^ kst[2];
        kst[3] = load64(p + 24) ^ kst[3];
        kst[4] = load64(p + 32) ^ kst[4];
        kst[5] = load64(p + 40) ^ kst[5];
        kst[6] = load64(p + 48) ^ kst[6];
        kst[7] = load64(p + 56) ^ kst[7];
        kst[8] = load64(p + 64) ^ kst[8];
        kst[9] = load64(p + 72) ^ kst[9];
        kst[10] = load64(p + 80) ^ kst[10];
        kst[11] = load64(p + 88) ^ kst[11];
        kst[12] = load64(p + 96) ^ kst[12];
        kst[13] = load64(p + 104) ^ kst[13];
        kst[14] = load64(p + 112) ^ kst[14];
        kst[15] = load64(p + 120) ^ kst[15];
        kst[16] = load64(p + 128) ^ kst[16];
        keccak_permute();
        off = off + 136;
        nb = nb + 1;
    }
    if off > n {
        exit(73);
    }
    st_keccak_last(src + off, n - off);
    store64(dst, kst[0]);
    store64(dst + 8, kst[1]);
    store64(dst + 16, kst[2]);
    store64(dst + 24, kst[3]);
    return 0;
}

// The last partial block q[0..rem), rem < 136: whole words, the bytes of
// the last word little-endian, then the 0x01 .. 0x80 padding xored in as
// words, and the permutation.
@span(q, rem) fn st_keccak_last(q: u64, rem: u64) -> u64 {
    if rem >= 136 {
        exit(73);
    }
    let b = 0;
    while b + 8 <= rem && b < 136 fuel 17 {
        kst[b / 8] = kst[b / 8] ^ load64(q + b);
        b = b + 8;
    }
    // the bytes b + m below rem (b is rem rounded down to a word)
    let t = 0;
    let m = 0;
    while m < 8 fuel 8 {
        let k = b + m;
        if k >= rem {
            break;
        }
        t = t | (load8(q + k) << (8 * m));
        m = m + 1;
    }
    let w = b / 8;
    kst[w] = kst[w] ^ t ^ (1 << (8 * (rem & 7)));
    kst[16] = kst[16] ^ 0x8000000000000000;
    keccak_permute();
    return 0;
}

const MPT_CAP = 2097152;
// 8 * MPT_CAP: a word per entry; 8 * (MPT_CAP + 1): mpt_dmark
const MPT_TAB = 16777216;
const MPT_DTAB = 16777224;
const MPT_DATA = 134217728;
const MPT_SCRATCH = 134217728;
// mpt_build's recursion budget: a level per nibble of a key of
// MPT_KEY_MAX bytes and one for its leaf (2 * MPT_KEY_MAX + 2)
const MPT_KEY_MAX = 1024;
const MPT_REC = 2050;

var mpt_ready: u64;
@capacity(MPT_CAP, fatal) var mpt_n: u64;
var mpt_key: u64;
var mpt_klen: u64;
var mpt_val: u64;
var mpt_vlen: u64;
var mpt_dmark: u64;
var mpt_data: u64;
var mpt_dp: u64;
var mpt_scr: u64;
var mpt_sp: u64;
// mpt_root's sorted entries: mpt_sk words at mpt_srt (scratch)
var mpt_srt: u64;
var mpt_sk: u64;
var mpt_node_max: u64;
var mpt_eroot: u64;
// mpt_root's leaf references, hashed together (mpt_leaves): per sorted
// entry its leaf's depth (0: none) and its reference (length, then up to
// 33 bytes); 0 when the trie is too small or the scratch too full. Both
// hold mpt_lk entries (40 bytes each at mpt_lc, a word each at mpt_ld).
var mpt_lc: u64;
var mpt_ld: u64;
var mpt_lk: u64;

// n bytes from the arena (m == 0) or a fresh mapping.
@span(return, n) fn mpt_block(n: u64, m: u64) -> u64 {
    if m == 0 {
        return arena_alloc(n);
    }
    return mmap(n);
}

// base[off..off + k) of the n-byte span base (halts unless inside it).
@trusted("base maps n bytes (its declared span); off <= n and k <= n - off are checked (halts otherwise), so base + off maps k bytes") @span(base, n, return, k) fn mpt_sl(base: u64, n: u64, off: u64, k: u64) -> u64 {
    if off > n || k > n - off {
        exit(74);
    }
    return base + off;
}

// mpt_sl for k words.
@trusted("base maps n bytes (its declared span); k <= n / 8 and off <= n - 8 k are checked (halts otherwise), so base + off maps 8 k bytes") @span(base, n, return, k * 8) fn mpt_slw(base: u64, n: u64, off: u64, k: u64) -> u64 {
    if k > n / 8 || off > n - 8 * k {
        exit(74);
    }
    return base + off;
}

@once fn mpt_init() -> u64 {
    if mpt_ready == 1 {
        return 0;
    }
    mpt_key = mpt_block(MPT_TAB, 0);
    mpt_klen = mpt_block(MPT_TAB, 0);
    mpt_val = mpt_block(MPT_TAB, 0);
    mpt_vlen = mpt_block(MPT_TAB, 0);
    mpt_dmark = mpt_block(MPT_DTAB, 0);
    mpt_data = mpt_block(MPT_DATA, 1);
    mpt_scr = mpt_block(MPT_SCRATCH, 1);
    mpt_dp = mpt_data;
    mpt_sp = mpt_scr;
    mpt_n = 0;
    // the empty trie's root, keccak(0x80), hashed once
    mpt_eroot = mpt_block(32, 0);
    if mpt_dmark == 0 || mpt_eroot == 0 {
        exit(70);
    }
    store64(mpt_dmark, mpt_dp);
    store8(mpt_eroot, 0x80);
    st_keccak256(mpt_eroot, 1, mpt_eroot);
    mpt_ready = 1;
    return 0;
}

fn mpt_mark() -> u64 {
    if mpt_dmark == 0 || mpt_n > MPT_CAP {
        exit(70);
    }
    store64(mpt_dmark + 8 * mpt_n, mpt_dp);
    return mpt_n;
}

fn mpt_truncate(m: u64) -> u64 {
    if m > MPT_CAP || mpt_dmark == 0 {
        exit(70);
    }
    mpt_dp = load64(mpt_dmark + 8 * m);
    mpt_n = m;
    return 0;
}

@span(k, kl, v, vl) fn mpt_put(k: u64, kl: u64, v: u64, vl: u64) -> u64 {
    let n = mpt_n;
    if n >= MPT_CAP {
        exit(70);
    }
    if mpt_data == 0 || mpt_dmark == 0 || mpt_key == 0 || mpt_klen == 0 || mpt_val == 0 || mpt_vlen == 0 {
        exit(70);
    }
    // the bytes mpt_data holds so far, and the room after them
    let used = wsub(mpt_dp, mpt_data);
    if used > MPT_DATA {
        exit(71);
    }
    let room = MPT_DATA - used;
    if kl > room || vl > room - kl {
        exit(71);
    }
    store64(mpt_dmark + 8 * n, mpt_dp);
    store64(mpt_key + 8 * n, mpt_data + used);
    store64(mpt_klen + 8 * n, kl);
    rlp_copy_from(mpt_data, MPT_DATA, used, k, kl, 0, kl);
    store64(mpt_val + 8 * n, mpt_data + (used + kl));
    store64(mpt_vlen + 8 * n, vl);
    rlp_copy_from(mpt_data, MPT_DATA, used + kl, v, vl, 0, vl);
    mpt_dp = mpt_data + (used + kl + vl);
    mpt_n = n + 1;
    store64(mpt_dmark + 8 * (n + 1), mpt_dp);
    return 0;
}

// mpt_put of the value h (hl bytes) then v (vl bytes), one value of
// hl + vl bytes, without first joining them.
@span(k, kl, h, hl, v, vl) fn mpt_put2(k: u64, kl: u64, h: u64, hl: u64, v: u64, vl: u64) -> u64 {
    let n = mpt_n;
    if n >= MPT_CAP {
        exit(70);
    }
    if mpt_data == 0 || mpt_dmark == 0 || mpt_key == 0 || mpt_klen == 0 || mpt_val == 0 || mpt_vlen == 0 {
        exit(70);
    }
    let used = wsub(mpt_dp, mpt_data);
    if used > MPT_DATA {
        exit(71);
    }
    let room = MPT_DATA - used;
    if kl > room {
        exit(71);
    }
    let r2 = room - kl;
    if hl > r2 {
        exit(71);
    }
    if vl > r2 - hl {
        exit(71);
    }
    store64(mpt_dmark + 8 * n, mpt_dp);
    store64(mpt_key + 8 * n, mpt_data + used);
    store64(mpt_klen + 8 * n, kl);
    rlp_copy_from(mpt_data, MPT_DATA, used, k, kl, 0, kl);
    store64(mpt_val + 8 * n, mpt_data + (used + kl));
    store64(mpt_vlen + 8 * n, hl + vl);
    rlp_copy_from(mpt_data, MPT_DATA, used + kl, h, hl, 0, hl);
    rlp_copy_from(mpt_data, MPT_DATA, used + kl + hl, v, vl, 0, vl);
    mpt_dp = mpt_data + (used + kl + hl + vl);
    mpt_n = n + 1;
    store64(mpt_dmark + 8 * (n + 1), mpt_dp);
    return 0;
}

// Entry e's key and value lengths (halts unless e < MPT_CAP, after
// mpt_init; mpt_put keeps them within MPT_DATA).
fn mpt_kl(e: u64) -> u64 {
    if mpt_klen == 0 || e >= MPT_CAP {
        exit(74);
    }
    let l = load64(mpt_klen + 8 * e);
    if l > MPT_DATA {
        exit(74);
    }
    return l;
}

fn mpt_vl(e: u64) -> u64 {
    if mpt_vlen == 0 || e >= MPT_CAP {
        exit(74);
    }
    let l = load64(mpt_vlen + 8 * e);
    if l > MPT_DATA {
        exit(74);
    }
    return l;
}

// Entry e's key and value, n bytes (its mpt_kl / mpt_vl) in mpt_data.
@span(return, n) fn mpt_kp(e: u64, n: u64) -> u64 {
    if mpt_key == 0 || mpt_data == 0 || e >= MPT_CAP {
        exit(74);
    }
    return mpt_sl(mpt_data, MPT_DATA, wsub(load64(mpt_key + 8 * e), mpt_data), n);
}

@span(return, n) fn mpt_vp(e: u64, n: u64) -> u64 {
    if mpt_val == 0 || mpt_data == 0 || e >= MPT_CAP {
        exit(74);
    }
    return mpt_sl(mpt_data, MPT_DATA, wsub(load64(mpt_val + 8 * e), mpt_data), n);
}

// Scratch: a stack in mpt_scr; callers restore mpt_sp after use.
@span(return, n) fn mpt_alloc(n: u64) -> u64 {
    if mpt_scr == 0 || n > MPT_SCRATCH {
        exit(72);
    }
    let p = mpt_sp;
    if p < mpt_scr {
        exit(72);
    }
    let o = p - mpt_scr;
    let n8 = (n + 7) / 8 * 8;
    if o > MPT_SCRATCH - n8 || o > MPT_SCRATCH - n {
        exit(72);
    }
    mpt_sp = wadd(p, n8);
    return mpt_sl(mpt_scr, MPT_SCRATCH, o, n);
}

// mpt_alloc of n words.
@span(return, n * 8) fn mpt_allocw(n: u64) -> u64 {
    if n > MPT_CAP {
        exit(72);
    }
    let bn = 8 * n;
    let b = mpt_alloc(bn);
    return mpt_slw(b, bn, 0, n);
}

// -1, 0, 1 as 0, 1, 2: keys by bytes (a prefix sorts first), then by entry
// index (insertion order).
fn mpt_cmp(a: u64, b: u64) -> u64 {
    let la = mpt_kl(a);
    let lb = mpt_kl(b);
    let ka = mpt_kp(a, la);
    let kb = mpt_kp(b, lb);
    let i = 0;
    while i < la && i < lb fuel 1099511627776 {
        let x = load8(ka + i);
        let y = load8(kb + i);
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
        i = i + 1;
    }
    if la < lb {
        return 0;
    }
    if la > lb {
        return 2;
    }
    if a < b {
        return 0;
    }
    if a > b {
        return 2;
    }
    return 1;
}

fn mpt_same_key(a: u64, b: u64) -> u64 {
    let la = mpt_kl(a);
    let lb = mpt_kl(b);
    if la != lb {
        return 0;
    }
    let ka = mpt_kp(a, la);
    let kb = mpt_kp(b, lb);
    let i = 0;
    while i < la && i < lb fuel 1099511627776 {
        if load8(ka + i) != load8(kb + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// One merge pass of mpt_sort: the r runs of src[0..n), run k ending at
// b[k], merged pairwise into dst, their ends written back to b[0..). The
// run ends ascend to n (mpt_sort found them), so the index guards never
// stop a pass.
@span(src, n * 8, dst, n * 8, b, n * 8) fn mpt_pass(src: u64, dst: u64, n: u64, b: u64, r: u64) -> u64 {
    let k = 0;
    let lo = 0;
    while k < r && k < n fuel 1099511627776 {
        let mid = load64(b + 8 * k);
        let hi = mid;
        let k1 = k + 1;
        if k1 < r && k1 < n {
            hi = load64(b + 8 * k1);
        }
        if hi > n || mid > hi || lo > mid {
            exit(73);
        }
        let i2 = lo;
        let j = mid;
        let o = lo;
        while o < hi && o < n fuel 1099511627776 {
            let take_i = 0;
            if i2 < mid && i2 < n {
                if j >= hi || j >= n {
                    take_i = 1;
                } else if mpt_cmp(load64(src + 8 * i2), load64(src + 8 * j)) <= 1 {
                    take_i = 1;
                }
            }
            if take_i == 1 {
                if i2 >= n {
                    exit(73);
                }
                store64(dst + 8 * o, load64(src + 8 * i2));
                i2 = i2 + 1;
            } else {
                if j >= n {
                    exit(73);
                }
                store64(dst + 8 * o, load64(src + 8 * j));
                j = j + 1;
            }
            o = o + 1;
        }
        let kh = k / 2;
        if kh >= n {
            exit(73);
        }
        store64(b + 8 * kh, hi);
        lo = hi;
        k = k + 2;
    }
    return 0;
}

// Stable merge sort of the u64 array a[0..n) with tmp space t: the
// ascending runs already in a are found first and merged pairwise, pass by
// pass, so sorted input costs one comparison an entry (a block's receipts
// and transactions: keys rlp(1), rlp(2), ... are in order, only rlp(0) is
// not). Run ends go in scratch (mpt_allocw, freed on return).
@span(a, n * 8, t, n * 8) fn mpt_sort(a: u64, t: u64, n: u64) -> u64 {
    if n < 2 {
        return 0;
    }
    let save = mpt_sp;
    let b = mpt_allocw(n);
    let r = 0;
    let prev = load64(a);
    let i = 1;
    while i < n fuel 1099511627776 {
        let cur = load64(a + 8 * i);
        if mpt_cmp(prev, cur) > 1 {
            // r counts the run ends below i, so r < n
            if r >= n {
                exit(73);
            }
            store64(b + 8 * r, i);
            r = r + 1;
        }
        prev = cur;
        i = i + 1;
    }
    if r >= n {
        exit(73);
    }
    store64(b + 8 * r, n);
    r = r + 1;
    // pass by pass from a into t and back; flip: the sorted words are in t
    let flip = 0;
    // r <= MPT_CAP halves each pass: 22 passes at most
    let pass = 0;
    while r > 1 && pass < 64 fuel 64 {
        if flip == 0 {
            mpt_pass(a, t, n, b, r);
            flip = 1;
        } else {
            mpt_pass(t, a, n, b, r);
            flip = 0;
        }
        r = (r + 1) / 2;
        pass = pass + 1;
    }
    if flip == 1 {
        i = 0;
        while i < n fuel 1099511627776 {
            store64(a + 8 * i, load64(t + 8 * i));
            i = i + 1;
        }
    }
    mpt_sp = save;
    return 0;
}

// Sorted entry i (after dedupe) and its key nibbles.
fn mpt_e(i: u64) -> u64 {
    let k = mpt_sk;
    if i >= k || i >= MPT_CAP || k > MPT_CAP || mpt_scr == 0 {
        exit(73);
    }
    let s = mpt_slw(mpt_scr, MPT_SCRATCH, wsub(mpt_srt, mpt_scr), k);
    return load64(s + 8 * i);
}

fn mpt_kn(e: u64) -> u64 {
    return 2 * mpt_kl(e);
}

// Nibble i of the key k[0..n), high nibble first.
@span(k, n) fn mpt_nb(k: u64, n: u64, i: u64) -> u64 {
    let q = i / 2;
    if q >= n {
        exit(73);
    }
    let b = load8(k + q);
    if i % 2 == 0 {
        return b >> 4;
    }
    return b & 15;
}

fn mpt_nib(e: u64, i: u64) -> u64 {
    let n = mpt_kl(e);
    return mpt_nb(mpt_kp(e, n), n, i);
}

// One byte at buf[off] of the span buf[0..cap) (halts past it).
@span(buf, cap) fn mpt_put8(buf: u64, cap: u64, off: u64, v: u64) -> u64 {
    if off >= cap {
        exit(73);
    }
    store8(buf + off, v & 255);
    return 1;
}

// RLP string of the hex-prefix encoding of e's nibbles [s, t), at
// buf[off..] of the span buf[0..cap).
@span(buf, cap) fn mpt_hp(buf: u64, cap: u64, off: Off, e: u64, s: u64, t: u64, leaf: u64) -> u64 {
    // t is at most a key's nibbles (mpt_kl keeps keys within MPT_DATA)
    if s > t || t > 2 * MPT_DATA {
        exit(73);
    }
    let save = mpt_sp;
    let n = t - s;
    let hn = n / 2 + 1;
    let hp = mpt_alloc(hn);
    let kl = mpt_kl(e);
    let k = mpt_kp(e, kl);
    let flag = 0;
    if leaf == 1 {
        flag = 2;
    }
    let i = s;
    let o = 1;
    if n % 2 == 1 {
        mpt_put8(hp, hn, 0, ((flag + 1) << 4) | mpt_nb(k, kl, s));
        i = s + 1;
    } else {
        mpt_put8(hp, hn, 0, flag << 4);
    }
    // o stays below hn: (t - i) / 2 more bytes after o
    while i < t && o < hn && o < MPT_DATA fuel MPT_DATA {
        store8(hp + o, (mpt_nb(k, kl, i) << 4) | mpt_nb(k, kl, i + 1));
        o = o + 1;
        i = i + 2;
    }
    if o > hn {
        exit(73);
    }
    let w = rlp_put_bytes_s(buf, cap, off, hp, o);
    mpt_sp = save;
    return w;
}

// Reference to a child node encoded at c (cl bytes): itself under 32 bytes,
// else the RLP string of its keccak.
@span(out, 33, c, cl) fn mpt_ref(out: u64, c: u64, cl: u64) -> u64 {
    if cl < 32 {
        rlp_copy_from(out, 33, 0, c, cl, 0, cl);
        return cl;
    }
    store8(out, 0xa0);
    st_keccak256(c, cl, out + 1);
    return 33;
}

// Wrap payload p[0..pl) as an RLP list at buf[off..] of the span
// buf[0..cap).
@span(buf, cap, p, pl) fn mpt_wrap_s(buf: u64, cap: u64, off: u64, p: u64, pl: u64) -> u64 {
    if off > cap {
        exit(73);
    }
    let h = rlp_put_hdr_s(buf, cap, off, 0xc0, pl);
    rlp_copy_from(buf, cap, off + h, p, pl, 0, pl);
    return h + pl;
}

// mpt_leaves' reference and depth of sorted entry i.
@span(return, 40) fn mpt_lcr(i: u64) -> u64 {
    let k = mpt_lk;
    if i >= k || k > MPT_CAP || mpt_scr == 0 {
        exit(73);
    }
    return mpt_sl(mpt_scr, MPT_SCRATCH, wadd(wsub(mpt_lc, mpt_scr), 40 * i), 40);
}

fn mpt_ldv(i: u64) -> u64 {
    let k = mpt_lk;
    if i >= k || i >= MPT_CAP || k > MPT_CAP || mpt_scr == 0 {
        exit(73);
    }
    let s = mpt_slw(mpt_scr, MPT_SCRATCH, wsub(mpt_ld, mpt_scr), k);
    return load64(s + 8 * i);
}

// mpt_build's leaf for sorted entry e below d nibbles: its path and the
// value's header at pay, then the list header, those and the value written
// once at out.
@span(out, cap) fn mpt_leaf(e: u64, d: u64, out: u64, cap: u64, nm: u64) -> u64 {
    if nm > MPT_SCRATCH {
        exit(73);
    }
    let save = mpt_sp;
    let pay = mpt_alloc(nm);
    let vl = mpt_vl(e);
    let v = mpt_vp(e, vl);
    let hw = mpt_hp(pay, nm, 0, e, d, mpt_kn(e), 1);
    if hw > nm {
        exit(73);
    }
    let vh = 0;
    if vl == 0 || vl >= 2 {
        vh = rlp_put_hdr_s(pay, nm, hw, 0x80, vl);
    } else if load8(v) >= 0x80 {
        vh = rlp_put_hdr_s(pay, nm, hw, 0x80, vl);
    }
    let pl = hw + vh;
    if pl > nm {
        exit(73);
    }
    let h = rlp_put_hdr_s(out, cap, 0, 0xc0, pl + vl);
    rlp_copy_from(out, cap, h, pay, nm, 0, pl);
    rlp_copy_from(out, cap, h + pl, v, vl, 0, vl);
    mpt_sp = save;
    return h + pl + vl;
}

// The node for sorted entries [lo, hi), which share their first d nibbles,
// encoded at out[0..cap); returns its length. r bounds the recursion (a
// level per nibble): MPT_REC covers keys of MPT_KEY_MAX bytes.
@rec(MPT_REC) @span(out, cap) fn mpt_build(r: u64, lo: u64, hi: u64, d: u64, out: u64, cap: u64) -> u64 {
    if r == 0 {
        exit(75);
    }
    if lo >= hi || hi > MPT_CAP || d > 2 * MPT_DATA {
        exit(73);
    }
    let nm = mpt_node_max;
    if nm > MPT_SCRATCH {
        exit(73);
    }
    let first = mpt_e(lo);
    if hi - lo == 1 {
        return mpt_leaf(first, d, out, cap, nm);
    }
    let save = mpt_sp;
    let pay = mpt_alloc(nm);
    let last = mpt_e(hi - 1);
    let kf = mpt_kn(first);
    let kl = mpt_kn(last);
    let fl = mpt_kl(first);
    let fk = mpt_kp(first, fl);
    let ll = mpt_kl(last);
    let lk = mpt_kp(last, ll);
    let c = d;
    while c < kf && c < kl fuel 1099511627776 {
        if mpt_nb(fk, fl, c) != mpt_nb(lk, ll, c) {
            break;
        }
        c = c + 1;
    }
    if c > d {
        // an extension: its path, then the child's reference
        let echild = mpt_alloc(nm);
        let ecl = mpt_build(r - 1, lo, hi, c, echild, nm);
        if ecl > nm {
            exit(73);
        }
        let epo = mpt_hp(pay, nm, 0, first, d, c, 0);
        if epo > nm || nm - epo < 33 {
            exit(73);
        }
        let epl = epo + mpt_ref(pay + epo, mpt_sl(echild, nm, 0, ecl), ecl);
        let ew = mpt_wrap_s(out, cap, 0, mpt_sl(pay, nm, 0, epl), epl);
        mpt_sp = save;
        return ew;
    }
    // branch at depth d
    let value = 0;
    let has_value = 0;
    let i = lo;
    if kf == d {
        value = first;
        has_value = 1;
        i = lo + 1;
    }
    // the children built here are hashed together (keccak256_many) once
    // all are encoded, each into its own buffer
    let qs = mpt_allocw(16);
    let ql = mpt_allocw(16);
    let qd = mpt_allocw(16);
    let nq = 0;
    // the first queued child: its offset in the scratch, length and
    // reference's offset in pay (hashed alone when it is the only one)
    let q0 = 0;
    let q0l = 0;
    let q0d = 0;
    let po = 0;
    let nb = 0;
    while nb < 16 fuel 16 {
        let j = i;
        while j < hi fuel 1099511627776 {
            if mpt_nib(mpt_e(j), d) != nb {
                break;
            }
            j = j + 1;
        }
        if po > nm || nm - po < 33 {
            exit(73);
        }
        if j == i {
            mpt_put8(pay, nm, po, 0x80);
            po = po + 1;
        } else if j > i && j - i == 1 && mpt_lc != 0 && mpt_ldv(i) == d + 1 {
            // its reference from mpt_leaves
            let rr = mpt_lcr(i);
            let rn = load8(rr);
            rlp_copy_from(pay, nm, po, rr, 40, 1, rn);
            po = po + rn;
        } else {
            let child = mpt_alloc(nm);
            let cl = mpt_build(r - 1, i, j, d + 1, child, nm);
            if cl > nm {
                exit(73);
            }
            // keep the child's bytes until they are hashed: mpt_alloc
            // checks mpt_sp before it hands out more
            mpt_sp = wadd(child, (cl + 7) / 8 * 8);
            if cl < 32 {
                rlp_copy_from(pay, nm, po, child, nm, 0, cl);
                po = po + cl;
            } else {
                if nq >= 16 {
                    exit(73);
                }
                mpt_put8(pay, nm, po, 0xa0);
                if nq == 0 {
                    q0 = wsub(child, mpt_scr);
                    q0l = cl;
                    q0d = po + 1;
                }
                store64(qs + 8 * nq, child);
                store64(ql + 8 * nq, cl);
                store64(qd + 8 * nq, pay + (po + 1));
                nq = nq + 1;
                po = po + 33;
            }
        }
        i = j;
        nb = nb + 1;
    }
    if nq == 1 {
        if mpt_scr == 0 {
            exit(73);
        }
        let h0l = q0l;
        let h0 = mpt_sl(mpt_scr, MPT_SCRATCH, q0, h0l);
        let h0d = mpt_sl(pay, nm, q0d, 32);
        st_keccak256(h0, h0l, h0d);
    } else if nq > 1 {
        keccak256_many(nq, qs, ql, qd);
    }
    if i != hi {
        exit(73);
    }
    if po > nm {
        exit(73);
    }
    if has_value == 1 {
        let hvl = mpt_vl(value);
        let hv = mpt_vp(value, hvl);
        po = po + rlp_put_bytes_s(pay, nm, po, hv, hvl);
    } else {
        mpt_put8(pay, nm, po, 0x80);
        po = po + 1;
    }
    if po > nm {
        exit(73);
    }
    let bpl = po;
    let w = mpt_wrap_s(out, cap, 0, mpt_sl(pay, nm, 0, bpl), bpl);
    mpt_sp = save;
    return w;
}

// The nibbles sorted entries i and j have in common.
fn mpt_lcp(i: u64, j: u64) -> u64 {
    let a = mpt_e(i);
    let b = mpt_e(j);
    let la = mpt_kl(a);
    let lb = mpt_kl(b);
    let ka = mpt_kp(a, la);
    let kb = mpt_kp(b, lb);
    let c = 0;
    while c < la && c < lb fuel 1099511627776 {
        let x = load8(ka + c);
        let y = load8(kb + c);
        if x != y {
            if (x >> 4) == (y >> 4) {
                return 2 * c + 1;
            }
            return 2 * c;
        }
        c = c + 1;
    }
    return 2 * c;
}

// mpt_root of k >= MPT_LEAVES_MIN sorted entries: every leaf (an entry
// whose key is no prefix of a neighbour's, one below its branch at the
// longest prefix it shares with a neighbour) is encoded as mpt_build would
// and the long ones hashed together (keccak256_many: 8 at a time on
// AVX-512), so mpt_build copies their references. Sets mpt_lc / mpt_ld in
// scratch the caller frees; leaves them 0 without room.
const MPT_LEAVES_MIN = 64;
fn mpt_leaves(k: u64) -> u64 {
    mpt_lc = 0;
    if k > MPT_CAP || mpt_scr == 0 {
        return 0;
    }
    let nm = mpt_node_max;
    if nm > MPT_SCRATCH {
        return 0;
    }
    let need = 64 * k + 64;
    let i = 0;
    while i < k fuel 1099511627776 {
        let e = mpt_e(i);
        need = need + mpt_vl(e) + mpt_kl(e) + 48;
        // past the scratch already: no room (as the check below finds)
        if need > MPT_SCRATCH {
            return 0;
        }
        i = i + 1;
    }
    let used = wsub(mpt_sp, mpt_scr);
    if used > MPT_SCRATCH || need + 2 * nm + 65536 > MPT_SCRATCH - used {
        return 0;
    }
    let ld = mpt_allocw(k);
    let lcn = 40 * k;
    let lc = mpt_alloc(lcn);
    let src = mpt_allocw(k);
    let len = mpt_allocw(k);
    let dst = mpt_allocw(k);
    let q = 0;
    let prev = 0;
    i = 0;
    while i < k fuel 1099511627776 {
        let e = mpt_e(i);
        let next = 0;
        if i + 1 < k {
            next = mpt_lcp(i, i + 1);
        }
        let c = prev;
        if next > c {
            c = next;
        }
        prev = next;
        store64(ld + 8 * i, 0);
        if c < mpt_kn(e) {
            let d = c + 1;
            let ecap = mpt_vl(e) + mpt_kl(e) + 48;
            let enc = mpt_alloc(ecap);
            let w = mpt_build(MPT_REC, i, i + 1, d, enc, ecap);
            let r = mpt_sl(lc, lcn, 40 * i, 40);
            if w < 32 {
                mpt_put8(r, 40, 0, w);
                rlp_copy_from(r, 40, 1, enc, ecap, 0, w);
            } else {
                if q >= k {
                    exit(73);
                }
                mpt_put8(r, 40, 0, 33);
                mpt_put8(r, 40, 1, 0xa0);
                store64(src + 8 * q, enc);
                store64(len + 8 * q, w);
                store64(dst + 8 * q, r + 2);
                q = q + 1;
            }
            store64(ld + 8 * i, d);
        }
        i = i + 1;
    }
    if q > 0 {
        keccak256_many(q, src, len, dst);
    }
    mpt_ld = ld;
    mpt_lc = lc;
    mpt_lk = k;
    return 0;
}

// Root of the entries [m, mpt_n) into out[0..32).
@span(out, 32) fn mpt_root(m: u64, out: u64) -> u64 {
    let save = mpt_sp;
    let mn = mpt_n;
    if mn > MPT_CAP || m > mn {
        exit(73);
    }
    let n = mn - m;
    let idx = mpt_allocw(n);
    let tmp = mpt_allocw(n);
    let i = 0;
    while i < n fuel 1099511627776 {
        store64(idx + 8 * i, m + i);
        i = i + 1;
    }
    mpt_sort(idx, tmp, n);
    // keep the last op per key, then drop deletes
    let k = 0;
    let vmax = 0;
    let kmax = 0;
    i = 0;
    while i < n fuel 1099511627776 {
        let e = load64(idx + 8 * i);
        let is_last = 1;
        let i1 = i + 1;
        if i1 < n {
            if mpt_same_key(e, load64(idx + 8 * i1)) == 1 {
                is_last = 0;
            }
        }
        let vl = mpt_vl(e);
        if is_last == 1 && vl > 0 {
            // k counts the entries kept below i, so k < n
            if k >= n {
                exit(73);
            }
            store64(tmp + 8 * k, e);
            k = k + 1;
            if vl > vmax {
                vmax = vl;
            }
            let kl = mpt_kl(e);
            if kl > kmax {
                kmax = kl;
            }
        }
        i = i + 1;
    }
    let saved_srt = mpt_srt;
    let saved_sk = mpt_sk;
    let saved_max = mpt_node_max;
    mpt_srt = tmp;
    mpt_sk = k;
    if k == 0 {
        if mpt_eroot == 0 {
            exit(73);
        }
        rlp_copy_from(out, 32, 0, mpt_eroot, 32, 0, 32);
        mpt_srt = saved_srt;
        mpt_sk = saved_sk;
        mpt_sp = save;
        return 0;
    }
    if vmax > MPT_DATA || kmax > MPT_DATA {
        exit(73);
    }
    let nm = 640 + vmax + kmax + 64;
    mpt_node_max = nm;
    let saved_lc = mpt_lc;
    let saved_ld = mpt_ld;
    let saved_lk = mpt_lk;
    mpt_lc = 0;
    if k >= MPT_LEAVES_MIN {
        mpt_leaves(k);
    }
    let node = mpt_alloc(nm);
    let nl = mpt_build(MPT_REC, 0, k, 0, node, nm);
    if nl > nm {
        exit(73);
    }
    st_keccak256(node, nl, out);
    mpt_lc = saved_lc;
    mpt_ld = saved_ld;
    mpt_lk = saved_lk;
    mpt_srt = saved_srt;
    mpt_sk = saved_sk;
    mpt_node_max = saved_max;
    mpt_sp = save;
    return 0;
}

unitless mpt_eroot "the address of the empty trie's root, which serves as a state, storage, transactions or receipts root alike";
unitless mpt_sl.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless mpt_slw.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless mpt_put8.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless mpt_wrap_s.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
