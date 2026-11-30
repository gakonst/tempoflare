// xe's write set fed to r3 (src-tl/xe/xe_r3.tl, store/r3.tl's WSR records)
// against r3 fed the same writes record by record and against a model's
// root from scratch (store/mpt_mem.tl), every block.
//
//   xe_r3 SEED BLOCKS R FLUSH LAG MODE [CANARY [OPS]]
//
// Random blocks over 40 addresses and 256 raw slots (64 of them ground so
// their hashed slots share the first three nibbles: deep branches under one
// nibble): slot writes (new values, zero deletes,
// same-value writes), new accounts with their first slots, account changes
// (nonce, balance, cc), deleted accounts, some re-created in the same block
// with new storage. Each key's final value of the block goes into xe's
// write set once (src-tl/xe/xe_st.tl): the owner's DEL entries, then its
// account groups (ABAL, ANONCE, ACH, ACC: always with ACC, see xe_r3.tl's
// cc note), then slot entries, some put by the owner and posted while the
// block runs (xr3_part: phase A), the rest from three forked shards' xq
// rings (xw_take), posted at the close (xr3_block). Kids are freed at
// random and reclaimed once their block is rooted, each block's range
// released then, after xr3_done says every worker read past it. Each
// worker's count of entries skipped by kind (r3_wstat 16) must equal the
// account entries put in.
//
// MODE 0 posts the write set (r3_ws_attach before r3_start, WSR records);
// MODE 1 posts the same writes as r3_delacct, r3_acct and r3_slot records
// with keys this test hashes itself, never reading the write set. R
// workers (0: inline), hash-ahead every FLUSH writes (0: at the close), LAG
// 1 reads root N after block N + 1 is posted. Every root must equal the
// model's. Prints one line, the same for every R, FLUSH, LAG and MODE of a
// seed (src-tl/tests/xe_r3.run compares them with one file): the blocks,
// the writes, the roots that matched and a hash of every root. CANARY 15
// (r3_config: a worker drops its last entry of each WSR) must fail. In
// MODE 0 every slot entry carries its trie nibble in word 0
// (XS_W_NIB_SHIFT, nibble + 1), put there by the emitter (xw_put, the
// shards' xw_se_set) from the sealed key table: checked here before each
// post (xr_carry, fail 13), and no entry left uncarried. CANARY 40 (this
// test's, not r3's): block 3's first entry of the half picked by a hash
// of its index gets a wrong nibble, which r3 must stop with R3_E_WS.

const XR_NA = 40;
const XR_NS = 256;
const XR_NK = 10240;      // XR_NA * XR_NS
const XR_KCAP = 131072;   // kids: every key (10240 slots, 40 accounts) with room
const XR_WCAP = 65536;
const XR_SLCAP = 4096;
const XR_LMAX = 8192;     // a block's slot entries at most

var xr_rng: [u8; 8];
var xr_addr: [u8; 800];   // XR_NA x 20
var xr_slot: [u8; 8192];  // XR_NS x 32
var xr_ha: [u8; 1280];    // keccak(addr), XR_NA x 32
var xr_hs: [u8; 8192];    // keccak(slot), XR_NS x 32
var xr_z: [u8; 32];
var xr_v: [u8; 32];
var xr_t: [u8; 32];

// the model
var xr_ae: [u64; 40];     // exists
var xr_an: [u64; 40];     // nonce
var xr_ab: [u8; 1280];    // balance
var xr_ac: [u8; 1280];    // code hash
var xr_acc: [u8; 1280];   // cc (zero: none)
var xr_sv: [u8; 327680];  // slot values, XR_NK x 32 (zero: absent)

// this block's plan (stamps: the block that last touched a key)
var xr_st: [u64; 10240];  // slot key touched
var xr_ga: [u64; 40];     // account group this block
var xr_da: [u64; 40];     // account deleted this block
var xr_dl: [u64; 40];     // the block's DELs, in order
@capacity(XR_NA, drop) var xr_nd: u64;
var xr_gl: [u64; 40];     // its groups, in order
@capacity(XR_NA, drop) var xr_ng: u64;
var xr_wl: [u64; 8192];   // its slot writes (key a * XR_NS + s), in order
@capacity(XR_LMAX, drop) var xr_nw: u64;
var xr_wk: [u64; 8192];   // their kids (MODE 0)
var xr_bad: u64;
var xr_ok: u64;
var xr_writes: u64;
var xr_mode: u64;
var xr_end: [u64; 64];    // block n's range end, by n % 64
var xr_nonslot: u64;      // account entries put in the write set (every worker skips them)
var xr_exp: [u8; 2048];   // the model's root of block n, by n % 64
var xr_badnib: u64;       // CANARY 40: 1 until the wrong nibble went in

fn xr_fail(what: u64, a: u64, b: u64) -> u64 {
    if xr_bad < 10 {
        mv_put('M'); mv_put(' ');
        mv_num(what); mv_put(' ');
        mv_num(a); mv_put(' ');
        mv_num(b); mv_put(10);
    }
    xr_bad = wadd(xr_bad, 1);
    return 0;
}

@pre(n > 0) fn xr_below(n: u64) -> u64 {
    return kvr_below(bufaddr(xr_rng), n);
}

@span(return, 20) fn xr_ap(a: u64) -> u64 { return bufaddr(xr_addr) + 20 * (a % XR_NA); }
@span(return, 32) fn xr_sp(s: u64) -> u64 { return bufaddr(xr_slot) + 32 * (s % XR_NS); }
@span(return, 32) fn xr_hap(a: u64) -> u64 { return bufaddr(xr_ha) + 32 * (a % XR_NA); }
@span(return, 32) fn xr_hsp(s: u64) -> u64 { return bufaddr(xr_hs) + 32 * (s % XR_NS); }
@span(return, 32) fn xr_bal(a: u64) -> u64 { return bufaddr(xr_ab) + 32 * (a % XR_NA); }
@span(return, 32) fn xr_code(a: u64) -> u64 { return bufaddr(xr_ac) + 32 * (a % XR_NA); }
@span(return, 32) fn xr_cc(a: u64) -> u64 { return bufaddr(xr_acc) + 32 * (a % XR_NA); }
@span(return, 32) fn xr_svp(k: u64) -> u64 { return bufaddr(xr_sv) + 32 * (k % XR_NK); }
@span(return, 32) fn xr_expp(n: u64) -> u64 { return bufaddr(xr_exp) + 32 * (n % 64); }

@span(d, 32, s, 32) fn xr_cp(d: u64, s: u64) -> u64 { return xs_cp32(d, s); }

@span(p, 32) fn xr_isz(p: u64) -> u64 {
    if load64(p) == 0 && load64(p + 8) == 0 && load64(p + 16) == 0 && load64(p + 24) == 0 {
        return 1;
    }
    return 0;
}

@span(a, 32, b, 32) fn xr_eq(a: u64, b: u64) -> u64 {
    if load64(a) == load64(b) && load64(a + 8) == load64(b + 8) && load64(a + 16) == load64(b + 16) && load64(a + 24) == load64(b + 24) {
        return 1;
    }
    return 0;
}

// 32 random bytes.
@span(p, 32) fn xr_rand(p: u64) -> u64 {
    store64(p, kvr_next(bufaddr(xr_rng)));
    store64(p + 8, kvr_next(bufaddr(xr_rng)));
    store64(p + 16, kvr_next(bufaddr(xr_rng)));
    store64(p + 24, kvr_next(bufaddr(xr_rng)));
    return 0;
}

// A random nonzero value of 1..32 bytes (big-endian).
@span(p, 32) fn xr_rval(p: u64) -> u64 {
    xr_rand(p);
    let lz = xr_below(32);
    let i = 0;
    while i < lz && i < 32 fuel 32 {
        store8(p + i, 0);
        i = i + 1;
    }
    store8(p + 31, load8(p + 31) | 1);
    return 0;
}

// The word holding v in its low 8 bytes (big-endian).
@span(p, 32) fn xr_word(p: u64, v: u64) -> u64 {
    xs_zero32(p);
    store64(p + 24, bswap(v));
    return 0;
}

@trusted("raw syscall: fork; 0 in the child, the child's pid in the parent") fn xr_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}

var xr_wst: [u8; 8];
// The exit status of child pid (wait4), 255 when it was signalled.
@trusted("raw syscall: wait4 into the 8-byte xr_wst") fn xr_wait(pid: u64) -> u64 {
    syscall6(61, pid, bufaddr(xr_wst), 0, 0, 0, 0);
    let s = load64(bufaddr(xr_wst)) & 4294967295;
    if s & 127 != 0 {
        return 255;
    }
    return (s >> 8) & 255;
}

// ---- the model's root (mpt_mem from scratch) ----

var xr_nib: [u8; 64];
var xr_tmp: [u8; 4096];
var xr_sr: [u8; 32];
var xr_eroot: [u8; 32];

@span(k, 32) fn xr_nibs(k: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let c = load8(k + i);
        xr_nib[2 * i] = c >> 4;
        xr_nib[2 * i + 1] = c & 15;
        i = i + 1;
    }
    return 0;
}

// Account a's storage root into xr_sr.
var xr_srs: [u8; 1280];   // the storage roots, XR_NA x 32
@span(return, 32) fn xr_srp(a: u64) -> u64 { return bufaddr(xr_srs) + 32 * (a % XR_NA); }
fn xr_sroot(a: u64) -> u64 {
    mm_reset();
    let n = 0;
    let s = 0;
    while s < XR_NS fuel 256 {
        let k = (a % XR_NA) * XR_NS + s;
        if xr_isz(xr_svp(k)) == 0 {
            let w = rlp_put_uint_be_s(bufaddr(xr_tmp), 4096, 0, xr_svp(k), 32);
            xr_nibs(xr_hsp(s));
            if w > 64 {
                return pf_halt(73);
            }
            mm_put(bufaddr(xr_nib), 64, mpt_sl(bufaddr(xr_tmp), 4096, 0, w), w);
            n = wadd(n, 1);
        }
        s = s + 1;
    }
    if n == 0 {
        return xr_cp(bufaddr(xr_sr), bufaddr(xr_eroot));
    }
    return mm_root(bufaddr(xr_sr));
}

// Account a's leaf (storage root at xr_sr) at xr_tmp[0 ..]: its length.
fn xr_leaf(a: u64) -> u64 {
    let pay = 1024;
    let o = rlp_put_u64_s(bufaddr(xr_tmp), 4096, pay, xr_an[a % XR_NA]);
    if o > 16 {
        return pf_halt(74);
    }
    o = o + rlp_put_uint_be_s(bufaddr(xr_tmp), 4096, pay + o, xr_bal(a), 32);
    if o > 64 {
        return pf_halt(74);
    }
    pf_w8(bufaddr(xr_tmp), 4096, pay + o, 0xa0);
    rlp_copy_from(bufaddr(xr_tmp), 4096, pay + o + 1, xr_srp(a), 32, 0, 32);
    o = o + 33;
    pf_w8(bufaddr(xr_tmp), 4096, pay + o, 0xa0);
    rlp_copy_from(bufaddr(xr_tmp), 4096, pay + o + 1, xr_code(a), 32, 0, 32);
    o = o + 33;
    if xr_isz(xr_cc(a)) == 0 {
        pf_w8(bufaddr(xr_tmp), 4096, pay + o, 0xa1);
        pf_w8(bufaddr(xr_tmp), 4096, pay + o + 1, 0);
        rlp_copy_from(bufaddr(xr_tmp), 4096, pay + o + 2, xr_cc(a), 32, 0, 32);
        o = o + 34;
    }
    // the list header (the payload is under 256 bytes), then the payload
    let h = 1;
    if o < 56 {
        pf_w8(bufaddr(xr_tmp), 4096, 0, 0xc0 + o);
    } else {
        pf_w8(bufaddr(xr_tmp), 4096, 0, 0xf8);
        pf_w8(bufaddr(xr_tmp), 4096, 1, o);
        h = 2;
    }
    rlp_copy_from(bufaddr(xr_tmp), 4096, h, bufaddr(xr_tmp), 4096, pay, o);
    return h + o;
}

// The model's state root into out: every storage root first (each resets
// mpt_mem), then the account trie.
@span(out, 32) fn xr_root(out: u64) -> u64 {
    let a = 0;
    while a < XR_NA fuel 40 {
        if xr_ae[a] == 1 {
            xr_sroot(a);
            xr_cp(xr_srp(a), bufaddr(xr_sr));
        }
        a = a + 1;
    }
    mm_reset();
    let n = 0;
    a = 0;
    while a < XR_NA fuel 40 {
        if xr_ae[a] == 1 {
            let w = xr_leaf(a);
            if w > 4096 {
                return pf_halt(73);
            }
            xr_nibs(xr_hap(a));
            mm_put(bufaddr(xr_nib), 64, mpt_sl(bufaddr(xr_tmp), 4096, 0, w), w);
            n = wadd(n, 1);
        }
        a = a + 1;
    }
    if n == 0 {
        return xr_cp(out, bufaddr(xr_eroot));
    }
    return mm_root(out);
}

// ---- a block: the plan, in the model ----

// Slot write of key k (account a = k / XR_NS, live): a new value, a delete
// or the same value, once per block.
fn xr_slot_write(n: u64, k: u64) -> u64 {
    let k2 = k % XR_NK;
    if xr_st[k2] == n || xr_nw >= XR_LMAX {
        return 0;
    }
    let x = xr_below(8);
    if x == 0 {
        xs_zero32(xr_svp(k2));
    } else if x != 1 {
        xr_rval(xr_svp(k2));
    }
    xr_st[k2] = n;
    xr_wl[xr_nw % XR_LMAX] = k2;
    xr_nw = xr_nw + 1;
    return 0;
}

// Account a's fields made anew (a new or re-created account).
fn xr_fresh(a: u64) -> u64 {
    let a2 = a % XR_NA;
    xr_ae[a2] = 1;
    xr_an[a2] = xr_below(1000);
    xr_rval(xr_bal(a2));
    xr_rand(xr_code(a2));
    xs_zero32(xr_cc(a2));
    if xr_below(4) == 0 {
        xr_rand(xr_cc(a2));
    }
    return 0;
}

@total fn xr_group(n: u64, a: u64) -> u64 {
    let a2 = a % XR_NA;
    if xr_ga[a2] != n && xr_ng < XR_NA {
        xr_ga[a2] = n;
        xr_gl[xr_ng % XR_NA] = a2;
        xr_ng = xr_ng + 1;
    }
    return 0;
}

// The account's storage is gone (the model).
@total fn xr_wipe(a: u64) -> u64 {
    let s = 0;
    while s < XR_NS fuel 256 {
        xs_zero32(xr_svp((a % XR_NA) * XR_NS + s));
        s = s + 1;
    }
    return 0;
}

// 1 when account a has nothing in this block yet (no group, DEL or slot).
fn xr_untouched(n: u64, a: u64) -> u64 {
    let a2 = a % XR_NA;
    if xr_ga[a2] == n || xr_da[a2] == n {
        return 0;
    }
    let s = 0;
    while s < XR_NS fuel 256 {
        if xr_st[a2 * XR_NS + s] == n {
            return 0;
        }
        s = s + 1;
    }
    return 1;
}

fn xr_op(n: u64) -> u64 {
    let r = xr_below(100);
    let a = xr_below(XR_NA) % XR_NA;
    if r < 55 {
        if xr_ae[a] == 1 {
            xr_slot_write(n, wadd(wmul(a, XR_NS), xr_below(XR_NS)));
        }
        return 0;
    }
    if r < 68 {
        // a new account and its first slots (a deleted one comes back
        // only through the re-creation below)
        if xr_ae[a] == 0 && xr_da[a] != n {
            xr_fresh(a);
            xr_group(n, a);
            let m = xr_below(4);
            let j = 0;
            while j < m && j < 4 fuel 4 {
                xr_slot_write(n, wadd(wmul(a, XR_NS), xr_below(XR_NS)));
                j = j + 1;
            }
        }
        return 0;
    }
    if r < 88 {
        if xr_ae[a] == 1 && xr_ga[a] != n {
            xr_an[a] = wadd(xr_an[a], 1);
            if xr_below(2) == 0 {
                xr_rval(xr_bal(a));
            }
            if xr_below(4) == 0 {
                xs_zero32(xr_cc(a));
                if xr_below(2) == 0 {
                    xr_rand(xr_cc(a));
                }
            }
            xr_group(n, a);
        }
        return 0;
    }
    // delete an account untouched in this block (its DEL goes first), and
    // half the time re-create it at once with new storage
    if xr_ae[a] == 1 && xr_untouched(n, a) == 1 && xr_nd < XR_NA {
        xr_da[a] = n;
        xr_dl[xr_nd % XR_NA] = a;
        xr_nd = xr_nd + 1;
        xr_wipe(a);
        xr_ae[a] = 0;
        if xr_below(2) == 0 {
            xr_fresh(a);
            xr_group(n, a);
            let m2 = wadd(1, xr_below(3));
            let j2 = 0;
            while j2 < m2 && j2 < 4 fuel 4 {
                xr_slot_write(n, wadd(wmul(a, XR_NS), xr_below(XR_NS)));
                j2 = j2 + 1;
            }
        }
    }
    return 0;
}

// ---- a block: emitted ----

// MODE 1: the same writes as r3's own records, keys hashed here.
fn xr_post_ref(p: R3Prod) -> u64 {
    let i = 0;
    while i < xr_nd && i < XR_NA fuel 40 {
        r3_delacct(p, xr_hap(xr_dl[i]));
        i = i + 1;
    }
    i = 0;
    while i < xr_ng && i < XR_NA fuel 40 {
        let a = xr_gl[i] % XR_NA;
        if xr_ae[a] == 1 {
            r3_acct(p, xr_hap(a), xr_an[a], xr_bal(a), xr_code(a), xr_cc(a));
        }
        i = i + 1;
    }
    i = 0;
    while i < xr_nw && i < XR_LMAX fuel 8192 {
        let k = xr_wl[i] % XR_NK;
        r3_slot(p, xr_hap(k / XR_NS), xr_hsp(k % XR_NS), xr_svp(k));
        i = i + 1;
    }
    return 0;
}

// The slot writes j >= q with j % 3 == s: shard s's.
fn xr_nshard(s: u64, q: u64) -> u64 {
    let m = 0;
    let j = q;
    while j < xr_nw && j < XR_LMAX fuel 8192 {
        if j % 3 == s {
            m = wadd(m, 1);
        }
        j = j + 1;
    }
    return m;
}

// Shard s, a forked child with its own role (2 + s): its slot writes
// published as one batch on its ring xr_q[s] (xe_ring.tl).
var xr_q: [u64; 3];
fn xr_shard(s: u64, q: u64) -> u64 {
    if s >= 3 {
        return 1;
    }
    let m = xr_nshard(s, q);
    xq_set_role(2 + s);
    let p = xq_prod(xr_q[s], 3);
    let f = xq_reserve(p, m);
    if f == 0 {
        return 1;
    }
    if xq_free_n(f) < m {
        xq_pub(p, f, 0);
        return 1;
    }
    let k = 0;
    let j = q;
    while j < xr_nw && j < XR_LMAX && k < m fuel 8192 {
        if j % 3 == s {
            xw_se_set(xq_slot(p, f, k, XS_SLE), xr_wk[j], XsKind.Slot, xr_svp(xr_wl[j]), bufaddr(xr_z));
            k = k + 1;
        }
        j = j + 1;
    }
    xq_pub(p, f, k);
    return 0;
}

// Slot entries [a, b) of block n: each carries its hashed slot's first
// nibble (+ 1, at XS_W_NIB_SHIFT) from its emitter (fail 13 otherwise);
// CANARY 40 replaces block 3's first one of the half a hash of the index
// picks with a wrong one.
fn xr_carry(n: u64, a: u64, b: u64) -> u64 {
    let i = a;
    let j = 0;
    while i != b && j < XR_WCAP fuel 65536 {
        j = j + 1;
        let e = xw_ent(i);
        let kk = load64(e);
        if ((kk >> 32) & 255) == XsKind.Slot {
            let nb = (load8(xk_hslot(kk & 4294967295)) >> 4) + 1;
            if (kk >> XS_W_NIB_SHIFT) != nb {
                xr_fail(13, n, i);
            }
            if xr_badnib == 1 && n == 3 && (wmul(i, 11400714819323198485) >> 63) == 1 {
                nb = nb % 16 + 1;
                xr_badnib = 0;
                store64(e, (kk & 1099511627775) | (nb << XS_W_NIB_SHIFT));
            }
        }
        i = wadd(i, 1);
    }
    return 0;
}

// MODE 0: block n's write set, posted as it fills (L's entries and a first
// part of the slots, then the shards' slices at the close).
fn xr_post_ws(p: R3Prod, n: u64) -> u64 {
    let o = xs_own(1);
    let i = 0;
    while i < xr_nw && i < XR_LMAX fuel 8192 {
        let k = xr_wl[i] % XR_NK;
        let kid = xk_intern(o, xr_ap(k / XR_NS), xr_sp(k % XR_NS), XsKind.Slot);
        if kid == 0 {
            return xr_fail(1, n, k);
        }
        xr_wk[i] = kid;
        i = i + 1;
    }
    let b = xw_begin(o, n);
    if b == 0 {
        xr_fail(2, n, 0);
        return 0;
    }
    let off = xw_off();
    i = 0;
    while i < xr_nd && i < XR_NA fuel 40 {
        let kd = xk_intern(o, xr_ap(xr_dl[i]), bufaddr(xr_z), XsKind.ABal);
        if kd == 0 || xw_put(b, kd, XsKind.Del, bufaddr(xr_z), bufaddr(xr_z)) != 0 {
            xr_fail(3, n, i);
        }
        i = i + 1;
    }
    let g0 = xw_head();
    i = 0;
    while i < xr_ng && i < XR_NA fuel 40 {
        let a = xr_gl[i] % XR_NA;
        let ka = xk_intern(o, xr_ap(a), bufaddr(xr_z), XsKind.ABal);
        if ka == 0 {
            xr_fail(4, n, i);
        } else if xr_ae[a] == 1 {
            xr_word(bufaddr(xr_v), xr_an[a]);
            if xw_put(b, ka, XsKind.ABal, xr_bal(a), bufaddr(xr_z)) != 0 || xw_put(b, ka, XsKind.ANonce, bufaddr(xr_v), bufaddr(xr_z)) != 0 || xw_put(b, ka, XsKind.ACh, xr_code(a), bufaddr(xr_z)) != 0 || xw_put(b, ka, XsKind.Acc, xr_cc(a), bufaddr(xr_z)) != 0 {
                xr_fail(5, n, i);
            }
        }
        i = i + 1;
    }
    // a group cut in two is refused (nothing posted)
    if xr_ng > 0 && xw_head() > g0 {
        if xr3_span(wadd(g0, 1), xw_head()) != 0 || xr3_span(g0, wadd(g0, 2)) != 0 || xr3_span(g0, xw_head()) != 4 {
            xr_fail(6, n, g0);
        }
    }
    xk_hseal(o);
    // phase A: the first third of the slots from L, posted at once
    let q = xr_nw / 3;
    i = 0;
    while i < q && i < XR_LMAX fuel 8192 {
        if xw_put(b, xr_wk[i], XsKind.Slot, xr_svp(xr_wl[i]), bufaddr(xr_z)) != 0 {
            xr_fail(7, n, i);
        }
        i = i + 1;
    }
    let pa = xw_head();
    xr_carry(n, off, pa);
    if xr3_part(p, off, pa) != 0 {
        xr_fail(8, n, off);
    }
    // the rest from three forked shards (one with nothing to publish
    // is not forked). A ring's producer keeps its position privately, so
    // each block's shard processes publish on rings of their own, made
    // here before their fork.
    let s = 0;
    while s < 3 fuel 3 {
        let m = xr_nshard(s, q);
        if m > 0 {
            xr_q[s] = xq_new(XR_SLCAP, XS_SLE, 2 + s, 1, 0);
            let pid = xr_fork();
            if pid == 0 {
                exit(xr_shard(s, q));
            }
            let st = xr_wait(pid);
            if st != 0 {
                xr_fail(9, n, st);
            }
            let c = xq_cons(xr_q[s], 4);
            if xw_take(b, c, m) != m {
                xr_fail(12, n, s);
            }
        }
        s = s + 1;
    }
    let cnt = xw_end(b);
    if cnt != wadd(wadd(xr_nd, xr_nw), wmul(4, xr_ng)) {
        // a deleted-and-not-re-created account has no group: count again
        let gl = 0;
        let j = 0;
        while j < xr_ng && j < XR_NA fuel 40 {
            if xr_ae[xr_gl[j] % XR_NA] == 1 {
                gl = wadd(gl, 4);
            }
            j = j + 1;
        }
        if cnt != wadd(wadd(xr_nd, xr_nw), gl) {
            xr_fail(10, n, cnt);
        }
    }
    xr_carry(n, pa, wadd(off, cnt));
    // r3's token again: the one from before the shards' forks is stale
    xr_nonslot = wadd(xr_nonslot, wsub(cnt, xr_nw));
    if xr3_block(r3_prod(4), off, cnt) != 0 {
        xr_fail(11, n, cnt);
    }
    xr_end[n % 64] = wadd(off, cnt);
    return 0;
}

// Some slot keys leave the hot tier in block n (their kids freed).
fn xr_frees(n: u64) -> u64 {
    let o = xs_own(2);
    let m = xr_below(40);
    let j = 0;
    while j < m && j < 40 fuel 40 {
        let k = xr_below(XR_NK);
        let kid = xk_find(o, xr_ap(k / XR_NS), xr_sp(k % XR_NS), XsKind.Slot);
        if kid != 0 && xk_freed(kid) == 0 {
            xk_free(o, kid, n);
        }
        j = j + 1;
    }
    return 0;
}

// Root of block rd (made): against the model's; in MODE 0 its range is
// done, released, and kids freed up to rd reclaimed.
var xr_got: [u8; 32];
var xr_chain: [u8; 64];
fn xr_check(rd: u64) -> u64 {
    let e = r3_root(rd, bufaddr(xr_got));
    if e != 0 {
        xr_fail(20, rd, e);
        return 1;
    }
    if xr_eq(bufaddr(xr_got), xr_expp(rd)) == 1 {
        xr_ok = wadd(xr_ok, 1);
    } else {
        xr_fail(21, rd, 0);
    }
    // the roots' hash: keccak(previous || root)
    rlp_copy_from(bufaddr(xr_chain), 64, 32, bufaddr(xr_got), 32, 0, 32);
    keccak256(bufaddr(xr_chain), 64, bufaddr(xr_chain));
    if xr_mode == 0 {
        let end = xr_end[rd % 64];
        if xr3_done(end) != 1 {
            xr_fail(22, rd, end);
        }
        let o = xs_own(3);
        if xw_release(o, end) != 0 {
            xr_fail(23, rd, end);
        }
        xs_set_committed(o, rd);
        xk_reclaim(o, rd);
    }
    return 0;
}

// The raw slots: 192 random, 64 ground until keccak(slot) shares the first
// three nibbles of slot 0's.
fn xr_keys() -> u64 {
    let i = 0;
    while i < 800 fuel 800 {
        xr_addr[i] = kvr_next(bufaddr(xr_rng)) & 255;
        i = i + 1;
    }
    i = 0;
    while i < XR_NA fuel 40 {
        keccak256(xr_ap(i), 20, xr_hap(i));
        i = i + 1;
    }
    let s = 0;
    while s < XR_NS fuel 256 {
        xr_rand(xr_sp(s));
        keccak256(xr_sp(s), 32, xr_hsp(s));
        if s >= 192 {
            let want = (xr_hs[0] << 4) | (xr_hs[1] >> 4);
            let t = 0;
            while ((xr_hs[32 * s] << 4) | (xr_hs[32 * s + 1] >> 4)) != want && t < 1000000 fuel 1000000 {
                xr_rand(xr_sp(s));
                keccak256(xr_sp(s), 32, xr_hsp(s));
                t = t + 1;
            }
        }
        s = s + 1;
    }
    return 0;
}

fn main() -> u64 {
    let seed = mv_argnum(1, 1);
    let blocks = mv_argnum(2, 30);
    let r = mv_argnum(3, 4);
    let flush = mv_argnum(4, 0);
    let lag = mv_argnum(5, 0) & 1;
    xr_mode = mv_argnum(6, 0) & 1;
    let canary = mv_argnum(7, 0);
    if canary == 40 {
        xr_badnib = 1;
        canary = 0;
    }
    let ops = mv_argnum(8, 400);
    if r > 16 {
        r = 16;
    }
    kvr_seed(bufaddr(xr_rng), seed);
    keccak_use_jit();
    mm_init();
    xr_tmp[0] = 0x80;
    keccak256(bufaddr(xr_tmp), 1, bufaddr(xr_eroot));
    xr_keys();
    // xe_st's regions from xe_mem's plan, mapped once before any fork
    if xs_plan(XR_KCAP, XR_WCAP) != 0 || xm_open(XO_POP) != 0 || xs_open(XR_KCAP, XR_WCAP) != 0 {
        xr_fail(30, 0, 0);
    }
    // L's role on the shards' rings (made per block, xr_post_ws)
    xq_set_role(1);
    if blocks > 300 {
        blocks = 300;
    }
    if xr_mode == 0 && xr3_attach(xs_own(4)) != 0 {
        xr_fail(31, 0, 0);
    }
    r3_config(canary, 0);
    let inl = 0;
    if r == 0 {
        inl = 1;
        r = 1;
    }
    if r3_start(r, inl, flush) != 0 {
        xr_fail(32, 0, 0);
        mv_flush();
        return 2;
    }
    if xr_mode == 0 && xr3_attach(xs_own(5)) != 1 {
        xr_fail(33, 0, 0);
    }
    let n = 1;
    while n <= blocks && n < 100000 fuel 100000 {
        xr_nd = 0;
        xr_ng = 0;
        xr_nw = 0;
        let m = xr_below(ops % 100000 + 1);
        let j = 0;
        while j < m && j < 100000 fuel 100000 {
            xr_op(n);
            j = j + 1;
        }
        xr_writes = wadd(xr_writes, xr_nw);
        let p = r3_prod(1);
        if xr_mode == 0 {
            xr_post_ws(p, n);
            xr_frees(n);
        } else {
            xr_post_ref(p);
            // the same draws as MODE 0's frees
            let m2 = xr_below(40);
            let j2 = 0;
            while j2 < m2 && j2 < 40 fuel 40 {
                xr_below(XR_NK);
                j2 = j2 + 1;
            }
        }
        r3_close(r3_prod(2), n);
        xr_root(xr_expp(n));
        if lag == 0 {
            if xr_check(n) != 0 {
                break;
            }
        } else if n > 1 {
            if xr_check(n - 1) != 0 {
                break;
            }
        }
        n = n + 1;
    }
    if lag == 1 && blocks > 0 && n > blocks {
        xr_check(blocks);
    }
    // every worker skipped the account entries (posted as r3_acct and
    // r3_delacct ahead of each WSR) and nothing else
    if xr_mode == 0 {
        let w = 0;
        while w < r && w < 16 fuel 16 {
            if r3_wstat(w, 16) != xr_nonslot {
                xr_fail(40, w, r3_wstat(w, 16));
            }
            w = w + 1;
        }
    }
    r3_stop(r3_prod(3));
    mv_puts_lit();
    mv_num(seed);
    mv_put(' '); mv_put('b'); mv_put('l'); mv_put('o'); mv_put('c'); mv_put('k'); mv_put('s'); mv_put('='); mv_num(blocks);
    mv_put(' '); mv_put('w'); mv_put('r'); mv_put('i'); mv_put('t'); mv_put('e'); mv_put('s'); mv_put('='); mv_num(xr_writes);
    mv_put(' '); mv_put('o'); mv_put('k'); mv_put('='); mv_num(xr_ok);
    mv_put(' '); mv_put('b'); mv_put('a'); mv_put('d'); mv_put('='); mv_num(xr_bad);
    mv_put(' '); mv_put('r'); mv_put('o'); mv_put('o'); mv_put('t'); mv_put('s'); mv_put('=');
    mv_hexout(bufaddr(xr_chain), 8);
    mv_put(10);
    mv_flush();
    if xr_bad != 0 {
        return 1;
    }
    return 0;
}

var xr_hdr: [u8; 16] = "xe_r3 seed=";
fn mv_puts_lit() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        let c = xr_hdr[i];
        if c == 0 {
            break;
        }
        mv_put(c);
        i = i + 1;
    }
    return 0;
}
