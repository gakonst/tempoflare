// refck_root.tl: Ethereum's secure-trie state root computed from scratch,
// the reference root of the refinement checkers (src-tl/tests/refck_*).
// Prefix rr_. Independent of store/mpt*.tl: its own RLP, hex-prefix and
// trie build (sorted keys, built recursively: leaf, extension, branch,
// nodes under 32 bytes inlined in their parent, the root always hashed).
// Needs crypto/keccak.tl (keccak256) and its build list before it.
//
//   rr_reset()                                      empty state
//   rr_account(addr20, nonce, bal32, codehash32, cc32)
//       lists an account (a later listing of the same address replaces
//       its fields and keeps its slots); cc32 all zero: no TIP-1108
//       config commitment, else the leaf's fifth item 0x00 || cc32
//   rr_slot(addr20, slot32, val32)                  zero: absent
//   rr_root(out32)                                  any number of times
//
// The account leaf is RLP[nonce, balance, storageRoot, codeHash] (+ the
// commitment), under keccak(addr); a storage leaf the minimal big-endian
// RLP of the value under keccak(slot). Slots of an address never listed by
// rr_account count for nothing (no account, no storage trie).
//
// rr_traw_reset(); rr_traw_put(key32, val, vl); rr_traw_root(out32): the
// same trie build over raw 32-byte keys and raw leaf values (no hashing of
// keys), so tests can place keys next to each other (inline nodes, long
// extensions) and compare with store/mpt.tl and store/mpt_mem.tl.
//
// rr_canary (tests only): 1 drops the commitment, 2 inlines nodes of 32
// bytes too, 3 encodes the empty branch value as 0x00.

const RR_NA = 4096;
const RR_NS = 16384;
const RR_VB = 160;          // a leaf value's bytes (cap)
const RR_LV = 160;          // recursion levels
const RR_LB = 2048;         // a level's buffer: out @0, payload @1024

var rr_aaddr: [u8; 81920];  // RR_NA x 20
var rr_ahk: [u8; 131072];   // RR_NA x 32
var rr_anon: [u64; 4096];
var rr_abal: [u8; 131072];
var rr_ach: [u8; 131072];
var rr_acc: [u8; 131072];
var rr_asr: [u8; 131072];   // storage roots (rr_root)
var rr_na: u64;

var rr_saddr: [u8; 327680]; // RR_NS x 20
var rr_sslot: [u8; 524288]; // RR_NS x 32
var rr_shk: [u8; 524288];
var rr_sval: [u8; 524288];
var rr_ns: u64;

var rr_ik: [u8; 524288];   // items of one trie: key 32
var rr_iv: [u8; 2621440];  // value RR_VB
var rr_il: [u64; 16384];
var rr_io: [u64; 16384];    // sorted order
var rr_ni: u64;

var rr_buf: [u8; 327680];   // RR_LV x RR_LB
var rr_tmp: [u8; 256];
var rr_vt: [u8; 256];
var rr_canary: u64;

@trusted("test reference: raw copies of n bytes between caller buffers") fn rr_cp(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

@trusted("test reference: compares n bytes of caller buffers") fn rr_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Big-endian order of two 32-byte keys: 0 below, 1 equal, 2 above.
@trusted("test reference: reads two 32-byte keys") fn rr_cmp(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
        i = i + 1;
    }
    return 1;
}

@trusted("test reference: nibble i of a 32-byte key") fn rr_nib(k: u64, i: u64) -> u64 {
    let b = load8(k + i / 2);
    if i % 2 == 0 {
        return (b >> 4) & 15;
    }
    return b & 15;
}

// RLP of the byte string src[0..n) at dst; its length.
@trusted("test reference: writes at most n + 3 bytes at dst") fn rr_str(dst: u64, src: u64, n: u64) -> u64 {
    if n == 1 && load8(src) < 128 {
        store8(dst, load8(src));
        return 1;
    }
    if n <= 55 {
        store8(dst, 128 + n);
        rr_cp(dst + 1, src, n);
        return n + 1;
    }
    if n < 256 {
        store8(dst, 184);
        store8(dst + 1, n);
        rr_cp(dst + 2, src, n);
        return n + 2;
    }
    exit(70);
    return 0;
}

// RLP list of the payload pay[0..n) at dst; its length.
@trusted("test reference: writes at most n + 3 bytes at dst") fn rr_list(dst: u64, pay: u64, n: u64) -> u64 {
    if n <= 55 {
        store8(dst, 192 + n);
        rr_cp(dst + 1, pay, n);
        return n + 1;
    }
    if n < 256 {
        store8(dst, 248);
        store8(dst + 1, n);
        rr_cp(dst + 2, pay, n);
        return n + 2;
    }
    if n < 65536 {
        store8(dst, 249);
        store8(dst + 1, n >> 8);
        store8(dst + 2, n & 255);
        rr_cp(dst + 3, pay, n);
        return n + 3;
    }
    exit(70);
    return 0;
}

// The minimal big-endian integer of the n bytes at src as RLP at dst.
@trusted("test reference: reads n bytes at src, writes at most n + 1 at dst") fn rr_uint(dst: u64, src: u64, n: u64) -> u64 {
    let z = 0;
    while z < n && load8(src + z) == 0 fuel 64 {
        z = z + 1;
    }
    if z == n {
        store8(dst, 128);
        return 1;
    }
    return rr_str(dst, src + z, n - z);
}

// Hex-prefix of key nibbles [from, to) at dst (raw bytes); its length.
@trusted("test reference: writes at most 33 bytes at dst") fn rr_hp(dst: u64, k: u64, from: u64, to: u64, leaf: u64) -> u64 {
    let n = to - from;
    let flag = 2 * leaf + n % 2;
    let i = from;
    let o = 1;
    if n % 2 == 1 {
        store8(dst, flag * 16 + rr_nib(k, from));
        i = from + 1;
    } else {
        store8(dst, flag * 16);
    }
    while i < to fuel 64 {
        store8(dst + o, rr_nib(k, i) * 16 + rr_nib(k, i + 1));
        o = o + 1;
        i = i + 2;
    }
    return o;
}

@trusted("test reference: item j of the sorted order") fn rr_key(j: u64) -> u64 {
    return bufaddr(rr_ik) + 32 * rr_io[j];
}

@trusted("test reference: a level of the build buffer") fn rr_out(lv: u64) -> u64 {
    if lv >= RR_LV {
        exit(70);
    }
    return bufaddr(rr_buf) + RR_LB * lv;
}

// The reference to an encoded node enc[0..n) at dst: the node itself under
// 32 bytes, else the RLP string of its keccak; its length.
@trusted("test reference: writes at most 33 bytes at dst") fn rr_ref(dst: u64, enc: u64, n: u64) -> u64 {
    let lim = 32;
    if rr_canary == 2 {
        lim = 33;
    }
    if n < lim {
        rr_cp(dst, enc, n);
        return n;
    }
    store8(dst, 160);
    keccak256(enc, n, dst + 1);
    return 33;
}

// The node of sorted items [lo, hi), which share their first d nibbles,
// encoded at rr_out(lv); its length.
@rec(RR_LV) @trusted("test reference: writes the node at its level's buffer, children at the next levels") fn rr_node(r: u64, lv: u64, lo: u64, hi: u64, d: u64) -> u64 {
    if r == 0 {
        exit(70);
    }
    let out = rr_out(lv);
    let pay = out + 1024;
    let tmp = bufaddr(rr_tmp);
    let kf = rr_key(lo);
    if hi - lo == 1 {
        let h = rr_hp(tmp, kf, d, 64, 1);
        let o = rr_str(pay, tmp, h);
        let q = rr_io[lo];
        o = o + rr_str(pay + o, bufaddr(rr_iv) + RR_VB * q, rr_il[q]);
        return rr_list(out, pay, o);
    }
    let kl = rr_key(hi - 1);
    let c = d;
    while c < 64 && rr_nib(kf, c) == rr_nib(kl, c) fuel 64 {
        c = c + 1;
    }
    if c >= 64 {
        exit(71);
    }
    if c > d {
        let cl = rr_node(r - 1, lv + 1, lo, hi, c);
        let h = rr_hp(tmp, kf, d, c, 0);
        let o = rr_str(pay, tmp, h);
        o = o + rr_ref(pay + o, rr_out(lv + 1), cl);
        return rr_list(out, pay, o);
    }
    let o = 0;
    let i = lo;
    let nb = 0;
    while nb < 16 fuel 16 {
        let j = i;
        while j < hi && rr_nib(rr_key(j), d) == nb fuel 16384 {
            j = j + 1;
        }
        if j > i {
            let cl = rr_node(r - 1, lv + 1, i, j, d + 1);
            o = o + rr_ref(pay + o, rr_out(lv + 1), cl);
        } else {
            store8(pay + o, 128);
            o = o + 1;
        }
        i = j;
        nb = nb + 1;
    }
    if rr_canary == 3 {
        store8(pay + o, 0);
    } else {
        store8(pay + o, 128);
    }
    o = o + 1;
    return rr_list(out, pay, o);
}

// The root of items [0, rr_ni) (sorted first) into out32.
@trusted("test reference: sorts the item order and writes 32 bytes at out32") fn rr_build(out32: u64) -> u64 {
    let n = rr_ni;
    let i = 0;
    while i < n fuel 16384 {
        rr_io[i] = i;
        i = i + 1;
    }
    i = 1;
    while i < n fuel 16384 {
        let x = rr_io[i];
        let j = i;
        while j > 0 && rr_cmp(bufaddr(rr_ik) + 32 * rr_io[j - 1], bufaddr(rr_ik) + 32 * x) == 2 fuel 16384 {
            rr_io[j] = rr_io[j - 1];
            j = j - 1;
        }
        rr_io[j] = x;
        i = i + 1;
    }
    if n == 0 {
        let e = bufaddr(rr_tmp);
        store8(e, 128);
        keccak256(e, 1, out32);
        return 0;
    }
    let l = rr_node(RR_LV, 0, 0, n, 0);
    keccak256(rr_out(0), l, out32);
    return 0;
}

@trusted("test reference: appends an item (key 32 bytes, value vl bytes)") fn rr_item(k: u64, v: u64, vl: u64) -> u64 {
    if rr_ni >= RR_NS || vl > RR_VB {
        exit(70);
    }
    let q = rr_ni;
    rr_cp(bufaddr(rr_ik) + 32 * q, k, 32);
    rr_cp(bufaddr(rr_iv) + RR_VB * q, v, vl);
    rr_il[q] = vl;
    rr_ni = q + 1;
    return 0;
}

fn rr_reset() -> u64 {
    rr_na = 0;
    rr_ns = 0;
    return 0;
}

@trusted("test reference: the index of an account's address, RR_NA when not listed") fn rr_aidx(addr20: u64) -> u64 {
    let i = 0;
    while i < rr_na fuel 4096 {
        if rr_eq(bufaddr(rr_aaddr) + 20 * i, addr20, 20) == 1 {
            return i;
        }
        i = i + 1;
    }
    return RR_NA;
}

@trusted("test reference: copies the caller's account fields") fn rr_account(addr20: u64, nonce: u64, bal32: u64, codehash32: u64, cc32: u64) -> u64 {
    let i = rr_aidx(addr20);
    if i == RR_NA {
        if rr_na >= RR_NA {
            exit(70);
        }
        i = rr_na;
        rr_na = i + 1;
        rr_cp(bufaddr(rr_aaddr) + 20 * i, addr20, 20);
        keccak256(addr20, 20, bufaddr(rr_ahk) + 32 * i);
    }
    rr_anon[i] = nonce;
    rr_cp(bufaddr(rr_abal) + 32 * i, bal32, 32);
    rr_cp(bufaddr(rr_ach) + 32 * i, codehash32, 32);
    rr_cp(bufaddr(rr_acc) + 32 * i, cc32, 32);
    return 0;
}

@trusted("test reference: copies the caller's slot") fn rr_slot(addr20: u64, slot32: u64, val32: u64) -> u64 {
    let i = 0;
    while i < rr_ns fuel 16384 {
        if rr_eq(bufaddr(rr_saddr) + 20 * i, addr20, 20) == 1 && rr_eq(bufaddr(rr_sslot) + 32 * i, slot32, 32) == 1 {
            rr_cp(bufaddr(rr_sval) + 32 * i, val32, 32);
            return 0;
        }
        i = i + 1;
    }
    if rr_ns >= RR_NS {
        exit(70);
    }
    i = rr_ns;
    rr_ns = i + 1;
    rr_cp(bufaddr(rr_saddr) + 20 * i, addr20, 20);
    rr_cp(bufaddr(rr_sslot) + 32 * i, slot32, 32);
    rr_cp(bufaddr(rr_sval) + 32 * i, val32, 32);
    keccak256(slot32, 32, bufaddr(rr_shk) + 32 * i);
    return 0;
}

@trusted("test reference: n bytes at p are zero") fn rr_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        if load8(p + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@trusted("test reference: builds every storage trie, then the account trie, into out32") fn rr_root(out32: u64) -> u64 {
    let vt = bufaddr(rr_vt);
    let tmp = bufaddr(rr_tmp);
    let a = 0;
    while a < rr_na fuel 4096 {
        rr_ni = 0;
        let s = 0;
        while s < rr_ns fuel 16384 {
            let v = bufaddr(rr_sval) + 32 * s;
            if rr_zero(v, 32) == 0 && rr_eq(bufaddr(rr_saddr) + 20 * s, bufaddr(rr_aaddr) + 20 * a, 20) == 1 {
                let l = rr_uint(vt, v, 32);
                rr_item(bufaddr(rr_shk) + 32 * s, vt, l);
            }
            s = s + 1;
        }
        rr_build(bufaddr(rr_asr) + 32 * a);
        a = a + 1;
    }
    rr_ni = 0;
    a = 0;
    while a < rr_na fuel 4096 {
        // the payload in rr_vt, the list in rr_tmp + 128
        let k = 0;
        while k < 8 fuel 8 {
            store8(tmp + k, (rr_anon[a] >> (8 * (7 - k))) & 255);
            k = k + 1;
        }
        let o = rr_uint(vt, tmp, 8);
        o = o + rr_uint(vt + o, bufaddr(rr_abal) + 32 * a, 32);
        o = o + rr_str(vt + o, bufaddr(rr_asr) + 32 * a, 32);
        o = o + rr_str(vt + o, bufaddr(rr_ach) + 32 * a, 32);
        let cc = bufaddr(rr_acc) + 32 * a;
        if rr_zero(cc, 32) == 0 && rr_canary != 1 {
            store8(tmp + 64, 0);
            rr_cp(tmp + 65, cc, 32);
            o = o + rr_str(vt + o, tmp + 64, 33);
        }
        let l = rr_list(tmp + 128, vt, o);
        rr_item(bufaddr(rr_ahk) + 32 * a, tmp + 128, l);
        a = a + 1;
    }
    return rr_build(out32);
}

// Raw tries (tests of the build itself).
fn rr_traw_reset() -> u64 {
    rr_ni = 0;
    return 0;
}

@trusted("test reference: replaces or appends an item") fn rr_traw_put(k: u64, v: u64, vl: u64) -> u64 {
    let i = 0;
    while i < rr_ni fuel 16384 {
        if rr_eq(bufaddr(rr_ik) + 32 * i, k, 32) == 1 {
            let last = rr_ni - 1;
            rr_cp(bufaddr(rr_ik) + 32 * i, bufaddr(rr_ik) + 32 * last, 32);
            rr_cp(bufaddr(rr_iv) + RR_VB * i, bufaddr(rr_iv) + RR_VB * last, RR_VB);
            rr_il[i] = rr_il[last];
            rr_ni = last;
        } else {
            i = i + 1;
        }
    }
    if vl == 0 {
        return 0;
    }
    return rr_item(k, v, vl);
}

fn rr_traw_root(out32: u64) -> u64 {
    return rr_build(out32);
}
