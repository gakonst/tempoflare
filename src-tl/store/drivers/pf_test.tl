// pf_test: property tests of store/pages.tl, the compact page format
// prototype. Random sorted runs (uniform, or sharing a long random prefix;
// values of every stripped length 1..32) encode to FS pages at page sizes
// 512, 4096 and 32768 in both prefix modes; every page decodes back to its
// input, a full page refused only an entry that truly did not fit, one-entry
// pages and max-length values round-trip, every key is found through the
// page index and in-page lookup and absent keys are not. FA and FP pages
// round-trip the same way. The trie builder's root equals mpt.tl's
// from-scratch root for storage and account tries, and the verifier rebuilds
// it from the TP pages and decoded leaves with no mismatch. Canaries: a
// wrong shared-prefix length (resealed), a flipped byte (not resealed), a
// short end and a flipped stored hash must each be caught.
//
//   pf_test [SEED] [ROUNDS]
// Last line: pf_test ... fail=0; exit 0 iff no check failed.
//
// Checked: every region is a global array (records, decoded records, pages,
// index, TP stream, scratch) and every record or page in it a slice taken
// with mpt_sl (store/mpt.tl), which halts (exit 74) outside the array.

const PT_CAP = 6000;
const PT_RC = 1252096;      // PT_CAP * PF_AR + 4096
const PT_OCAP = 1248000;    // PT_CAP * PF_AR
const PT_PC = 1353216;      // PT_CAP * 80 * 2 + 4 * 32768 + 2 * 32768 * 4
const PT_IXC = 1048576;     // 16 * 65536
const PT_TBC = 67108864;    // 64 MiB
const PT_DEC = 1048576;
const PT_SAVE = 32768;

var pt_rng: [u8; 8];
var pt_words: [u8; 512] = "pf_test|checks|fail|fs_pages|fs_entries|fa_entries|fp_entries|tries|tp_pages|canaries|seed|rounds|FAIL|code|";
var pt_n_checks: u64;
var pt_n_fail: u64;
var pt_n_fs_pages: u64;
var pt_n_fs: u64;
var pt_n_fa: u64;
var pt_n_fp: u64;
var pt_n_tries: u64;
var pt_n_tp: u64;
var pt_n_canary: u64;
var pt_tmp: [u8; 256];      // pt_sort's held record
var pt_pre: [u8; 32];       // pt_gen's shared prefix
var pt_v: [u8; 32];         // a looked-up value
var pt_abs: [u8; 32];       // an absent key
var pt_rv: [u8; 512];       // pt_oracle's leaf value
var pt_pay: [u8; 400];      // pt_oracle's account payload
var pt_o1: [u8; 32];
var pt_o2: [u8; 32];
var pt_o3: [u8; 32];
var pt_save: [u8; 32768];
var pt_own: [u8; 32];
var pt_dec: [u8; 1048576];
var pt_recs: [u8; 1252096];
var pt_out: [u8; 1252096];
var pt_pages: [u8; 1353216];
var pt_ix: [u8; 1048576];
var pt_tb: [u8; 67108864];

fn pt_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 512 fuel 512 {
        let c = pt_words[i];
        if c == '|' {
            if w == k {
                return 0;
            }
            w = wadd(w, 1);
        } else if w == k {
            mv_put(c);
        } else if c == 0 {
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

fn pt_kv(k: u64, v: u64) -> u64 {
    mv_put(' ');
    pt_word(k);
    mv_put('=');
    mv_num(v);
    return 0;
}

fn pt_ok(c: u64, code: u64) -> u64 {
    pt_n_checks = wadd(pt_n_checks, 1);
    if c == 0 {
        pt_n_fail = wadd(pt_n_fail, 1);
        if pt_n_fail < 20 {
            pt_word(12);
            pt_kv(13, code);
            mv_put('\n');
            mv_flush();
        }
    }
    return 0;
}

fn pt_r() -> u64 {
    return kvr_next(bufaddr(pt_rng));
}

// Record i of rsz bytes in pt_recs, and the n-byte slices of the other
// regions at off.
@span(return, rsz) fn pt_rec(i: u64, rsz: u64) -> u64 {
    return mpt_sl(bufaddr(pt_recs), PT_RC, wmul(i, rsz), rsz);
}

@span(return, n) fn pt_outp(off: Off, n: u64) -> u64 {
    return mpt_sl(bufaddr(pt_out), PT_RC, off, n);
}

@span(return, psz) fn pt_page(p: u64, psz: u64) -> u64 {
    return mpt_sl(bufaddr(pt_pages), PT_PC, wmul(p, psz), psz);
}

@span(return, 32) fn pt_dec96(j: u64) -> u64 {
    return mpt_sl(bufaddr(pt_dec), PT_DEC, wmul(j, 96), 96);
}

@span(a, n, b, n) fn pt_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(d, n, s, n) fn pt_cp(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

@span(d, n) fn pt_rand(d: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        store8(d + i, pt_r() & 255);
        i = i + 1;
    }
    return 0;
}

// 0 if a < b, 1 equal, 2 greater, over n bytes.
@span(a, n, b, n) fn pt_cmp(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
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

// Shell sort of n rsz-byte records of pt_recs by their first 32 bytes,
// then drop duplicates: the count kept.
@pre(rsz >= 32 && rsz <= 256) fn pt_sort(n: u64, rsz: u64) -> u64 {
    let tmp = mpt_sl(bufaddr(pt_tmp), 256, 0, rsz);
    let gap = 1;
    let it = 0;
    while gap < n / 3 && it < 64 fuel 64 {
        gap = wadd(wmul(gap, 3), 1);
        it = it + 1;
    }
    let g = 0;
    while gap > 0 && g < 64 fuel 64 {
        let i = gap;
        while i < n && i < PF_LMAX fuel PF_LMAX {
            pt_cp(tmp, pt_rec(i, rsz), rsz);
            let j = i;
            let s = 0;
            while j >= gap && s < PF_LMAX fuel PF_LMAX {
                let a = pt_rec(j - gap, rsz);
                if pt_cmp(mpt_sl(a, rsz, 0, 32), mpt_sl(tmp, rsz, 0, 32), 32) != 2 {
                    break;
                }
                pt_cp(pt_rec(j, rsz), a, rsz);
                j = j - gap;
                s = s + 1;
            }
            pt_cp(pt_rec(j, rsz), tmp, rsz);
            i = i + 1;
        }
        gap = gap / 3;
        g = g + 1;
    }
    if n == 0 {
        return 0;
    }
    let k = 1;
    let q = 1;
    while q < n && q < PF_LMAX fuel PF_LMAX {
        let pa = pt_rec(wsub(k, 1), rsz);
        let pb = pt_rec(q, rsz);
        if pt_cmp(mpt_sl(pa, rsz, 0, 32), mpt_sl(pb, rsz, 0, 32), 32) != 1 {
            if k != q {
                pt_cp(pt_rec(k, rsz), pb, rsz);
            }
            k = wadd(k, 1);
        }
        q = q + 1;
    }
    return k;
}

// The shared prefix's length: 0 when cl is 0, else random below 32.
fn pt_plen(cl: u64) -> u64 {
    if cl > 0 {
        return pt_r() % 32;
    }
    return 0;
}

// n random storage records (hslot 32 | value 32 | raw 32): cl > 0 shares a
// random prefix of up to 31 bytes; vm 0 random stripped lengths 1..32, 1
// all 32 bytes long, 2 all 1 byte. Sorted and unique: the count.
fn pt_gen(n: u64, cl: u64, vm: u64) -> u64 {
    let pre = bufaddr(pt_pre);
    pt_rand(pre, 32);
    let pl = pt_plen(cl);
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        let r = pt_rec(i, 96);
        pt_rand(r, 96);
        pt_cp(mpt_sl(r, 96, 0, pl), mpt_sl(pre, 32, 0, pl), pl);
        let lz = pt_r() % 32;
        if vm == 1 {
            lz = 0;
        } else if vm == 2 {
            lz = 31;
        }
        let j = 0;
        while j < lz && j < 32 fuel 32 {
            pf_w8(r, 96, 32 + j, 0);
            j = j + 1;
        }
        if pf_r8(r, 96, 32 + lz) == 0 {
            pf_w8(r, 96, 32 + lz, 1);
        }
        i = i + 1;
    }
    return pt_sort(n, 96);
}

// Encode the n records to FS pages (mode, psz), checking that a refused
// entry did not fit; their count.
fn pt_fs_encode(n: u64, psz: u64, mode: u64) -> u64 {
    let own = bufaddr(pt_own);
    let ix = bufaddr(pt_ix);
    let np = 0;
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        let pg = pt_page(np, psz);
        if i == 0 {
            pf_fs_init(pg, psz, own, mode);
        }
        let r = pt_rec(i, 96);
        if pf_fs_addp(pg, psz, mpt_sl(r, 96, 0, 32), mpt_sl(r, 96, 32, 32), mpt_sl(r, 96, 64, 32)) == 0 {
            // it did not fit: entry size against the room left
            let cn = pf_n(pg, psz);
            let sp = 0;
            if (mode & 1) == 0 {
                sp = pf_lcp(mpt_sl(pt_rec(wsub(i, 1), 96), 96, 0, 32), mpt_sl(r, 96, 0, 32));
            } else {
                sp = pf_lcp(mpt_sl(pt_rec(wsub(i, cn), 96), 96, 0, 32), mpt_sl(r, 96, 0, 32));
            }
            let esz = wsub(wadd(wsub(34, sp), 32), pf_lz(mpt_sl(r, 96, 32, 32)));
            if (mode & 2) != 0 {
                esz = wsub(wadd(esz, 33), pf_lz(mpt_sl(r, 96, 64, 32)));
            }
            pt_ok(wadd(wadd(pf_end(pg, psz), esz), wmul(2, wadd(cn, 1))) > psz, 1);
            pt_ok(pf_used(pg, psz) <= psz, 2);
            pf_seal(pg, psz, 7);
            pf_ix_put(ix, PT_IXC, np, pf_key8(own, mpt_sl(pt_rec(wsub(i, cn), 96), 96, 0, 32)), np, pf_r32(pg, psz, 12));
            np = wadd(np, 1);
            let pg2 = pt_page(np, psz);
            pf_fs_init(pg2, psz, own, mode);
            pt_ok(pf_fs_addp(pg2, psz, mpt_sl(r, 96, 0, 32), mpt_sl(r, 96, 32, 32), mpt_sl(r, 96, 64, 32)) == 1, 3);
        }
        i = i + 1;
    }
    if n > 0 {
        let lp = pt_page(np, psz);
        pf_seal(lp, psz, 7);
        let ln = pf_n(lp, psz);
        pf_ix_put(ix, PT_IXC, np, pf_key8(own, mpt_sl(pt_rec(wsub(n, ln), 96), 96, 0, 32)), np, pf_r32(lp, psz, 12));
        np = wadd(np, 1);
    }
    return np;
}

// Decode np FS pages to pt_out (64-byte records, ocap bytes) and compare
// with the records: the entries decoded.
fn pt_fs_check(n: u64, psz: u64, np: u64, ocap: u64) -> u64 {
    let k = 0;
    let p = 0;
    while p < np && p < PF_LMAX fuel PF_LMAX {
        let pg = pt_page(p, psz);
        let pre = pf_r8(pg, psz, 1) & PF_FS_PRE;
        let d = 0;
        if pre != 0 {
            d = pf_fs_decode_r(pg, psz, bufaddr(pt_dec), PT_DEC, 96);
        } else {
            let ko = wmul(k, 64);
            let rem = wsub(ocap, ko);
            d = pf_fs_decode(pg, psz, pt_outp(ko, rem), rem);
        }
        pt_ok(d != PF_BAD && d > 0, 4);
        if d == PF_BAD {
            return k;
        }
        let j = 0;
        while j < d && j < PF_LMAX fuel PF_LMAX {
            let kj = wadd(k, j);
            let r = pt_rec(kj, 96);
            let ok = 0;
            if pre != 0 {
                // the raw slot comes back too
                if kj < n {
                    ok = pt_eq(mpt_sl(bufaddr(pt_dec), PT_DEC, wmul(j, 96), 96), r, 96);
                }
                pt_ok(ok, 5);
                pt_cp(pt_outp(wmul(kj, 64), 64), mpt_sl(r, 96, 0, 64), 64);
            } else {
                if kj < n {
                    ok = pt_eq(pt_outp(wmul(kj, 64), 64), mpt_sl(r, 96, 0, 64), 64);
                }
                pt_ok(ok, 5);
            }
            j = j + 1;
        }
        k = wadd(k, d);
        p = p + 1;
    }
    pt_ok(k == n, 6);
    return k;
}

// The page key would be in: index bisect, then step back over pages whose
// first key is past it.
@span(key, 32) fn pt_fs_page(key: u64, psz: u64, np: u64) -> u64 {
    let p = pf_ix_find(bufaddr(pt_ix), PT_IXC, np, pf_key8(bufaddr(pt_own), key));
    let go = 1;
    let s = 0;
    while go == 1 && p > 0 && s < PF_LMAX fuel PF_LMAX {
        pf_fs_decode(pt_page(p, psz), psz, bufaddr(pt_dec), PT_DEC);
        if pt_cmp(bufaddr(pf_df), key, 32) == 2 {
            p = p - 1;
        } else {
            go = 0;
        }
        s = s + 1;
    }
    return p;
}

fn pt_fs_lookups(n: u64, psz: u64, np: u64) -> u64 {
    let v = bufaddr(pt_v);
    let ab = bufaddr(pt_abs);
    let s = 0;
    while s < 64 && n > 0 fuel 64 {
        let i = pt_r() % n;
        let r = pt_rec(i, 96);
        let key = mpt_sl(r, 96, 0, 32);
        let p = pt_fs_page(key, psz, np);
        let pg = pt_page(p, psz);
        let ok = 0;
        if pf_fs_find(pg, psz, key, v) == 1 {
            ok = pt_eq(v, mpt_sl(r, 96, 32, 32), 32);
        }
        pt_ok(ok, 7);
        if (pf_r8(pg, psz, 1) & PF_FS_PRE) != 0 {
            pt_ok(pt_eq(bufaddr(pf_dr), mpt_sl(r, 96, 64, 32), 32) == 1, 9);
        }
        // absent: the key plus one in its last byte, when that is not the
        // next key
        pt_cp(ab, key, 32);
        let last = pf_r8(r, 96, 31);
        pf_w8(ab, 32, 31, (last + 1) & 255);
        let present = 0;
        if i + 1 < n {
            if pt_eq(mpt_sl(pt_rec(i + 1, 96), 96, 0, 32), ab, 32) == 1 {
                present = 1;
            }
        }
        if present == 0 && last != 255 {
            let p2 = pt_fs_page(ab, psz, np);
            pt_ok(pf_fs_find(pt_page(p2, psz), psz, ab, v) == 0, 8);
        }
        s = s + 1;
    }
    return 0;
}

// FP pages of the records' raw keys, decoded back.
fn pt_fp(n: u64, psz: u64) -> u64 {
    let own = bufaddr(pt_own);
    let np = 0;
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        let r = pt_rec(i, 96);
        if i == 0 {
            pf_fp_init(pt_page(0, psz), psz, own, mpt_sl(r, 96, 0, 32));
        }
        if pf_fp_add(pt_page(np, psz), psz, mpt_sl(r, 96, 64, 32)) == 0 {
            pf_seal(pt_page(np, psz), psz, 1);
            np = wadd(np, 1);
            let pg = pt_page(np, psz);
            pf_fp_init(pg, psz, own, mpt_sl(r, 96, 0, 32));
            pt_ok(pf_fp_add(pg, psz, mpt_sl(r, 96, 64, 32)) == 1, 9);
        }
        i = i + 1;
    }
    if n > 0 {
        pf_seal(pt_page(np, psz), psz, 1);
        np = wadd(np, 1);
    }
    let k = 0;
    let p = 0;
    while p < np && p < PF_LMAX fuel PF_LMAX {
        let oc = wadd(wmul(wsub(n, k), 32), 131072);
        let d = pf_fp_decode(pt_page(p, psz), psz, pt_outp(wmul(k, 32), oc), oc);
        pt_ok(d != PF_BAD, 10);
        if d == PF_BAD {
            return 0;
        }
        let j = 0;
        while j < d && j < PF_LMAX fuel PF_LMAX {
            let kj = wadd(k, j);
            let ok = 0;
            if kj < n {
                ok = pt_eq(pt_outp(wmul(kj, 32), 32), mpt_sl(pt_rec(kj, 96), 96, 64, 32), 32);
            }
            pt_ok(ok, 11);
            j = j + 1;
        }
        k = wadd(k, d);
        p = p + 1;
    }
    pt_ok(k == n, 12);
    pt_n_fp = wadd(pt_n_fp, k);
    return np;
}

// n random account records, sorted: haddr, nonce (0, small or near the
// top), balance of random stripped length, flags random.
fn pt_gen_acct(n: u64) -> u64 {
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        let a = pt_rec(i, PF_AR);
        pt_rand(a, PF_AR);
        let m = pt_r() % 3;
        let nonce = 0;
        if m == 1 {
            nonce = pt_r() % 1000;
        } else if m == 2 {
            nonce = 18446744073709551615 - (pt_r() % 3);
        }
        pf_w64(a, PF_AR, 32, nonce);
        let lz = pt_r() % 33;
        let j = 0;
        while j < lz && j < 33 fuel 33 {
            pf_w8(a, PF_AR, 40 + j, 0);
            j = j + 1;
        }
        pf_w8(a, PF_AR, 72, pt_r() % 16);
        let z0 = 73;
        while z0 < 80 fuel 7 {
            pf_w8(a, PF_AR, z0, 0);
            z0 = z0 + 1;
        }
        let fl = pf_r8(a, PF_AR, 72);
        let f = 0;
        while f < 3 fuel 3 {
            if (fl >> f) & 1 == 0 {
                let z = 0;
                while z < 32 fuel 32 {
                    pf_w8(a, PF_AR, 80 + 32 * f + z, 0);
                    z = z + 1;
                }
            }
            f = f + 1;
        }
        // the address preimage (fl & 8) and the record's zero tail
        let z2 = 0;
        while z2 < 32 fuel 32 {
            if z2 >= 20 || (fl & 8) == 0 {
                pf_w8(a, PF_AR, 176 + z2, 0);
            }
            z2 = z2 + 1;
        }
        i = i + 1;
    }
    return pt_sort(n, PF_AR);
}

fn pt_fa(n: u64, psz: u64) -> u64 {
    let np = 0;
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        if i == 0 {
            pf_fa_init(pt_page(0, psz), psz);
        }
        let a = pt_rec(i, PF_AR);
        if pf_fa_add(pt_page(np, psz), psz, a) == 0 {
            pf_seal(pt_page(np, psz), psz, 2);
            np = wadd(np, 1);
            let pg = pt_page(np, psz);
            pf_fa_init(pg, psz);
            pt_ok(pf_fa_add(pg, psz, a) == 1, 13);
        }
        i = i + 1;
    }
    if n > 0 {
        pf_seal(pt_page(np, psz), psz, 2);
        np = wadd(np, 1);
    }
    let k = 0;
    let p = 0;
    while p < np && p < PF_LMAX fuel PF_LMAX {
        let oc = wadd(wmul(wsub(n, k), PF_AR), PF_AR * 512);
        let d = pf_fa_decode(pt_page(p, psz), psz, pt_outp(wmul(k, PF_AR), oc), oc);
        pt_ok(d != PF_BAD, 14);
        if d == PF_BAD {
            return 0;
        }
        let j = 0;
        while j < d && j < PF_LMAX fuel PF_LMAX {
            let kj = wadd(k, j);
            let ok = 0;
            if kj < n {
                ok = pt_eq(pt_outp(wmul(kj, PF_AR), PF_AR), pt_rec(kj, PF_AR), PF_AR);
            }
            pt_ok(ok, 15);
            j = j + 1;
        }
        k = wadd(k, d);
        p = p + 1;
    }
    pt_ok(k == n, 16);
    pt_n_fa = wadd(pt_n_fa, k);
    return np;
}

// mpt.tl's root over the records: storage (kind 0, value RLP) or accounts
// (kind 1, the account list built here).
@span(p, 32) fn pt_z32(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if load8(p + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(out, 32) fn pt_oracle(n: u64, rsz: u64, kind: u64, out: u64) -> u64 {
    let m = mpt_mark();
    let v = bufaddr(pt_rv);
    let pay = bufaddr(pt_pay);
    let i = 0;
    while i < n && i < PF_LMAX fuel PF_LMAX {
        let r = mpt_sl(bufaddr(pt_recs), PT_RC, wmul(i, rsz), 96);
        let key = mpt_sl(r, 96, 0, 32);
        if kind == 0 {
            let w0 = rlp_put_uint_be_s(v, 512, 0, mpt_sl(r, 96, 32, 32), 32);
            mpt_put(key, 32, mpt_sl(v, 512, 0, w0), w0);
        } else {
            let a = mpt_sl(bufaddr(pt_recs), PT_RC, wmul(i, rsz), PF_AR);
            let fl = pf_r8(a, PF_AR, 72);
            let o = rlp_put_u64_s(pay, 400, 0, pf_r64(a, PF_AR, 32));
            o = wadd(o, rlp_put_uint_be_s(pay, 400, o, mpt_sl(a, PF_AR, 40, 32), 32));
            pf_w8(pay, 400, o, 0xa0);
            if fl & 2 != 0 {
                pt_cp(mpt_sl(pay, 400, wadd(o, 1), 32), mpt_sl(a, PF_AR, 112, 32), 32);
            } else {
                pt_cp(mpt_sl(pay, 400, wadd(o, 1), 32), bufaddr(pf_root0), 32);
            }
            o = wadd(o, 33);
            pf_w8(pay, 400, o, 0xa0);
            if fl & 1 != 0 {
                pt_cp(mpt_sl(pay, 400, wadd(o, 1), 32), mpt_sl(a, PF_AR, 80, 32), 32);
            } else {
                pt_cp(mpt_sl(pay, 400, wadd(o, 1), 32), bufaddr(pf_code0), 32);
            }
            o = wadd(o, 33);
            // the TIP-1108 commitment item (store/state.tl st_put_ext)
            if fl & 4 != 0 && pt_z32(mpt_sl(a, PF_AR, 144, 32)) == 0 {
                pf_w8(pay, 400, o, 0xa1);
                pf_w8(pay, 400, wadd(o, 1), 0);
                pt_cp(mpt_sl(pay, 400, wadd(o, 2), 32), mpt_sl(a, PF_AR, 144, 32), 32);
                o = wadd(o, 34);
            }
            let pl = o;
            let w1 = mpt_wrap_s(v, 512, 0, mpt_sl(pay, 400, 0, pl), pl);
            mpt_put(key, 32, mpt_sl(v, 512, 0, w1), w1);
        }
        i = i + 1;
    }
    mpt_root(m, out);
    mpt_truncate(m);
    return 0;
}

// a TP page holds a full branch (5 + 16 * 32 bytes and the header)
fn pt_tpsz(psz: u64) -> u64 {
    if psz < 1024 {
        return 4096;
    }
    return psz;
}

// Builder root vs the oracle, then the verifier over the TP pages and the
// decoded leaves (lsz-byte records of pt_out), then a flipped stored hash.
fn pt_trie(n: u64, rsz: u64, kind: u64, lsz: u64, psz0: u64) -> u64 {
    let psz = pt_tpsz(psz0);
    let tb = bufaddr(pt_tb);
    let o1 = bufaddr(pt_o1);
    let o2 = bufaddr(pt_o2);
    let o3 = bufaddr(pt_o3);
    pt_oracle(n, rsz, kind, o1);
    pf_tp_begin(psz, bufaddr(pt_own), kind);
    let rc = wadd(wmul(n, rsz), rsz);
    pf_tb_root(mpt_sl(bufaddr(pt_recs), PT_RC, 0, rc), rc, rsz, kind, n, tb, PT_TBC, o2);
    let np = pf_tp_finish(tb, PT_TBC, 3);
    pt_ok(pt_eq(o1, o2, 32) == 1, 17);
    let lc = wadd(wmul(n, lsz), lsz);
    let lv = pt_outp(0, lc);
    let mis = pf_tv_root(lv, lc, lsz, kind, n, tb, PT_TBC, np, psz, o3);
    let ok = 0;
    if mis == 0 {
        ok = pt_eq(o1, o3, 32);
    }
    pt_ok(ok, 18);
    pt_n_tries = wadd(pt_n_tries, 1);
    pt_n_tp = wadd(pt_n_tp, np);
    // canary: flip the first stored hash's first byte, reseal
    let p = 0;
    let done = 0;
    while p < np && done == 0 && p < PF_LMAX fuel PF_LMAX {
        let pg = mpt_sl(tb, PT_TBC, wmul(p, psz), psz);
        let off = PF_TPH;
        let c = pf_n(pg, psz);
        let j = 0;
        while j < c && done == 0 && j < 4096 fuel 4096 {
            let br = pf_r16(pg, psz, wadd(off, 2));
            let el = pf_r8(pg, psz, wadd(off, 4));
            let xb = (el + 1) / 2;
            let at = wadd(wadd(off, 5), xb);
            if br != 0 {
                pf_w8(pg, psz, at, pf_r8(pg, psz, at) ^ 1);
                pf_seal(pg, psz, 3);
                let m2 = pf_tv_root(lv, lc, lsz, kind, n, tb, PT_TBC, np, psz, o3);
                pt_ok(m2 != 0, 19);
                pt_n_canary = wadd(pt_n_canary, 1);
                pf_w8(pg, psz, at, pf_r8(pg, psz, at) ^ 1);
                pf_seal(pg, psz, 3);
                done = 1;
            }
            off = wadd(at, wmul(32, pf_pop16(br)));
            j = j + 1;
        }
        p = p + 1;
    }
    return np;
}

// Canaries on FS page 0 (at least 2 entries, mode 0): a wrong shared-prefix
// length resealed, a flipped byte, a short end.
fn pt_fs_canary(psz: u64, ocap: u64) -> u64 {
    let pg = pt_page(0, psz);
    let out = pt_outp(0, ocap);
    let n = pf_n(pg, psz);
    if n < 2 {
        return 0;
    }
    let save = mpt_sl(bufaddr(pt_save), PT_SAVE, 0, psz);
    pt_cp(save, pg, psz);
    let off = pf_r16(pg, psz, wsub(psz, 4));
    let sp = pf_r8(pg, psz, off);
    if sp < 31 {
        pf_w8(pg, psz, off, sp + 1);
        pf_seal(pg, psz, 7);
        let d = pf_fs_decode(pg, psz, out, ocap);
        let caught = 0;
        if d == PF_BAD || pt_eq(mpt_sl(out, ocap, 64, 64), mpt_sl(pt_rec(1, 96), 96, 0, 64), 64) == 0 {
            caught = 1;
        }
        pt_ok(caught, 20);
        pt_n_canary = wadd(pt_n_canary, 1);
        pt_cp(pg, save, psz);
    }
    pf_w8(pg, psz, PF_HDR + 3, pf_r8(pg, psz, PF_HDR + 3) ^ 0x40);
    pt_ok(pf_fs_decode(pg, psz, out, ocap) == PF_BAD, 21);
    pt_cp(pg, save, psz);
    pf_w16(pg, psz, 4, wsub(pf_end(pg, psz), 1));
    pf_seal(pg, psz, 7);
    pt_ok(pf_fs_decode(pg, psz, out, ocap) == PF_BAD, 22);
    pt_n_canary = wadd(pt_n_canary, 2);
    pt_cp(pg, save, psz);
    pt_ok(pf_fs_decode(pg, psz, out, ocap) == n, 23);
    return 0;
}

var pt_psz: [u64; 3];

fn main() -> u64 {
    let seed = mv_argnum(1, 1);
    let rounds = mv_argnum(2, 6);
    kvr_seed(bufaddr(pt_rng), seed);
    mpt_init();
    pf_consts();
    pt_rand(bufaddr(pt_own), 32);
    pt_psz[0] = 512;
    pt_psz[1] = 4096;
    pt_psz[2] = 32768;
    let r = 0;
    while r < rounds && r < 1000000 fuel 1000000 {
        let si = 0;
        while si < 3 fuel 3 {
            let psz = pt_psz[si];
            let mode = 0;
            while mode < 4 fuel 4 {
                // sizes: empty, one, two, small, a few pages, many
                let k = 0;
                while k < 6 fuel 6 {
                    let want = 0;
                    if k == 1 {
                        want = 1;
                    } else if k == 2 {
                        want = 2;
                    } else if k == 3 {
                        want = 3 + pt_r() % 20;
                    } else if k == 4 {
                        want = 100 + pt_r() % 400;
                    } else if k == 5 {
                        want = 2000 + pt_r() % 3000;
                    }
                    let n = pt_gen(want, pt_r() % 2, (r + k) % 3);
                    let np = pt_fs_encode(n, psz, mode);
                    pt_n_fs_pages = wadd(pt_n_fs_pages, np);
                    pt_n_fs = wadd(pt_n_fs, pt_fs_check(n, psz, np, PT_OCAP));
                    pt_fs_lookups(n, psz, np);
                    if mode == 0 && np > 0 {
                        pt_fs_canary(psz, PT_OCAP);
                    }
                    if mode == 0 {
                        pt_fp(n, psz);
                    }
                    if mode == 1 && si == r % 3 {
                        // decoded leaves for the verifier: the FS round trip
                        pt_fs_check(n, psz, np, PT_OCAP);
                        pt_trie(n, 96, 0, 64, psz);
                    }
                    k = k + 1;
                }
                mode = mode + 1;
            }
            // accounts
            let na = pt_gen_acct(pt_r() % 300 + (si % 2));
            pt_fa(na, psz);
            if si == r % 3 {
                pt_trie(na, PF_AR, 1, PF_AR, psz);
            }
            si = si + 1;
        }
        r = r + 1;
    }
    // one-entry pages: seal after each single max-length entry and decode
    let n1 = pt_gen(50, 0, 1);
    let pg = pt_page(0, 512);
    let out = pt_outp(0, 4096);
    let own = bufaddr(pt_own);
    let i = 0;
    while i < n1 && i < 64 fuel 64 {
        let r1 = pt_rec(i, 96);
        pf_fs_init(pg, 512, own, i % 2);
        pt_ok(pf_fs_add(pg, 512, mpt_sl(r1, 96, 0, 32), mpt_sl(r1, 96, 32, 32)) == 1, 24);
        pf_seal(pg, 512, 9);
        let ok = 0;
        if pf_fs_decode(pg, 512, out, 4096) == 1 {
            ok = pt_eq(mpt_sl(out, 4096, 0, 64), mpt_sl(r1, 96, 0, 64), 64);
        }
        pt_ok(ok, 25);
        pt_ok(pf_used(pg, 512) == PF_HDR + 2 + 66, 26);
        i = i + 1;
    }
    // a full 512-byte page of max-length entries (66 bytes and a 2-byte
    // directory slot each, 464 bytes after the header): 6 fit, the 7th not
    pf_fs_init(pg, 512, own, 0);
    let i2 = 0;
    let added = 0;
    while i2 < 8 fuel 8 {
        // keys differing in byte 0: no shared prefix
        let r2 = pt_rec(i2, 96);
        pt_rand(mpt_sl(r2, 96, 1, 31), 31);
        pf_w8(r2, 96, 0, i2 * 16);
        added = wadd(added, pf_fs_add(pg, 512, mpt_sl(r2, 96, 0, 32), mpt_sl(r2, 96, 32, 32)));
        i2 = i2 + 1;
    }
    pt_ok(added == 6, 27);
    pt_word(0);
    pt_kv(1, pt_n_checks);
    pt_kv(2, pt_n_fail);
    pt_kv(3, pt_n_fs_pages);
    pt_kv(4, pt_n_fs);
    pt_kv(5, pt_n_fa);
    pt_kv(6, pt_n_fp);
    pt_kv(7, pt_n_tries);
    pt_kv(8, pt_n_tp);
    pt_kv(9, pt_n_canary);
    pt_kv(10, seed);
    pt_kv(11, rounds);
    mv_put('\n');
    mv_flush();
    if pt_n_fail != 0 {
        exit(1);
    }
    return 0;
}
