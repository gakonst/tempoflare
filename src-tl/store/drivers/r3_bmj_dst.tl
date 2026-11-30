// r3_bmj_dst.tl: store/r3.tl's generated branch encoder (r3_bmj, through
// r3_bmj_call) against its loop (r3_branch_loop), and its generated leaf
// encoder (r3_lmj, through r3_lmj_call) against r3_leaf_loop, byte for
// byte.
//
//   r3_bmj_dst SEED CASES CANARY
//
// Each case is a branch node in r3's pool: children in random positions
// (none, one, two, sixteen, or 3..15; first every position empty in turn
// beside 15 hashed children, and a 16-child branch with one inline
// reference of each length 1..32), each reference a hash (a0 and 32 bytes)
// or, in mixed cases, an inline one of the next length in 1..32 (so every
// length comes up); the reference slots of empty children hold garbage.
// The loop encodes it into its own slot; the node's 768 bytes are copied to
// the end of a mapped page whose next page is PROT_NONE (an over-read
// faults) and r3_bmj_call encodes that copy into a 640-byte slot holding a
// guard pattern outside [5, 537) and garbage inside. The encoder must
// return 0 exactly for a branch with an inline reference or fewer than two
// children, else the loop's length and bytes from its returned offset; the
// guard bytes must be unchanged after every call. CANARY 15 or 16 builds
// the encoder with a planted bug (store/r3.tl r3_bmj_build), which must be
// caught.
//
// Then CASES leaves: a random key, depth 1..64 (61..64 often), a value of
// 1 byte (under 80 or not), 2..55, 56..88 or 89..176 bytes (a two-unit
// leaf), its unit's bytes past the value garbage. r3_leaf_loop encodes it;
// its first 96 bytes are copied to the end of a page before a PROT_NONE
// page and r3_lmj_call encodes that copy into a slot holding a guard
// pattern outside [49, 169). The encoder must decline exactly the leaves
// deeper than 62 or with a value outside 2..55 bytes, else give the
// loop's length and bytes; the guard bytes must not change. CANARY 17 or
// 18 plants a bug in r3_lmj_build. Prints "r3_bmj_dst seed= cases= jit=
// loop= bad= leaves= ljit= lbad=" and exits 1 on any mismatch.
//
// Then CASES / 100 rounds of r3_bown over 1..512 branch jobs (some eref
// only, some branches with inline references the batch loop declines):
// once through the generated batch loop (r3_bbj) over one copy of the
// nodes and once through r3_bown's own loop over another; every node's
// 768 bytes (its own reference, length and dirty bit) must agree. CANARY
// 19 plants a bug in r3_bbj_build ("bbad=" counts the rounds that differ).

const BJ_PG = 65536;
const BJ_GUARD = 0xa5;

var bj_rng: u64;
var bj_arg: [u8; 64];
var bj_lb: [u8; 640];     // the loop's slot
var bj_jw: [u8; 640];     // the encoder's slot
var bj_pos: [u64; 16];
var bj_ilen: u64;         // the next inline reference's length - 1
var bj_words: [u8; 74] = "r3_bmj_dst seed=| cases=| jit=| loop=| bad=| leaves=| ljit=| lbad=| bbad=|";

// Word k of bj_words (up to its '|'), then v.
fn bj_say(k: u64, v: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 74 && w < k fuel 74 {
        if bj_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 74 && bj_words[i] != '|' fuel 74 {
        put(bj_words[i]);
        i = i + 1;
    }
    return put_num(v);
}

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte bj_arg; its length") fn bj_argv(i: u64) -> u64 {
    return argv(i, bj_arg, 0, 60);
}

fn bj_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = bj_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = bj_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

// 128 KiB mapped, its upper 64 KiB PROT_NONE: the readable lower half
// (mprotect returns 0).
@trusted("mmap(2) of 128 KiB (mmap halts when it fails) and mprotect(2) PROT_NONE of its upper 64 KiB: the lower BJ_PG bytes stay mapped") @span(return, BJ_PG) fn bj_guard() -> u64 {
    let pg = mmap(131072);
    return pg + mprotect(pg + BJ_PG, BJ_PG, 0);
}

@total fn bj_next() -> u64 {
    let z = wadd(bj_rng, 11400714819323198485);
    bj_rng = z;
    z = (z ^ (z >> 30)) ^ rotl(z, 17);
    z = z ^ (z >> 27) ^ rotl(z, 41);
    return z ^ (z >> 31);
}

// Branch xn (r3's node span): child i present (1) or not, its reference a
// hash (hl 33) or an inline one of length hl (bj_hl; bj_refs writes them).
var bj_hl: [u64; 16];

@span(xn, 768) fn bj_child(xn: u64, i: u64, present: u64, hl: u64) -> u64 {
    if i >= 16 || hl > 33 {
        return 0;
    }
    if present == 0 {
        store64(xn + 88 + (i << 3), 0);
        bj_hl[i] = 0;
        return 0;
    }
    store64(xn + 88 + (i << 3), 1 + (bj_next() & 1023));
    bj_hl[i] = hl;
    return 1;
}

// The references of branch xn's children, packed in nibble order from byte
// 216 (store/r3.tl: a slot per child present), every byte past them
// garbage, and the children present in header bits 48..63.
@span(xn, 768) fn bj_refs(xn: u64) -> u64 {
    let k = 216;
    while k < 768 fuel 552 {
        store8(xn + k, bj_next() & 255);
        k = k + 1;
    }
    let occ = 0;
    let s = 0;
    let i = 0;
    while i < 16 fuel 16 {
        if load64(xn + 88 + (i << 3)) != 0 && s < 16 {
            let r = xn + 216 + 34 * s;
            store8(r, bj_hl[i]);
            if bj_hl[i] == 33 {
                store8(r + 1, 0xa0);
            }
            occ = occ | (1 << i);
            s = s + 1;
        }
        i = i + 1;
    }
    store64(xn, (load64(xn) & 281474976710655) | (occ << 48));
    return 0;
}

// The next inline length, 1..32 in turn.
@total fn bj_inl() -> u64 {
    let l = (bj_ilen % 32) + 1;
    bj_ilen = wadd(bj_ilen, 1);
    return l;
}

// Case n into node id: returns 1 when every present reference is a hash and
// there are two children or more (the encoder must take it).
fn bj_make(id: u64, n: u64) -> u64 {
    let want = bj_make0(id, n);
    bj_refs(r3_nd(id));
    return want;
}

fn bj_make0(id: u64, n: u64) -> u64 {
    let xn = r3_nd(id);
    let i = 0;
    while i < 16 fuel 16 {
        bj_child(xn, i, 0, 0);
        i = i + 1;
    }
    let cnt = 0;
    let inl = 0;
    if n < 16 {
        // 15 hashed children, n empty
        i = 0;
        while i < 16 fuel 16 {
            if i != n {
                bj_child(xn, i, 1, 33);
            }
            i = i + 1;
        }
        return 1;
    }
    if n < 48 {
        // 16 children, child n % 16 inline of length n - 15
        i = 0;
        while i < 16 fuel 16 {
            if i == (n & 15) {
                bj_child(xn, i, 1, n - 15);
            } else {
                bj_child(xn, i, 1, 33);
            }
            i = i + 1;
        }
        return 0;
    }
    let sel = bj_next() & 7;
    cnt = 3 + bj_next() % 13;
    if sel == 0 {
        cnt = 0;
    } else if sel == 1 {
        cnt = 1;
    } else if sel == 2 {
        cnt = 2;
    } else if sel == 3 {
        cnt = 16;
    }
    let mixed = bj_next() & 1;
    // a random subset of cnt positions
    i = 0;
    while i < 16 fuel 16 {
        bj_pos[i] = i;
        i = i + 1;
    }
    i = 0;
    while i < 16 fuel 16 {
        let j = i + bj_next() % (16 - i);
        if j < 16 {
            let t = bj_pos[i];
            bj_pos[i] = bj_pos[j];
            bj_pos[j] = t;
        }
        i = i + 1;
    }
    i = 0;
    while i < cnt && i < 16 fuel 16 {
        let hl = 33;
        if mixed == 1 && (bj_next() & 1) == 1 {
            hl = bj_inl();
            inl = 1;
        }
        bj_child(xn, bj_pos[i] & 15, 1, hl);
        i = i + 1;
    }
    if inl == 0 && cnt >= 2 {
        return 1;
    }
    return 0;
}

var bj_njit: u64;
var bj_nloop: u64;

// Case n: 1 when the encoder and the loop agree and the guard held.
@span(g, BJ_PG, jw, 640) fn bj_case(id: u64, n: u64, g: u64, jw: u64) -> u64 {
    let want = bj_make(id, n);
    let s1 = r3_branch_loop(bufaddr(bj_lb), 640, 0, id);
    let l1 = r3_ml1;
    rlp_copy_from(g, BJ_PG, BJ_PG - 768, r3_pool(), R3_PB, r3_bo(id, 0), 768);
    let k = 0;
    while k < 640 fuel 640 {
        if k < 5 || k >= 537 {
            store8(jw + k, BJ_GUARD);
        } else {
            store8(jw + k, bj_next() & 255);
        }
        k = k + 1;
    }
    let rv = r3_bmj_call(mpt_sl(g, BJ_PG, BJ_PG - 768, 768), jw);
    let ok = 1;
    if want == 0 {
        bj_nloop = wadd(bj_nloop, 1);
        if rv != 0 {
            ok = 0;
        }
    } else {
        bj_njit = wadd(bj_njit, 1);
        let o = rv & 65535;
        let l = rv >> 16;
        if rv == 0 || (o != 5 && o != 6) || l != l1 || l1 > 600 || s1 > 40 {
            ok = 0;
        } else {
            k = 0;
            while k < l && k < 600 fuel 600 {
                if load8(jw + ((o + k) % 640)) != bj_lb[(s1 + k) % 640] {
                    ok = 0;
                }
                k = k + 1;
            }
        }
    }
    k = 0;
    while k < 640 fuel 640 {
        if (k < 5 || k >= 537) && load8(jw + k) != BJ_GUARD {
            ok = 0;
        }
        k = k + 1;
    }
    return ok;
}

var bj_lj: u64;

// Leaf case n: 1 when r3_lmj_call and r3_leaf_loop agree and the guard
// held.
@span(g, BJ_PG, jw, 640) fn bj_leaf(n: u64, g: u64, jw: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        r3_kw[j] = bj_next();
        j = j + 1;
    }
    j = 0;
    while j < 256 fuel 256 {
        r3_vb[j] = bj_next() & 255;
        j = j + 1;
    }
    let d = 1 + bj_next() % 64;
    if (bj_next() & 3) == 0 {
        d = 61 + (bj_next() & 3);
    }
    let sel = bj_next() & 7;
    let vl = 2 + bj_next() % 54;
    if sel == 0 {
        vl = 1;
    } else if sel == 1 {
        vl = 56 + bj_next() % 33;
    } else if sel == 2 {
        vl = 89 + bj_next() % 88;
    }
    let id = r3_new_leaf(vl);
    let s1 = r3_leaf_loop(bufaddr(bj_lb), 640, 0, id, d);
    let l1 = r3_ml1;
    rlp_copy_from(g, BJ_PG, BJ_PG - 96, r3_pool(), R3_PB, r3_bo(id, 0), 96);
    r3_free(id);
    let k = 0;
    while k < 640 fuel 640 {
        if k < 49 || k >= 169 {
            store8(jw + k, BJ_GUARD);
        } else {
            store8(jw + k, bj_next() & 255);
        }
        k = k + 1;
    }
    let rv = r3_lmj_call(mpt_sl(g, BJ_PG, BJ_PG - 96, 96), jw, d);
    let ok = 1;
    if d > 62 || vl < 2 || vl > 55 {
        if rv != 0 {
            ok = 0;
        }
    } else {
        bj_lj = wadd(bj_lj, 1);
        let o = rv & 65535;
        let l = rv >> 16;
        if rv == 0 || (o != 76 && o != 77) || l != l1 || l1 > 300 || s1 > 300 {
            ok = 0;
        } else {
            k = 0;
            while k < l && k < 300 fuel 300 {
                if load8(jw + ((o + k) % 640)) != bj_lb[(s1 + k) % 640] {
                    ok = 0;
                }
                k = k + 1;
            }
        }
    }
    k = 0;
    while k < 640 fuel 640 {
        if (k < 49 || k >= 169) && load8(jw + k) != BJ_GUARD {
            ok = 0;
        }
        k = k + 1;
    }
    return ok;
}

var bj_ida: [u64; 512];
var bj_idb: [u64; 512];

// Round n of r3_bown: 1 when the batch loop and r3_bown's own loop leave
// every node alike.
fn bj_batch(n: u64) -> u64 {
    let k = 1 + bj_next() % 512;
    if (n & 3) == 0 {
        k = 512;
    }
    let i = 0;
    while i < k && i < 512 fuel 512 {
        if bj_ida[i] == 0 {
            bj_ida[i] = r3_new(R3Kind.Branch);
            bj_idb[i] = r3_new(R3Kind.Branch);
        }
        let a = bj_ida[i];
        // mostly full, hashed branches (the batch loop's case)
        let c = 48 + bj_next() % 4096;
        if (bj_next() & 7) == 0 {
            c = bj_next() % 48;
        }
        bj_make(a, c);
        let an = r3_nd(a);
        store64(an, R3Kind.Branch | 256 | (R3_NONE << 16) | ((bj_next() % 60) << 24));
        rlp_copy_from(r3_pool(), R3_PB, r3_bo(bj_idb[i], 0), r3_pool(), R3_PB, r3_bo(a, 0), 768);
        let e = 0;
        if (bj_next() & 7) == 0 {
            e = 1;
        }
        r3_bsn[i] = a;
        r3_bsd[i] = 1 | (e << 8) | (1 << 16);
        i = i + 1;
    }
    r3_mn = 0;
    r3_bown(0, k);
    i = 0;
    while i < k && i < 512 fuel 512 {
        r3_bsn[i] = bj_idb[i];
        i = i + 1;
    }
    let bb = r3_bbj;
    r3_bbj = 0;
    r3_mn = 0;
    r3_bown(0, k);
    r3_bbj = bb;
    let ok = 1;
    i = 0;
    while i < k && i < 512 fuel 512 {
        let an2 = r3_nd(bj_ida[i]);
        let bn2 = r3_nd(bj_idb[i]);
        let o = 0;
        while o < 768 fuel 768 {
            if load8(an2 + o) != load8(bn2 + o) {
                ok = 0;
            }
            o = o + 1;
        }
        i = i + 1;
    }
    return ok;
}

fn main() -> u64 {
    bj_rng = bj_num(1, 1);
    let cases = bj_num(2, 20000);
    let canary = bj_num(3, 0);
    r3_config(canary, 0);
    r3_bmj = r3_bmj_build();
    r3_lmj = r3_lmj_build();
    r3_bbj = r3_bbj_build();
    keccak_use_jit();
    let g = bj_guard();
    let id = r3_new(R3Kind.Branch);
    let bad = 0;
    let n = 0;
    while n < cases && n < 100000000 fuel 100000000 {
        if bj_case(id, n, g, mpt_sl(bufaddr(bj_jw), 640, 0, 640)) == 0 {
            bad = wadd(bad, 1);
        }
        n = n + 1;
    }
    bj_say(0, bj_num(1, 1));
    bj_say(1, cases);
    bj_say(2, bj_njit);
    bj_say(3, bj_nloop);
    bj_say(4, bad);
    let lbad = 0;
    n = 0;
    while n < cases && n < 100000000 fuel 100000000 {
        if bj_leaf(n, g, mpt_sl(bufaddr(bj_jw), 640, 0, 640)) == 0 {
            lbad = wadd(lbad, 1);
        }
        n = n + 1;
    }
    bj_say(5, cases);
    bj_say(6, bj_lj);
    bj_say(7, lbad);
    bad = wadd(bad, lbad);
    let bbad = 0;
    n = 0;
    while n < cases / 100 && n < 1000000 fuel 1000000 {
        if bj_batch(n) == 0 {
            bbad = wadd(bbad, 1);
        }
        n = n + 1;
    }
    bj_say(8, bbad);
    bad = wadd(bad, bbad);
    put(10);
    flush();
    if bad != 0 {
        exit(1);
    }
    return 0;
}
