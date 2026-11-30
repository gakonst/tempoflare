// The xe state interface's own checks (src-tl/xe/xe_st.tl), against a
// model: the key table under random interns, frees, revivals and reclaims
// (a kid is stable until its free block is committed, reused only after,
// never shared by two live keys; the index finds every live key after any
// churn; a new key's entry is pending, with its kind read right, until
// the owner's xk_hseal, which hashes exactly the pending kids (a revived
// kid keeps its state, a reclaimed pending kid leaves the list) and after
// which its hashed keys are keccak's; a slot's write-set entry carries
// its r3 trie key's first nibble, keccak(slot)'s, once its kid is sealed,
// and none while it is pending (counted: xw_uncarried), in L and in a
// forked shard reading the shared table), and the write set: a block's
// range from the owner's entries and shard slices filled by forked
// processes, in order, with old values and word 0 (its nibble) copied
// through; an owner call in a forked child halts (exit 93). Mode 2: the index's probe
// cap, on a cluster of 9 keys of one home cell in a small table: the first
// 8 interned, the 9th refused until one of them is reclaimed.
//
//   xe_st [seed] [ops] [mode]
// Prints one summary line; exit 0 iff no mismatch.

const XT_NA = 16;
const XT_NS = 64;
const XT_NU = 1040;       // XT_NA * (XT_NS + 1): slot keys, then one account key per address
// kids: one counter and one free stack (xe_st.tl), 4x the keys
const XT_KCAP = 4096;
const XT_NAS = 1024;      // XT_NA * XT_NS

var xt_rng: [u8; 8];
var xt_addr: [u8; 320];   // XT_NA x 20
var xt_slot: [u8; 2048];  // XT_NS x 32
var xt_zero: [u8; 32];
var xt_kid: [u64; 1040];  // the model: the key's kid, 0 when xe holds none
var xt_fb: [u64; 1040];   // its freed block, 0 when live or none
var xt_pd: [u64; 1040];   // 1 while its kid is pending (interned, not sealed)
var xt_npd: u64;          // the model's pending kids
var xt_seals: u64;
var xt_owner: [u64; 4096]; // kid -> u + 1 (0: free)
var xt_h: [u8; 32];
var xt_v: [u8; 32];
var xt_o: [u8; 32];
var xt_bad: u64;
var xt_ops: u64;
var xt_reused: u64;
var xt_revived: u64;
var xt_recl: u64;
var xt_preclaimed: u64;   // pending kids reclaimed before a seal
var xt_se: [u8; 128];     // a scratch shard entry (xw_se_set)
var xt_unc: u64;          // the model's slot entries with no nibble (pending kids)
var xt_forkpend: u64;     // pending kids when the forked shard checked them

fn xt_fail(what: u64, a: u64, b: u64) -> u64 {
    if xt_bad < 10 {
        mv_put('M'); mv_put(' ');
        mv_num(what); mv_put(' ');
        mv_num(a); mv_put(' ');
        mv_num(b); mv_put(10);
    }
    xt_bad = wadd(xt_bad, 1);
    return 0;
}

@pre(n > 0) fn xt_below(n: u64) -> u64 {
    return kvr_below(bufaddr(xt_rng), n);
}

@span(return, 20) @pre(a < XT_NA) fn xt_ap(a: u64) -> u64 {
    return bufaddr(xt_addr) + 20 * a;
}

@span(return, 32) @pre(s < XT_NS) fn xt_sp(s: u64) -> u64 {
    return bufaddr(xt_slot) + 32 * s;
}

// Key u's address, slot (zero for an account) and kind.
@pre(u < XT_NU) fn xt_a(u: u64) -> u64 { return u / (XT_NS + 1); }
@pre(u < XT_NU) fn xt_kind(u: u64) -> XsKind {
    if u % (XT_NS + 1) == XT_NS {
        return XsKind.ABal;
    }
    return XsKind.Slot;
}
@span(return, 32) @pre(u < XT_NU) fn xt_slotp(u: u64) -> u64 {
    let s = u % (XT_NS + 1);
    if s >= XT_NS {
        return bufaddr(xt_zero);
    }
    return xt_sp(s);
}

@span(a, 32, b, 32) fn xt_eq32(a: u64, b: u64) -> u64 {
    if load64(a) == load64(b) && load64(a + 8) == load64(b + 8) && load64(a + 16) == load64(b + 16) && load64(a + 24) == load64(b + 24) {
        return 1;
    }
    return 0;
}

@trusted("raw syscall: fork; 0 in the child, the child's pid in the parent") fn xt_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}

var xt_st: [u8; 8];
// The exit status of child pid (wait4), 255 when it was signalled.
@trusted("raw syscall: wait4 into the 8-byte xt_st") fn xt_wait(pid: u64) -> u64 {
    syscall6(61, pid, bufaddr(xt_st), 0, 0, 0, 0);
    let s = load64(bufaddr(xt_st)) & 4294967295;
    if s & 127 != 0 {
        return 255;
    }
    return (s >> 8) & 255;
}

// 1 when key u's shard entry (xw_se_set into a scratch slot) carries the
// right nibble in word 0: a sealed slot's keccak(slot)[0] >> 4, plus 1; a
// pending slot's 0, not carried, counted (xw_uncarried); an account's 0.
@pre(u < XT_NU) fn xt_nib_ok(u: u64, kid: u64) -> u64 {
    let k = xt_kind(u);
    if xw_se_set(bufaddr(xt_se), kid, k, bufaddr(xt_v), bufaddr(xt_o)) != 0 {
        return 0;
    }
    let kk = load64(bufaddr(xt_se));
    if (kk & 4294967295) != kid || ((kk >> 32) & 255) != k {
        return 0;
    }
    let nb = kk >> XS_W_NIB_SHIFT;
    if k != XsKind.Slot {
        if nb != 0 {
            return 0;
        }
        return 1;
    }
    if xk_hsealed(kid) == 0 {
        xt_unc = wadd(xt_unc, 1);
        if nb != 0 || xw_uncarried() != xt_unc {
            return 0;
        }
        return 1;
    }
    keccak256(xt_slotp(u), 32, bufaddr(xt_h));
    if nb != (xt_h[0] >> 4) + 1 || xw_uncarried() != xt_unc {
        return 0;
    }
    return 1;
}

// 1 when kid's hashed keys are key u's: keccak(addr), and keccak(slot) for
// a slot (zero for an account).
@pre(u < XT_NU) fn xt_hashed_ok(u: u64, kid: u64) -> u64 {
    keccak256(xt_ap(xt_a(u)), 20, bufaddr(xt_h));
    if xt_eq32(bufaddr(xt_h), xk_hown(kid)) == 0 {
        return 0;
    }
    if xt_kind(u) == XsKind.Slot {
        keccak256(xt_slotp(u), 32, bufaddr(xt_h));
    } else {
        xs_zero32(bufaddr(xt_h));
    }
    if xt_eq32(bufaddr(xt_h), xk_hslot(kid)) == 0 {
        return 0;
    }
    return 1;
}

// The owner seals: exactly the model's pending kids are hashed, each then
// sealed with keccak's hashed keys, and nothing is left pending.
fn xt_seal() -> u64 {
    let o = xs_own(8);
    let s0 = xk_stat(3);
    let got = xk_hseal(o);
    xt_seals = wadd(xt_seals, 1);
    if got != xt_npd || xk_pending() != 0 || xk_stat(3) != wadd(s0, got) {
        xt_fail(70, got, xt_npd);
    }
    let u = 0;
    while u < XT_NU fuel 1040 {
        let kid = xt_kid[u];
        if xt_pd[u] == 1 {
            if kid == 0 || xk_hsealed(kid) != 1 || xk_kind(kid) != xt_kind(u) || xt_hashed_ok(u, kid) == 0 || xt_nib_ok(u, kid) == 0 {
                xt_fail(71, u, kid);
            }
            xt_pd[u] = 0;
        } else if kid != 0 && xk_hsealed(kid) != 1 {
            xt_fail(72, u, kid);
        }
        u = u + 1;
    }
    xt_npd = 0;
    return 0;
}

// Every live key's hashed keys (after a seal).
fn xt_hashed_all() -> u64 {
    let u = 0;
    while u < XT_NU fuel 1040 {
        let kid = xt_kid[u];
        if kid != 0 && (xk_hsealed(kid) != 1 || xt_hashed_ok(u, kid) == 0) {
            xt_fail(73, u, kid);
        }
        u = u + 1;
    }
    return 0;
}

// Every key xe holds: its entry's nibble (sealed: keccak's; pending:
// none, counted).
fn xt_nibs() -> u64 {
    let u = 0;
    while u < XT_NU fuel 1040 {
        let kid = xt_kid[u];
        if kid != 0 && xt_nib_ok(u, kid) == 0 {
            xt_fail(16, u, kid);
        }
        u = u + 1;
    }
    return 0;
}

// The same from a forked process (a shard: no owner handle), which reads
// the shared key table: exit 0 when every nibble is right.
fn xt_nibs_fork() -> u64 {
    xt_forkpend = xt_npd;
    let pid = xt_fork();
    if pid == 0 {
        let b0 = xt_bad;
        xt_nibs();
        if xt_bad != b0 {
            exit(1);
        }
        exit(0);
    }
    let st = xt_wait(pid);
    if st != 0 {
        xt_fail(19, st, 0);
    }
    return 0;
}

// Intern key u and check it against the model.
@pre(u < XT_NU) fn xt_intern(n: u64, u: u64) -> u64 {
    let o = xs_own(1);
    let a = xt_a(u);
    let kid = xk_intern(o, xt_ap(a), xt_slotp(u), xt_kind(u));
    if kid == 0 || kid >= XT_KCAP {
        return xt_fail(1, u, kid);
    }
    if xt_kid[u] != 0 {
        if kid != xt_kid[u] {
            return xt_fail(2, u, kid);
        }
        if xt_fb[u] != 0 {
            xt_revived = wadd(xt_revived, 1);
        }
        xt_fb[u] = 0;
        // a revival (or a second intern) keeps the kid's state
        if xk_hsealed(kid) != 1 - xt_pd[u] || xk_kind(kid) != xt_kind(u) || xk_pending() != xt_npd {
            return xt_fail(5, u, kid);
        }
        return 0;
    }
    if xt_owner[kid] != 0 {
        return xt_fail(3, u, kid);
    }
    if xk_freed(kid) != 0 || xk_kind(kid) != xt_kind(u) {
        return xt_fail(4, u, kid);
    }
    // a new key: pending until the seal, its kind read through the bit
    xt_pd[u] = 1;
    xt_npd = wadd(xt_npd, 1);
    if xk_hsealed(kid) != 0 || xk_pending() != xt_npd {
        return xt_fail(6, u, kid);
    }
    if xt_eq32(xt_slotp(u), xk_slot(kid)) == 0 {
        return xt_fail(6, u, kid);
    }
    if load64(xk_addr(kid)) != load64(xt_ap(a)) {
        return xt_fail(7, u, kid);
    }
    // pending: its slot entry carries no nibble (counted)
    if xt_nib_ok(u, kid) == 0 {
        return xt_fail(15, u, kid);
    }
    xt_kid[u] = kid;
    xt_owner[kid] = u + 1;
    return 0;
}

@pre(u < XT_NU) fn xt_free(n: u64, u: u64) -> u64 {
    let kid = xt_kid[u];
    if kid == 0 || xt_fb[u] != 0 {
        return 0;
    }
    let o = xs_own(2);
    if xk_free(o, kid, n) != 0 {
        return xt_fail(8, u, kid);
    }
    xt_fb[u] = n;
    return 0;
}

// The watermark moves to c: reclaim, then every key freed at or before c
// is gone from the index and its kid is free; later ones still found.
fn xt_reclaim(c: u64) -> u64 {
    let o = xs_own(3);
    xs_set_committed(o, c);
    let got = xk_reclaim(o, c);
    xt_recl = wadd(xt_recl, got);
    let u = 0;
    let want = 0;
    while u < XT_NU fuel 1040 {
        let kid = xt_kid[u];
        let a = xt_a(u);
        if kid != 0 && xt_fb[u] != 0 && xt_fb[u] <= c {
            if xk_find(o, xt_ap(a), xt_slotp(u), xt_kind(u)) != 0 {
                xt_fail(9, u, kid);
            }
            if kid < XT_KCAP {
                xt_owner[kid] = 0;
            }
            if xt_pd[u] == 1 {
                xt_pd[u] = 0;
                xt_npd = wsub(xt_npd, 1);
                xt_preclaimed = wadd(xt_preclaimed, 1);
            }
            xt_kid[u] = 0;
            xt_fb[u] = 0;
            want = wadd(want, 1);
        } else if kid != 0 {
            if xk_find(o, xt_ap(a), xt_slotp(u), xt_kind(u)) != kid {
                xt_fail(10, u, kid);
            }
            if xt_fb[u] != 0 && xk_reusable(kid, c) != 0 {
                xt_fail(11, u, kid);
            }
        } else if xk_find(o, xt_ap(a), xt_slotp(u), xt_kind(u)) != 0 {
            xt_fail(12, u, 0);
        }
        u = u + 1;
    }
    if want != got {
        xt_fail(13, want, got);
    }
    if xk_pending() != xt_npd {
        xt_fail(17, xk_pending(), xt_npd);
    }
    return 0;
}

fn xt_keys(ops: u64) -> u64 {
    let n = 1;
    let i = 0;
    let lag = 3;
    while i < ops && i < 100000000 fuel 100000000 {
        let r = xt_below(100);
        let u = xt_below(XT_NU);
        if u >= XT_NU {
            u = 0;
        }
        if r < 55 {
            let k0 = xt_kid[u];
            xt_intern(n, u);
            if k0 == 0 && xk_stat(1) > 0 {
                xt_reused = wadd(xt_reused, 1);
            }
        } else if r < 87 {
            xt_free(n, u);
        } else if r < 90 {
            xt_seal();
        } else {
            n = wadd(n, 1);
            if n > lag {
                xt_reclaim(n - lag);
            }
        }
        xt_ops = wadd(xt_ops, 1);
        i = i + 1;
        if i == ops / 2 {
            xt_nibs();
        }
    }
    xt_nibs();
    // a forked child reads the same nibbles (once, after the loop: one
    // child, so mem0 bounds the test's process tree)
    xt_nibs_fork();
    xt_seal();
    xt_hashed_all();
    xt_reclaim(n);
    if xk_stat(1) != xt_recl {
        xt_fail(14, xk_stat(1), xt_recl);
    }
    if xt_preclaimed == 0 || xt_revived == 0 || xt_unc == 0 || (ops >= 1000 && xt_forkpend == 0) {
        xt_fail(18, xt_preclaimed, xt_revived);
    }
    return 0;
}

// Value word i: bytes 0..23 zero, then i big-endian; and back.
@span(p, 32) fn xt_word(p: u64, i: u64) -> u64 {
    xs_zero32(p);
    let k = 0;
    while k < 8 fuel 8 {
        store8(p + 31 - k, (i >> (8 * k)) & 255);
        k = k + 1;
    }
    return 0;
}

@span(p, 32) fn xt_wv(p: u64) -> u64 {
    let v = 0;
    let k = 0;
    while k < 8 fuel 8 {
        v = (v << 8) | load8(p + 24 + k);
        k = k + 1;
    }
    return v;
}

// Shard s, a forked child with its own role (2 + s): for every block n of
// blocks, m entries (kid 1 + (s * 31 + j) % 1000, value n * 1000000 + s *
// 1000 + j, old value its complement) published as one batch on its ring
// xt_q[s] (xe_ring.tl). The parent takes them block by block.
var xt_q: [u64; 3];
fn xt_shard(s: u64, blocks: u64) -> u64 {
    if s >= 3 {
        return 1;
    }
    xq_set_role(2 + s);
    let p = xq_prod(xt_q[s], 3);
    let n = 1;
    while n <= blocks && n < 1000 fuel 1000 {
        let m = 5 + (n * 7 + s * 3) % 40;
        let f = xq_reserve(p, m);
        if f == 0 {
            return 1;
        }
        if xq_free_n(f) < m {
            xq_pub(p, f, 0);
            return 1;
        }
        let j = 0;
        while j < m fuel 64 {
            xt_word(bufaddr(xt_v), wadd(wmul(n, 1000000), wadd(wmul(s, 1000), j)));
            xt_word(bufaddr(xt_o), wsub(0, j));
            xw_se_set(xq_slot(p, f, j, XS_SLE), 1 + (wadd(wmul(s, 31), j)) % 1000, XsKind.Slot, bufaddr(xt_v), bufaddr(xt_o));
            j = j + 1;
        }
        xq_pub(p, f, m);
        n = n + 1;
    }
    return 0;
}

fn xt_ws(blocks: u64) -> u64 {
    // the shards run once, each publishing every block's batch
    let s0 = 0;
    while s0 < 3 fuel 3 {
        let pid = xt_fork();
        if pid == 0 {
            exit(xt_shard(s0, blocks));
        }
        let st = xt_wait(pid);
        if st != 0 {
            xt_fail(22, 0, st);
        }
        s0 = s0 + 1;
    }
    let n = 1;
    while n <= blocks fuel 1000 {
        let o = xs_own(4);
        let b = xw_begin(o, n);
        if b == 0 {
            xt_fail(20, n, 0);
            return 0;
        }
        let off = xw_off();
        // the owner's own entries first: kid 1000 + n, old value n
        xt_word(bufaddr(xt_v), n);
        xt_word(bufaddr(xt_o), wadd(n, 7));
        if xw_put(b, 1000 + n, XsKind.ABal, bufaddr(xt_v), bufaddr(xt_o)) != 0 {
            xt_fail(21, n, 0);
        }
        let s = 0;
        while s < 3 fuel 3 {
            let m = 5 + (n * 7 + s * 3) % 40;
            let c = xq_cons(xt_q[s], 4);
            if xq_avail(c) < m {
                xt_fail(23, n, xq_avail(c));
            }
            if xw_take(b, c, m) != m {
                xt_fail(24, n, s);
            }
            s = s + 1;
        }
        let cnt = xw_end(b);
        // check the range: the owner's entry, then each slice in order
        let i = off;
        if xw_kid(i) != 1000 + n || xw_kind(i) != XsKind.ABal || xt_wv(xw_val(i)) != n || xt_wv(xw_oldp(i)) != n + 7 {
            xt_fail(25, n, i);
        }
        i = wadd(i, 1);
        s = 0;
        while s < 3 fuel 3 {
            let m = 5 + (n * 7 + s * 3) % 40;
            let j = 0;
            while j < m fuel 64 {
                let v = wadd(wmul(n, 1000000), wadd(wmul(s, 1000), j));
                let kid = 1 + (wadd(wmul(s, 31), j)) % 1000;
                if xw_kid(i) != kid || xt_wv(xw_val(i)) != v || xt_wv(xw_oldp(i)) != wsub(0, j) {
                    xt_fail(26, n, i);
                }
                // word 0 copied through: the nibble the shard read
                if xw_kind(i) != XsKind.Slot || xw_nib(i) != load8(xk_ent(kid) + XS_K_NIB) {
                    xt_fail(29, n, i);
                }
                i = wadd(i, 1);
                j = j + 1;
            }
            s = s + 1;
        }
        if i != wadd(off, cnt) {
            xt_fail(27, n, cnt);
        }
        // blocks commit two behind: release their ranges
        if n % 2 == 0 {
            let o2 = xs_own(5);
            if xw_release(o2, off) != 0 {
                xt_fail(28, n, off);
            }
        }
        n = n + 1;
    }
    return 0;
}

// Footprints: n entries in the gen0 layout interned in one call; every kid
// is the key's own, a second call gives the same kids, flags come along.
var xt_fp: [u8; 6144];
var xt_fk: [u8; 384];
@span(return, 128) @pre(i < 48) fn xt_fpe(i: u64) -> u64 { return bufaddr(xt_fp) + 128 * i; }
@span(e, 128) @pre(u < XT_NAS) fn xt_fpset(e: u64, u: u64, f: u64) -> u64 {
    xs_cp32(e, xt_sp(u % XT_NS));
    xs_cp20(e + 32, xt_ap(u / XT_NS));
    store64(e + 56, f);
    return 0;
}

@span(e, 128) fn xt_fpfind(e: u64) -> u64 {
    let o = xs_own(7);
    return xk_find(o, e + 32, e, XsKind.Slot);
}

fn xt_footprint() -> u64 {
    let o = xs_own(6);
    let n = 40;
    let i = 0;
    while i < 40 fuel 40 {
        let u = xt_below(XT_NAS);
        if u >= XT_NAS {
            u = 0;
        }
        xt_fpset(xt_fpe(i), u, (i & 3) | 8);
        i = i + 1;
    }
    if xk_intern_fp(o, bufaddr(xt_fp), 40, bufaddr(xt_fk)) != n {
        return xt_fail(50, 0, 0);
    }
    i = 0;
    while i < 40 fuel 40 {
        let k = load64(bufaddr(xt_fk) + 8 * i);
        if k >> 32 != ((i & 3) | 8) {
            xt_fail(51, i, k);
        }
        if xt_fpfind(xt_fpe(i)) != k & 4294967295 {
            xt_fail(52, i, k);
        }
        i = i + 1;
    }
    xk_hseal(o);
    if xk_pending() != 0 {
        xt_fail(53, xk_pending(), 0);
    }
    return 0;
}

// An owner call in a forked child halts with XS_HALT.
fn xt_child_owner() -> u64 {
    let pid = xt_fork();
    if pid == 0 {
        let o = xs_own(99);
        xs_set_committed(o, 1);
        exit(0);
    }
    let st = xt_wait(pid);
    if st != XS_HALT {
        xt_fail(30, st, 0);
    }
    return 0;
}

// Mode 1: the regions opened for a role (xs_open_as), adopted by the
// forked process with that role and by no other; the opener owns nothing.
fn xt_adopt() -> u64 {
    if xs_plan(XT_KCAP, 1024) != 0 || xm_open(XO_POP) != 0 {
        return xt_fail(60, 0, 0);
    }
    if xs_open_as(XT_KCAP, 1024, 5) != 0 {
        return xt_fail(61, 0, 0);
    }
    if xs_adopt(1) == 0 || xs_isown() != 0 {
        xt_fail(62, 0, 0);
    }
    xq_roleinit();
    let pid = xt_fork();
    if pid == 0 {
        xq_set_role(5);
        if xs_adopt(2) != 0 {
            exit(3);
        }
        if xs_adopt(3) == 0 {
            exit(4);
        }
        let o = xs_own(4);
        if xk_intern(o, xt_ap(0), xt_sp(0), XsKind.Slot) == 0 {
            exit(5);
        }
        exit(0);
    }
    let st = xt_wait(pid);
    if st != 0 {
        xt_fail(63, st, 0);
    }
    let p2 = xt_fork();
    if p2 == 0 {
        xq_set_role(6);
        if xs_adopt(5) == 0 {
            exit(6);
        }
        let o = xs_own(6);
        xs_set_committed(o, 1);
        exit(0);
    }
    let s2 = xt_wait(p2);
    if s2 != XS_HALT {
        xt_fail(64, s2, 0);
    }
    if xk_stat(0) != 1 {
        xt_fail(65, xk_stat(0), 0);
    }
    mv_put('a'); mv_put('d'); mv_put('o'); mv_put('p'); mv_put('t'); mv_put(' '); mv_num(xt_bad); mv_put(10);
    mv_flush();
    if xt_bad != 0 {
        return 1;
    }
    return 0;
}

// Mode 2: the probe cap. In a table of 1024 kids (8192 index cells), 9
// slot keys of one address whose index homes are the same cell: the first
// 8 take that cell and the 7 after it, the 9th finds no free cell within
// XS_PMAX and is refused (and not found); once one of the 8 is freed and
// reclaimed (pending still: it leaves the pending list) the 9th takes a
// cell. Every key is found, and after a seal each kid's hashed keys are
// keccak's. Then a revival keeps a kid's state: an account interned
// (pending), freed and interned again is still pending; sealed, freed and
// interned again, still sealed.
var xt_cs: [u8; 320];     // the cluster's slots, 10 x 32
var xt_ck: [u64; 10];
@span(return, 32) @pre(j < 10) fn xt_csp(j: u64) -> u64 {
    return bufaddr(xt_cs) + 32 * j;
}

fn xt_cap() -> u64 {
    if xs_plan(1024, 1024) != 0 || xm_open(XO_POP) != 0 || xs_open(1024, 1024) != 0 {
        return xt_fail(80, 0, 0);
    }
    xq_set_role(1);
    let a = xt_ap(0);
    let m = 8 * 1024 - 1;
    let home = 0;
    let got = 0;
    let t = 0;
    while got < 9 && t < 10000000 fuel 10000000 {
        let p = xt_csp(got);
        let w = 0;
        while w < 4 fuel 4 {
            store64(p + 8 * w, kvr_next(bufaddr(xt_rng)));
            w = w + 1;
        }
        let hm = xk_hash(a, p, XsKind.Slot) & m;
        if got == 0 {
            home = hm;
            got = 1;
        } else if hm == home {
            got = got + 1;
        }
        t = t + 1;
    }
    if got < 9 {
        return xt_fail(81, got, t);
    }
    let o = xs_own(9);
    let j = 0;
    while j < 8 fuel 8 {
        xt_ck[j] = xk_intern(o, a, xt_csp(j), XsKind.Slot);
        if xt_ck[j] == 0 {
            xt_fail(82, j, 0);
        }
        j = j + 1;
    }
    let o2 = xs_own(10);
    if xk_intern(o2, a, xt_csp(8), XsKind.Slot) != 0 || xk_find(o2, a, xt_csp(8), XsKind.Slot) != 0 {
        xt_fail(83, 0, 0);
    }
    if xk_pending() != 8 {
        xt_fail(84, xk_pending(), 0);
    }
    // key 3 leaves (block 1), still pending: reclaimed, it leaves the list
    if xk_free(o2, xt_ck[3], 1) != 0 {
        xt_fail(85, 0, 0);
    }
    xs_set_committed(o2, 1);
    if xk_reclaim(o2, 1) != 1 || xk_pending() != 7 || xk_find(o2, a, xt_csp(3), XsKind.Slot) != 0 {
        xt_fail(86, xk_pending(), 0);
    }
    xt_ck[8] = xk_intern(o2, a, xt_csp(8), XsKind.Slot);
    if xt_ck[8] == 0 {
        xt_fail(87, 0, 0);
    }
    j = 0;
    while j < 9 fuel 9 {
        let k = xk_find(o2, a, xt_csp(j), XsKind.Slot);
        if j == 3 {
            if k != 0 {
                xt_fail(88, j, k);
            }
        } else if k != xt_ck[j] {
            xt_fail(88, j, k);
        }
        j = j + 1;
    }
    if xk_hseal(o2) != 8 || xk_pending() != 0 {
        xt_fail(89, 0, 0);
    }
    j = 0;
    while j < 9 fuel 9 {
        if j != 3 {
            let k = xt_ck[j];
            keccak256(a, 20, bufaddr(xt_h));
            if xk_hsealed(k) != 1 || xt_eq32(bufaddr(xt_h), xk_hown(k)) == 0 {
                xt_fail(90, j, k);
            }
            keccak256(xt_csp(j), 32, bufaddr(xt_h));
            xw_se_set(bufaddr(xt_se), k, XsKind.Slot, bufaddr(xt_v), bufaddr(xt_o));
            if xt_eq32(bufaddr(xt_h), xk_hslot(k)) == 0 || (load64(bufaddr(xt_se)) >> XS_W_NIB_SHIFT) != (xt_h[0] >> 4) + 1 {
                xt_fail(91, j, k);
            }
        }
        j = j + 1;
    }
    // a revival keeps the kid's state: pending, then (after a seal) sealed
    let kz = xk_intern(o2, xt_ap(1), bufaddr(xt_zero), XsKind.ABal);
    if kz == 0 || xk_hsealed(kz) != 0 || xk_pending() != 1 || xk_kind(kz) != XsKind.ABal {
        xt_fail(92, kz, xk_pending());
    }
    if xk_free(o2, kz, 2) != 0 || xk_intern(o2, xt_ap(1), bufaddr(xt_zero), XsKind.ABal) != kz || xk_hsealed(kz) != 0 || xk_pending() != 1 {
        xt_fail(93, kz, xk_pending());
    }
    keccak256(xt_ap(1), 20, bufaddr(xt_h));
    if xk_hseal(o2) != 1 || xk_hsealed(kz) != 1 || xt_eq32(bufaddr(xt_h), xk_hown(kz)) == 0 || xt_eq32(bufaddr(xt_zero), xk_hslot(kz)) == 0 {
        xt_fail(94, kz, 0);
    }
    if xk_free(o2, kz, 3) != 0 || xk_intern(o2, xt_ap(1), bufaddr(xt_zero), XsKind.ABal) != kz || xk_hsealed(kz) != 1 || xk_pending() != 0 {
        xt_fail(95, kz, xk_pending());
    }
    mv_put('c'); mv_put('a'); mv_put('p'); mv_put(' '); mv_num(t); mv_put(' '); mv_num(xt_bad); mv_put(10);
    mv_flush();
    if xt_bad != 0 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    let seed = mv_argnum(1, 1);
    let ops = mv_argnum(2, 200000);
    kvr_seed(bufaddr(xt_rng), seed);
    let i = 0;
    while i < 320 fuel 320 {
        xt_addr[i] = kvr_next(bufaddr(xt_rng)) & 255;
        i = i + 1;
    }
    i = 0;
    while i < 2048 fuel 2048 {
        xt_slot[i] = kvr_next(bufaddr(xt_rng)) & 255;
        i = i + 1;
    }
    if mv_argnum(3, 0) == 1 {
        return xt_adopt();
    }
    if mv_argnum(3, 0) == 2 {
        return xt_cap();
    }
    if xs_open(XT_KCAP, 1024) == 0 {
        xt_fail(42, 0, 0);
    }
    if xs_plan(XT_KCAP, 1024) != 0 || xm_open(XO_POP) != 0 {
        xt_fail(43, 0, 0);
    }
    if xs_open(XT_KCAP, 2048) == 0 {
        xt_fail(44, 0, 0);
    }
    if xs_open(XT_KCAP, 1024) != 0 {
        xt_fail(40, 0, 0);
    }
    if xs_open(XT_KCAP, 1024) == 0 {
        xt_fail(41, 0, 0);
    }
    let r = 0;
    while r < 3 fuel 3 {
        xt_q[r] = xq_new(4096, XS_SLE, 2 + r, 1, 0);
        r = r + 1;
    }
    xq_set_role(1);
    xt_keys(ops);
    xt_ws(60);
    xt_footprint();
    xt_nibs();
    xt_child_owner();
    mv_puts_lit();
    mv_num(seed);
    mv_put(' '); mv_put('o'); mv_put('p'); mv_put('s'); mv_put('='); mv_num(xt_ops);
    mv_put(' '); mv_put('i'); mv_put('n'); mv_put('t'); mv_put('e'); mv_put('r'); mv_put('n'); mv_put('e'); mv_put('d'); mv_put('='); mv_num(xk_stat(0));
    mv_put(' '); mv_put('r'); mv_put('e'); mv_put('c'); mv_put('l'); mv_put('a'); mv_put('i'); mv_put('m'); mv_put('e'); mv_put('d'); mv_put('='); mv_num(xk_stat(1));
    mv_put(' '); mv_put('r'); mv_put('e'); mv_put('v'); mv_put('i'); mv_put('v'); mv_put('e'); mv_put('d'); mv_put('='); mv_num(xk_stat(2));
    mv_put(' '); mv_put('s'); mv_put('e'); mv_put('a'); mv_put('l'); mv_put('e'); mv_put('d'); mv_put('='); mv_num(xk_stat(3));
    mv_put(' '); mv_put('p'); mv_put('r'); mv_put('e'); mv_put('c'); mv_put('l'); mv_put('='); mv_num(xt_preclaimed);
    mv_put(' '); mv_put('u'); mv_put('n'); mv_put('c'); mv_put('='); mv_num(xw_uncarried());
    mv_put(' '); mv_put('m'); mv_put('i'); mv_put('s'); mv_put('m'); mv_put('a'); mv_put('t'); mv_put('c'); mv_put('h'); mv_put('e'); mv_put('s'); mv_put('='); mv_num(xt_bad);
    mv_put(10);
    mv_flush();
    if xt_bad != 0 {
        return 1;
    }
    return 0;
}

var xt_hdr: [u8; 16] = "xe_st seed=";
fn mv_puts_lit() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        let c = xt_hdr[i];
        if c == 0 {
            break;
        }
        mv_put(c);
        i = i + 1;
    }
    return 0;
}
