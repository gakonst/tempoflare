// xe_mem's checks (src-tl/xe/xe_mem.tl): the startup allocator and the
// fault meter, over the xe kernel's real hot loop (src-tl/xe/xe_kern.tl).
// One plan holds the kernel's state, the record slab and the write-set
// buffer; xm_open maps and prefaults it before any fork. Then blocks of
// transactions run through xe_batch, each block metered with
// xm_fault_begin / xm_fault_end:
//   1. in the process that opened the plan: after XMT_WARM warm-up blocks,
//      every block takes 0 page faults;
//   2. in a forked child that attached (xm_attach_all): the same;
//   3. the planted case: a forked child that skips the attach must take
//      faults in its first block (Linux does not copy a shared mapping's
//      page tables at fork), so the meter is shown to see them; with
//      hugetlb pages only reported.
// Also: xm_plan's alignment and refusals, xm_split's line-aligned parts.
//
//   xe_mem [blocks] [txs per block] [pages: 0 plain, 1 hugetlb] [nopop]
// nopop 1 is the planted bug: the plan is opened without the prefault, so
// steady-state blocks fault on the record slab's next pages and the check
// must fail (exit 1).
// Prints one summary line; exit 0 iff every check holds.

const XMT_WARM = 2;
const XMT_NA = 20000;            // accounts
const XMT_NOW0 = 1800000000;
const XMT_GL = 100000;
const XMT_MAXF = 20000000000;
const XMT_BF = 10000000000;
const XMT_RN = 262144;           // records in the slab (a ring: each block writes the next n)
const XMT_RB = 67108864;         // XMT_RN * XR_SZ
const XMT_ALLB = 71303168;       // the slab, then a block's refs (XMT_TMAX u32) and result cells, in 4 MiB
const XMT_RH = 131072;           // a block starts below this record
const XMT_TMAX = 15872;          // records a block at most: XMT_RN - 2 * XE_BATCH

var xmt_arg: [u8; 64];
var xmt_rng: u64;
var xmt_bad: u64;

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte xmt_arg; its length") fn xmt_argv(i: u64) -> u64 {
    return argv(i, xmt_arg, 0, 60);
}

fn xmt_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = xmt_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = xmt_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

@total fn xmt_next() -> u64 {
    xmt_rng = wadd(xmt_rng, 0x9e3779b97f4a7c15);
    let z = xmt_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

var xmt_words: [u8; 160] = "xe_mem test blocks=| txs=| got=| parent_bad=| attached_bad=| noattach_faults=| warm_faults=| ok=| FAIL |";

@total fn xmt_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 160 && w < k fuel 160 {
        if xmt_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 160 && xmt_words[i] != '|' fuel 160 {
        put(xmt_words[i]);
        i = i + 1;
    }
    return 0;
}

@total fn xmt_fail(what: u64, a: u64) -> u64 {
    if xmt_bad < 10 {
        xmt_word(8); put_num(what); put(' '); put_num(a); put(10);
    }
    xmt_bad = wadd(xmt_bad, 1);
    return 0;
}

// The state's misc words, token config and fee manager (as the kernel bench).
@total @span(m, XE_BYTES) @pre(fm < XE_MAXA) fn xmt_misc(m: u64, fm: u64) -> u64 {
    let mi = m + XE_MISC;
    store64(mi + XM_PTR, 0);
    store64(mi + XM_NOW, XMT_NOW0);
    store64(mi + XM_BASEFEE, XMT_BF);
    store64(mi + XM_GASLIM, 500000000);
    store64(mi + XM_FM, fm);
    store64(mi + XM_PARTS, 7);
    store64(mi + XM_CFG, XC_PLAIN | XC_FEE);
    store64(mi + XM_CFG + 8, XC_PLAIN);
    store64(mi + XM_CFG + 16, XC_PLAIN);
    store64(mi + XM_CFG + 24, XC_PLAIN);
    store8(m + XE_FLG + fm, XF_SLOW);
    return 0;
}

@total @span(m, XE_BYTES) @pre(tok < XE_NTOK && a < XE_MAXA) fn xmt_setbal(m: u64, tok: u64, a: u64, lo: u64) -> u64 {
    let b = m + XE_COLB * tok + 16 * a;
    store64(b, lo);
    store64(b + 8, 0);
    return 0;
}

// Ring slot p holds a fresh random hash, expired (the steady state: every
// transaction evicts one).
@total @span(m, XE_BYTES) @pre(p < XE_RN) fn xmt_ring_fill(m: u64, p: u64, ex: u64) -> u64 {
    let h = m + XE_RING + 32 * p;
    store64(h, xmt_next());
    store64(h + 8, xmt_next());
    store64(h + 16, xmt_next());
    store64(h + 24, xmt_next());
    xe_seen_put(m, h, p, ex);
    return 0;
}

// Record k of the slab: an admitted transfer (XR) of amount from s to t in
// token tok, fee in token 0.
@total @span(recs, XMT_RB) @pre(k < XMT_RN) fn xmt_rec(recs: u64, k: u64, s: u64, t: u64, tok: u64, amount: u64, now: u64) -> u64 {
    let r = recs + XR_SZ * k;
    xr_set_idx(r, s, t);
    xr_set_colf(r, tok, 0, XE_XF_WANT | (XR_K_TRANSFER << XR_K_SHIFT));
    store64(r + XR_GAS, XMT_GL);
    store64(r + XR_VB, wadd(now, 10));
    store64(r + XR_MAXFEE, XMT_MAXF);
    store64(r + XR_PRIO, XMT_MAXF);
    store64(r + XR_AMT, amount);
    store64(r + XR_AMT + 8, 0);
    xr_set_len(r, 0, 21000 + 4 * 76 + 13000);
    store64(r + XR_VA, 0);
    store64(r + XR_REPLAY, xmt_next());
    store64(r + XR_REPLAY + 8, xmt_next());
    store64(r + XR_REPLAY + 16, xmt_next());
    store64(r + XR_REPLAY + 24, xmt_next());
    return 0;
}

// Ref k (u32) of a block's refs at p.
@total @span(p, XMT_TMAX * 4) @pre(k < XMT_TMAX) fn xmt_ref(p: u64, k: u64, v: u64) -> u64 {
    let a = p + 4 * k;
    store8(a, v & 255);
    store8(a + 1, (v >> 8) & 255);
    store8(a + 2, (v >> 16) & 255);
    store8(a + 3, (v >> 24) & 255);
    return 0;
}

// Run nb blocks of n transactions from block b0 on, each metered; the
// records are written into the slab in the block (the admission's work).
// The steady-state blocks that faulted.
@pre(n <= XMT_TMAX && n > 0) fn xmt_blocks(b0: u64, nb: u64, n: u64, warm: u64) -> u64 {
    let m = xm_at(XM_R_KERN, XE_BYTES);
    let recs = xm_at(XM_R_RECS, XMT_ALLB);
    let refs = recs + XMT_RB;
    let res = recs + XMT_RB + 4 * XMT_TMAX;
    let w = xm_at(XM_R_WS, XE_WSB);
    xm_fault_warm(warm);
    let blk = 0;
    while blk < nb && blk < 1048576 fuel 1048576 {
        xm_fault_begin();
        let now = wadd(XMT_NOW0, wadd(b0, blk));
        store64(m + XE_MISC + XM_NOW, now);
        // this block's records: the slab's next n, as admission fills a ring
        let base = wmul(wadd(b0, blk), n) % XMT_RH / XE_BATCH * XE_BATCH;
        let k = 0;
        while k < n && k < XMT_TMAX fuel XMT_TMAX {
            let s = xmt_next() % XMT_NA;
            let t = xmt_next() % (XMT_NA - 1);
            if t >= s {
                t = t + 1;
            }
            xmt_rec(recs, base + k, s, t, k & 1, 1 + k % 1000, now);
            xmt_ref(refs, k, base + k);
            k = k + 1;
        }
        let b = 0;
        while b < n && b <= XMT_TMAX fuel XMT_RN {
            let c = n - b;
            if c > XE_BATCH {
                c = XE_BATCH;
            }
            xe_batch(m, recs, XMT_RN, refs, n, b, c, res, w, 8);
            b = b + XE_BATCH;
        }
        // in the first steady-state block, a call 48 KiB deeper than the
        // loop went before, as a worker's first futex sleep would be: 0
        // faults, since xm_open and xm_attach wrote 64 KiB of stack
        if blk == warm {
            if xo_stack(1536) != 0 {
                xmt_fail(13, 0);
            }
        }
        xm_fault_end();
        blk = blk + 1;
    }
    return xm_fault_bad();
}

@trusted("raw syscall: wait4(pid, &st, 0, NULL) with its own 8-byte status word; the child's exit code (st >> 8 & 255), 255 when the wait fails") fn xmt_wait(pid: u64) -> u64 {
    let st = rt_alloc(8);
    store64(st, 0);
    let r = syscall6(61, pid, st, 0, 0, 0, 0);
    if r != pid {
        return 255;
    }
    return (load64(st) >> 8) & 255;
}

// xm_plan's alignment and refusals and xm_split, before the real plan.
fn xmt_plan_checks() -> u64 {
    if xm_split(1000, 3, 0, 4) != 0 {
        xmt_fail(10, 0);
    }
    let k = 1;
    while k < 8 fuel 8 {
        let b = xm_split(1000, 7, k, 4);
        if b % 4 != 0 || b < xm_split(1000, 7, k - 1, 4) {
            xmt_fail(11, k);
        }
        k = k + 1;
    }
    if xm_split(1000, 7, 7, 4) != 1000 {
        xmt_fail(12, 0);
    }
    return 0;
}

fn main() -> u64 {
    let nb = xmt_num(1, 8);
    let n = xmt_num(2, 4096);
    let pages = xmt_num(3, 0);
    let nopop = xmt_num(4, 0);
    xmt_rng = 7;
    if nb < XMT_WARM + 1 || nb > 4096 || n == 0 || n > XMT_TMAX {
        return 2;
    }
    xmt_plan_checks();
    if xm_plan(XM_R_KERN, XE_BYTES, 2097152) != 0 {
        xmt_fail(1, 0);
    }
    if xm_plan(XM_R_RECS, XMT_ALLB, 2097152) != 0 {
        xmt_fail(1, 1);
    }
    if xm_plan(XM_R_WS, XE_WSB, 64) != 0 {
        xmt_fail(1, 2);
    }
    if xm_plan(XM_R_WS, 64, 64) == 0 {
        xmt_fail(2, 0);
    }
    if xm_plan(XM_R_AIX, 64, 96) == 0 {
        xmt_fail(2, 1);
    }
    let opt = XO_POP | XM_LOCK;
    if nopop == 1 {
        opt = XM_LOCK;
    }
    if pages == 1 {
        opt = opt | XO_HUGETLB;
    }
    if xm_open(opt) != 0 {
        xmt_fail(3, 0);
    }
    if xm_open(opt) == 0 {
        xmt_fail(3, 1);
    }
    if xm_plan(XM_R_AIX, 64, 64) == 0 {
        xmt_fail(2, 2);
    }
    let m = xm_at(XM_R_KERN, XE_BYTES);
    if (m & 2097151) != 0 {
        xmt_fail(4, m & 2097151);
    }
    let w = xm_at(XM_R_WS, XE_WSB);
    if (w & 63) != 0 {
        xmt_fail(4, w & 63);
    }
    // the steady state at load: balances, the ring full of expired hashes
    xmt_misc(m, XMT_NA);
    let a = 0;
    while a < XMT_NA fuel XMT_NA {
        xmt_setbal(m, 0, a, 1000000000000000 + a);
        xmt_setbal(m, 1, a, 1000000000000000 + a);
        a = a + 1;
    }
    let p = 0;
    while p < XE_RN fuel XE_RN {
        xmt_ring_fill(m, p, XMT_NOW0 - 1);
        p = p + 1;
    }
    // 1. the process that opened the plan
    let pbad = xmt_blocks(0, nb, n, XMT_WARM);
    let wf = xm_fault_sum();
    if pbad != 0 {
        xmt_fail(5, pbad);
    }
    flush();
    // 2. a forked child that attached first
    let abad = 255;
    let pid = xo_fork();
    if pid == 0 {
        xm_attach_all();
        let cb = xmt_blocks(nb, nb, n, XMT_WARM);
        if cb > 254 {
            cb = 254;
        }
        xo_exit(cb);
    }
    if pid < 18446744073709547520 {
        abad = xmt_wait(pid);
    }
    if abad != 0 {
        xmt_fail(6, abad);
    }
    // 3. planted: a child that skips the attach faults in its first block
    let nf = 255;
    let pid2 = xo_fork();
    if pid2 == 0 {
        xmt_blocks(2 * nb, 1, n, 0);
        let f = xm_fault_sum();
        if f > 254 {
            f = 254;
        }
        xo_exit(f);
    }
    if pid2 < 18446744073709547520 {
        nf = xmt_wait(pid2);
    }
    if nf == 0 && xm_got != XoGot.HugeTlb && xm_got != XoGot.Huge1G {
        xmt_fail(7, 0);
    }
    xmt_word(0); put_num(nb);
    xmt_word(1); put_num(n);
    xmt_word(2); put_num(xm_got);
    xmt_word(3); put_num(pbad);
    xmt_word(4); put_num(abad);
    xmt_word(5); put_num(nf);
    xmt_word(6); put_num(wf);
    xmt_word(7);
    if xmt_bad == 0 {
        put('1');
    } else {
        put('0');
    }
    put(10);
    flush();
    if xmt_bad != 0 {
        return 1;
    }
    return 0;
}
