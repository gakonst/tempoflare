// xe_parbench.tl: X-M2's benchmark and check for xe's sharded parallel
// kernel (src-tl/xe/xe_par.tl) against its serial twin; scripts/engine/xe_par.sh
// builds and runs it.
//
//   xe_parbench 0 N A P HUGE BLOCKS WARM PMODE WS CPU...
//       time BLOCKS blocks of N transactions over A accounts (after WARM
//       untimed ones) on P shards pinned to the CPUs listed (P 0: the
//       serial xe_ser_block on the first CPU); HUGE 1 asks for 2 MiB pages;
//       PMODE 0 owns account idx by idx % P, 1 by contiguous ranges; WS 1
//       also emits the write set. One line:
//         xe_par bench=par|ser accounts= txs= P= pmode= ws= huge= blocks=
//         ns_tx= txs_s= a_ns= m_ns= b_ns= l_ns= wait_ns= flagged= faults=
//         wfaults=
//       (a_ns route and phase A, m_ns the merge check and L's decision,
//       b_ns both write phases, l_ns L's serial part: per block, ns;
//       wait_ns: time a shard spent at the steps, per block, averaged over
//       the shards; faults, wfaults: page faults of L and of the workers
//       in the timed blocks, 0 when the one xe_mem.tl mapping (state,
//       records, the pool's regions) is prefaulted and attached)
//   xe_parbench 1 CPU...    the check: bench-shaped blocks through
//       xe_par_block with P 1, 2, 4 and 8 (two shards per listed CPU at
//       most) and xe_ser_block on twin states give the same results digest,
//       gas, fees, balances, ring and fee words, with nothing flagged.
//
// The state is the steady state at load: the 3,000,000-slot ring full of
// expired hashes (each transaction evicts one), every account funded in
// tokens 0 (pathUSD, the fee token) and 1; transfers alternate the two,
// random sender and recipient, fresh hashes. The clock moves one second a
// block. The records are admitted XRs (xe_rec.tl), each block's n in one
// slab of its own (the region's next n records) with the refs 0 .. n - 1;
// the result cells are shared (in the xe_mem.tl mapping), as the shards
// write them.

const XPB_NOW0 = 1800000000;
const XPB_GL = 100000;
const XPB_MAXF = 20000000000;
const XPB_BF = 10000000000;
const XPB_MAXB = 64;               // blocks a run
const XPB_HALT = 79;

var xpb_rng: u64;
var xpb_cpus: [u64; 16];
var xpb_dg: [u64; 4];
var xpb_dg2: [u64; 4];
var xpb_words: [u8; 512] = "xe_par bench=|accounts=|txs=|P=|pmode=|ws=|huge=|blocks=|ns_tx=|txs_s=|a_ns=|m_ns=|b_ns=|l_ns=|wait_ns=|flagged=|par|ser|xe_par check P=| ok| FAIL|faults=|wfaults=|";
var xpb_recs: u64;                 // the blocks' records (shared), then XPB_SLACK, the refs and the result cells
var xpb_nrec: u64;

const XPB_SLACK = 8388608;         // XY_NMAX * XR_SZ: a block's slab span past the last record
const XPB_REFB = 131072;           // XY_NMAX u32 refs
const XPB_RESB = 262144;           // XY_NMAX result cells

// The driver region's bytes for nrec records.
@total fn xpb_drvb(nrec: u64) -> u64 {
    return wadd(wadd(wmul(XR_SZ, nrec), XPB_SLACK), XPB_REFB + XPB_RESB);
}

@trusted("xpb_recs is the xe_mem.tl region of xpb_drvb(xpb_nrec) bytes the run planned and opened (its only assignment): xpb_nrec records first; j checked below xpb_nrec; halts on 0") @span(return, XR_SZ) fn xpb_rec(j: u64) -> u64 {
    if xpb_recs == 0 || j >= xpb_nrec {
        exit(XPB_HALT);
    }
    return xpb_recs + XR_SZ * j;
}

// The slab of the block whose first record is j: XY_NMAX records' bytes
// from it lie in the region (the slack after the last record).
@trusted("xpb_recs is the region of xpb_drvb(xpb_nrec) bytes: the records, then XPB_SLACK = XY_NMAX * XR_SZ bytes; j checked below xpb_nrec, so XPB_SLACK bytes from record j are mapped; halts on 0") @span(return, 8388608) fn xpb_slab(j: u64) -> u64 {
    if xpb_recs == 0 || j >= xpb_nrec {
        exit(XPB_HALT);
    }
    return xpb_recs + XR_SZ * j;
}

@trusted("the refs: XPB_REFB bytes after the records and the slack, inside the region of xpb_drvb(xpb_nrec) bytes; halts on 0") @span(return, 131072) fn xpb_refs() -> u64 {
    if xpb_recs == 0 {
        exit(XPB_HALT);
    }
    return xpb_recs + XR_SZ * xpb_nrec + XPB_SLACK;
}

@trusted("the result cells: XPB_RESB bytes after the refs, the region's last; halts on 0") @span(return, 262144) fn xpb_res() -> u64 {
    if xpb_recs == 0 {
        exit(XPB_HALT);
    }
    return xpb_recs + XR_SZ * xpb_nrec + XPB_SLACK + XPB_REFB;
}

// The refs 0 .. XY_NMAX - 1 (every block's: its slab's records in order).
fn xpb_mkrefs() -> u64 {
    let p = xpb_refs();
    let j = 0;
    while j < XY_NMAX fuel XY_NMAX {
        let a = p + 4 * j;
        store8(a, j & 255);
        store8(a + 1, (j >> 8) & 255);
        store8(a + 2, (j >> 16) & 255);
        store8(a + 3, 0);
        j = j + 1;
    }
    return 0;
}

@span(return, XE_BYTES) fn xpb_st(m: u64) -> u64 {
    if m == 0 {
        exit(XPB_HALT);
    }
    return m;
}

@total fn xpb_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 512 && w < k fuel 512 {
        if xpb_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 512 && xpb_words[i] != '|' fuel 512 {
        put(xpb_words[i]);
        i = i + 1;
    }
    return 0;
}

@total fn xpb_kv(k: u64, v: u64) -> u64 {
    xpb_word(k);
    put_num(v);
    return 0;
}

// x / 100 with two decimals
@total fn xpb_put2(x: u64) -> u64 {
    put_num(x / 100);
    put('.');
    let f = x % 100;
    if f < 10 {
        put('0');
    }
    put_num(f);
    return 0;
}

@total fn xpb_next() -> u64 {
    xpb_rng = wadd(xpb_rng, 0x9e3779b97f4a7c15);
    let z = xpb_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

fn xpb_num(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let p = sys_argv(i);
    let v = 0;
    let k = 0;
    while k < 18 && k < sys_n fuel 18 {
        let c = load8(p + k);
        if c < '0' || c > '9' || v > 100000000000000 {
            return d;
        }
        v = v * 10 + (c - '0');
        k = k + 1;
    }
    return v;
}

// The state: misc words, token config, the fee manager (index na), na
// funded accounts, the ring's first nfill slots full of expired hashes.
@span(m, XE_BYTES) fn xpb_state(m: u64, na: u64, nfill: u64, seed: u64) -> u64 {
    if na >= XE_MAXA - 1 {
        exit(XPB_HALT);
    }
    let mi = m + XE_MISC;
    store64(mi + XM_PTR, 0);
    store64(mi + XM_NOW, XPB_NOW0);
    store64(mi + XM_BASEFEE, XPB_BF);
    store64(mi + XM_GASLIM, 500000000);
    store64(mi + XM_FM, na);
    store64(mi + XM_PARTS, 7);
    store64(mi + XM_CFG, XC_PLAIN | XC_FEE);
    store64(mi + XM_CFG + 8, XC_PLAIN);
    store64(mi + XM_CFG + 16, XC_PLAIN);
    store64(mi + XM_CFG + 24, XC_PLAIN);
    store8(m + XE_FLG + na, XF_SLOW);
    let a = 0;
    while a < na && a < XE_MAXA fuel XE_MAXA {
        store64(m + 16 * a, 1000000000000000 + a);
        store64(m + XE_COLB + 16 * a, 1000000000000000 + a);
        a = a + 1;
    }
    xpb_rng = seed;
    let p = 0;
    while p < nfill && p < XE_RN fuel XE_RN {
        let h = m + XE_RING + 32 * p;
        store64(h, xpb_next());
        store64(h + 8, xpb_next());
        store64(h + 16, xpb_next());
        store64(h + 24, xpb_next());
        xe_seen_put(m, h, p, XPB_NOW0 - 1);
        p = p + 1;
    }
    return 0;
}

// nb blocks of n records over na accounts; block b's are valid at
// XPB_NOW0 + b.
fn xpb_gen(nb: u64, n: u64, na: u64) -> u64 {
    if na < 2 {
        exit(XPB_HALT);
    }
    let k = 0;
    let tot = wmul(nb, n);
    while k < tot && k < xpb_nrec && k < 4194304 fuel 4194304 {
        let r = xpb_rec(k);
        let s = xpb_next() % na;
        let t = xpb_next() % (na - 1);
        if t >= s {
            t = t + 1;
        }
        let amount = 1 + k % 1000;
        xr_set_idx(r, s, t);
        xr_set_colf(r, k & 1, 0, XE_XF_WANT | (XR_K_TRANSFER << XR_K_SHIFT));   // token 0 or 1, fee token 0
        store64(r + XR_AMT, amount);
        store64(r + XR_AMT + 8, 0);
        store64(r + XR_GAS, XPB_GL);
        store64(r + XR_MAXFEE, XPB_MAXF);
        store64(r + XR_PRIO, XPB_MAXF);
        let b = 0;
        if n != 0 {
            b = k / n;
        }
        store64(r + XR_VB, XPB_NOW0 + (b & 1048575) + 10);
        store64(r + XR_VA, 0);
        // txgen's calldata: 146 tokens at most for these amounts
        let nz = 1;
        if amount >= 256 {
            nz = 2;
        }
        let tk = 16 + 12 + 80 + (32 - nz) + 4 * nz;
        xr_set_len(r, 0, 21000 + 4 * tk + 13000);
        store64(r + XR_REPLAY, xpb_next());
        store64(r + XR_REPLAY + 8, xpb_next());
        store64(r + XR_REPLAY + 16, xpb_next());
        store64(r + XR_REPLAY + 24, xpb_next());
        k = k + 1;
    }
    return 0;
}

// The pool's shard wait ticks so far, summed.
fn xpb_waits(p: u64) -> u64 {
    let w = 0;
    let s = 0;
    while s < p && s < XH_PMAX fuel XH_PMAX {
        w = wadd(w, xh_waited(s));
        s = s + 1;
    }
    return w;
}

@total fn xpb_scale(ticks: u64, ns: u64, tsc: u64) -> u64 {
    if tsc == 0 || mulhi(ticks, ns) != 0 {
        return 0;
    }
    return wmul(ticks, ns) / tsc;
}

fn xpb_bench() -> u64 {
    let n = xpb_num(2, 20000);
    let na = xpb_num(3, 20000);
    let p = xpb_num(4, 8);
    let huge = xpb_num(5, 1);
    let nb = xpb_num(6, 20);
    let warm = xpb_num(7, 3);
    let pmode = xpb_num(8, 0);
    let ws = xpb_num(9, 0);
    if n == 0 || n > XY_NMAX || na < 2 || na >= XE_MAXA - 1 || p > XH_PMAX || nb == 0 || wadd(nb, warm) > XPB_MAXB {
        return 2;
    }
    let i = 0;
    while i < 16 fuel 16 {
        xpb_cpus[i] = xpb_num(10 + i, i);
        i = i + 1;
    }
    let tb = wadd(nb, warm);
    if tb > XPB_MAXB {
        return 2;
    }
    let nrec = tb * n;
    let np = p;
    if np == 0 {
        np = 1;
    }
    // one xe_mem.tl mapping: the state, the records, the pool's regions
    let opt = XO_POP | XM_LOCK;
    if huge == 1 {
        opt = XO_HUGETLB | XO_POP | XM_LOCK;
    }
    if xm_plan(XM_R_KERN, XE_BYTES, 2097152) != 0 || xm_plan(XM_R_DRV, xpb_drvb(nrec), 2097152) != 0 || xy_plan(np) != 0 || xm_open(opt) != 0 {
        return 3;
    }
    let m = xm_at(XM_R_KERN, XE_BYTES);
    let hg = 0;
    if xm_got == XoGot.HugeTlb {
        hg = 1;
    }
    xpb_state(m, na, XE_RN, 1);
    xpb_nrec = nrec;
    xpb_recs = xm_at(XM_R_DRV, xpb_drvb(nrec));
    xpb_mkrefs();
    xpb_rng = 7;
    xpb_gen(tb, n, na);
    xy_k_mode = pmode;
    xy_k_nacct = na;
    let c = 0;
    while c < np && c < 16 fuel 16 {
        xy_setcpu(c, xpb_cpus[c]);
        c = c + 1;
    }
    if xy_open(m, np, 100000000) != 0 {
        return 3;
    }
    let wall = 0;
    let tsc = 0;
    let ph0 = 0;
    let ph1 = 0;
    let ph2 = 0;
    let ph3 = 0;
    let wt = 0;
    let fl = 0;
    let lf = 0;
    let wf = 0;
    let b = 0;
    while b < tb && b < XPB_MAXB fuel XPB_MAXB {
        store64(m + XE_MISC + XM_NOW, XPB_NOW0 + b);
        let blk = xpb_slab(b * n);
        let refs = xpb_refs();
        let res = xpb_res();
        if n > XY_NMAX {
            return 2;
        }
        let w0 = xpb_waits(np);
        xm_fault_begin();
        let c0 = xo_tsc();
        let t0 = xo_now();
        let f = 0;
        if p == 0 {
            xe_ser_block(blk, n, refs, n, res, ws, xpb_dg);
        } else {
            f = xy_par(blk, n, refs, n, res, ws, xpb_dg, p);
        }
        let t1 = xo_now();
        let c1 = xo_tsc();
        let lfb = xm_fault_end();
        if b >= warm {
            lf = wadd(lf, lfb);
            if p != 0 {
                wf = wadd(wf, xy_wflt);
            }
            wall = wadd(wall, wsub(t1, t0));
            tsc = wadd(tsc, wsub(c1, c0));
            if p != 0 {
                ph0 = wadd(ph0, xy_phase(0));
                ph1 = wadd(ph1, xy_phase(1));
                ph2 = wadd(ph2, xy_phase(2));
                ph3 = wadd(ph3, xy_phase(3));
                wt = wadd(wt, wsub(xpb_waits(np), w0));
            }
            if f != 0 {
                fl = wadd(fl, 1);
            }
        }
        b = b + 1;
    }
    xy_close();
    let txs = wmul(nb, n);
    xpb_word(0);
    if p == 0 {
        xpb_word(17);
    } else {
        xpb_word(16);
    }
    put(' ');
    xpb_kv(1, na);
    put(' ');
    xpb_kv(2, n);
    put(' ');
    xpb_kv(3, p);
    put(' ');
    xpb_kv(4, pmode);
    put(' ');
    xpb_kv(5, ws);
    put(' ');
    xpb_kv(6, hg);
    put(' ');
    xpb_kv(7, nb);
    put(' ');
    xpb_word(8);
    if txs != 0 {
        xpb_put2(wmul(wall, 100) / txs);
    }
    put(' ');
    xpb_word(9);
    if wall != 0 {
        put_num(wmul(txs, 1000000000) / wall);
    }
    put(' ');
    xpb_kv(10, xpb_scale(ph0, wall, tsc) / nb);
    put(' ');
    xpb_kv(11, xpb_scale(ph1, wall, tsc) / nb);
    put(' ');
    xpb_kv(12, xpb_scale(ph2, wall, tsc) / nb);
    put(' ');
    xpb_kv(13, xpb_scale(ph3, wall, tsc) / nb);
    put(' ');
    xpb_kv(14, xpb_scale(wt, wall, tsc) / nb / np);
    put(' ');
    xpb_kv(15, fl);
    put(' ');
    xpb_kv(21, lf);
    put(' ');
    xpb_kv(22, wf);
    put(10);
    flush();
    return 0;
}

// Balances of the first na accounts in tokens 0 and 1, the fee manager's,
// the ring pointer and collected fees: one checksum.
@span(m, XE_BYTES) fn xpb_sum(m: u64, na: u64) -> u64 {
    let h = 0;
    let a = 0;
    while a <= na && a < XE_MAXA fuel XE_MAXA {
        h = xy_mix(wadd(h, load64(m + 16 * a)));
        h = xy_mix(wadd(h, load64(m + XE_COLB + 16 * a)));
        a = a + 1;
    }
    h = xy_mix(wadd(h, load64(m + XE_MISC + XM_PTR)));
    h = xy_mix(wadd(h, load64(m + XE_MISC + XM_COLL)));
    return h;
}

fn xpb_check() -> u64 {
    let n = 2000;
    let na = 20000;
    let nb = 12;
    let i = 0;
    while i < 16 fuel 16 {
        xpb_cpus[i] = xpb_num(2 + i, i);
        i = i + 1;
    }
    let nrec = nb * n;
    if xm_plan(XM_R_KERN, XE_BYTES, 2097152) != 0 || xm_plan(XM_R_DRV, xpb_drvb(nrec), 2097152) != 0 || xy_plan(8) != 0 || xm_open(XO_HUGETLB) != 0 {
        return 3;
    }
    let mp = xm_at(XM_R_KERN, XE_BYTES);
    let ms = xpb_st(xo_map(XE_BYTES, 0));
    xpb_state(mp, na, 30000, 1);
    xpb_state(ms, na, 30000, 1);
    xpb_nrec = nrec;
    xpb_recs = xm_at(XM_R_DRV, xpb_drvb(nrec));
    xpb_mkrefs();
    xpb_rng = 7;
    xpb_gen(nb, n, na);
    let c = 0;
    while c < 8 fuel 8 {
        xy_setcpu(c, xpb_cpus[c / 2]);
        c = c + 1;
    }
    xy_k_nacct = na;
    if xy_open(mp, 8, 100000) != 0 {
        return 3;
    }
    let bad = 0;
    let b = 0;
    while b < nb && b < XPB_MAXB fuel XPB_MAXB {
        let p = 1 << (b % 4);
        xy_k_mode = (b / 4) & 1;
        store64(mp + XE_MISC + XM_NOW, XPB_NOW0 + b);
        store64(ms + XE_MISC + XM_NOW, XPB_NOW0 + b);
        let blk = xpb_slab(b * n);
        let refs = xpb_refs();
        let res = xpb_res();
        xy_use(mp);
        let f = xy_par(blk, n, refs, n, res, b & 1, xpb_dg, p);
        xy_use(ms);
        let fs = xe_ser_block(blk, n, refs, n, res, 0, xpb_dg2);
        let ok = 1;
        if f != 0 || fs != 0 || xpb_dg[0] != xpb_dg2[0] || xpb_dg[1] != xpb_dg2[1] || xpb_dg[2] != xpb_dg2[2] || xpb_sum(mp, na) != xpb_sum(ms, na) {
            ok = 0;
            bad = wadd(bad, 1);
        }
        xpb_word(18);
        put_num(p);
        if ok == 1 {
            xpb_word(19);
        } else {
            xpb_word(20);
        }
        put(10);
        b = b + 1;
    }
    flush();
    xy_close();
    if bad != 0 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    let mode = xpb_num(1, 0);
    if mode == 1 {
        return xpb_check();
    }
    return xpb_bench();
}
