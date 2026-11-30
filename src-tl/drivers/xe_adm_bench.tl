// xe_adm_bench.tl: admission's cost per transaction (src-tl/xe/xe_adm.tl),
// scripts/engine/xe_adm_bench.sh.
//
//   xe_adm_bench N B K POOL RUNS
//
// N transactions shaped as txgen's tip20 preset (a 0x76 transfer of
// AlphaUSD, pathUSD fees, gas 300,000, max fee 100 gwei, valid_before now +
// 25 s, a 200-byte raw body) from K senders (at most 65536) to 10,000
// recipients, in batches of B (at most 256): each batch goes through
// xe_adm_batch, then the leader pops every admitted ref, and once more than
// POOL transactions are pooled the oldest are finalized (xe_adm_fin) in
// blocks of B, so the pool holds about POOL (its tables that full). The
// records are written before each batch's clock starts. Per run, wall
// nanoseconds per transaction of each step; RUNS runs (each on a fresh
// replay range). Prints per run
//   xe_adm_bench run=i n= b= k= pool= admit_ns= pop_ns= fin_ns= admitted=
// and exits 1 when a transaction was refused.

var xab_x: u64;
var xab_ts: [u8; 16];
var xab_recs: [u8; 262144];    // a batch (1024 records)
var xab_raw: [u8; 204800];     // their raw bytes
var xab_out: [u8; 4096];       // admitted refs (u32)
var xab_pop: [u8; 4096];
var xab_fl: [u64; 1048576];    // in flight (popped, not finalized): a FIFO of refs
var xab_fh: u64;
var xab_ft: u64;
var xab_fin: [u8; 4096];

@total fn xab_now() -> u64 {
    let t = bufaddr(xab_ts);
    syscall6(228, 1, t, 0, 0, 0, 0);
    return wadd(wmul(load64(t), 1000000000), load64(t + 8));
}

@total fn xab_mix(i: u64) -> u64 {
    let z = wmul(wadd(i, 0x9E3779B97F4A7C15), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 31), 0x94D049BB133111EB);
    return z ^ (z >> 29);
}

@total fn xab_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = sys_argv_raw(i);
    let v = 0;
    let k = 0;
    while k < n && k < 20 fuel 20 {
        let c = sys_arg[k];
        if c >= '0' && c <= '9' && v < 100000000000 {
            v = v * 10 + (c - '0');
        }
        k = k + 1;
    }
    return v;
}

// ---- the seams: nothing seen, every sender rich ----

@span(slot, 32) fn xe_adm_seen(slot: u64) -> u64 {
    return 0;
}

@span(a, 20, out, 16) fn xe_adm_bal(a: u64, idx: u64, out: u64) -> u64 {
    store64(out, 18446744073709551615);
    store64(out + 8, 1);
    return 0;
}

@span(a, 20) fn xe_adm_idx(a: u64) -> u64 {
    return xai_insert(a);
}

@span(a, 20) fn xe_adm_col(a: u64) -> u64 {
    return xe_adm_tcol(a);
}

@span(a, 20) fn xe_adm_hot(a: u64) -> u64 {
    return 1;
}

// No footprints here (xe_adm_fp_init is not called: every general record
// keeps XR_FP_NONE).
@span(c20, 20, snd, 20, inp, n, out, 6144) fn xe_adm_fpc(c20: u64, snd: u64, inp: u64, n: u64, out: u64) -> u64 {
    return XAD_NONE;
}

// Transaction t (a global counter) as record i of the batch.
@total fn xab_put(i: u64, t: u64, k: u64, now: u64) -> u64 {
    if i >= 1024 || k == 0 {
        return 0;
    }
    let r = bufaddr(xab_recs) + XR_SZ * i;
    xr_set_idx(r, XR_NOIDX, XR_NOIDX);
    xr_set_colf(r, XR_NOCOL, XR_NOCOL, XR_F_HOT | XR_F_SENDER);
    store64(r + XR_GAS, 300000);
    store64(r + XR_VB, wadd(now, 25));
    store64(r + XR_MAXFEE, 100000000000);
    store64(r + XR_PRIO, 100000000000);
    store64(r + XR_AMT, 1 + t % 1000);
    store64(r + XR_AMT + 8, 0);
    store64(r + XR_POS, t);
    xr_set_len(r, 200, 50000);
    store64(r + XR_RAW, 200 * i);
    store64(r + XR_VA, 0);
    let h = xab_mix(t);
    store64(r + XR_HASH, h);
    store64(r + XR_HASH + 8, xab_mix(h));
    store64(r + XR_HASH + 16, xab_mix(h ^ 1));
    store64(r + XR_HASH + 24, xab_mix(h ^ 2));
    store64(r + XR_REPLAY, xab_mix(h ^ 3));
    store64(r + XR_REPLAY + 8, xab_mix(h ^ 4));
    store64(r + XR_REPLAY + 16, xab_mix(h ^ 5));
    store64(r + XR_REPLAY + 24, xab_mix(h ^ 6));
    store64(r + XR_SEEN, xab_mix(h ^ 7));
    store64(r + XR_SEEN + 8, xab_mix(h ^ 8));
    store64(r + XR_SEEN + 16, xab_mix(h ^ 9));
    store64(r + XR_SEEN + 24, xab_mix(h ^ 10));
    let s = xab_mix(t % k);
    store64(r + XR_SENDER, s);
    store64(r + XR_SENDER + 8, xab_mix(s));
    store64(r + XR_SENDER + 12, xab_mix(s ^ 1));
    let d = xab_mix(1000000 + t % 10000);
    store64(r + XR_TO, d);
    store64(r + XR_TO + 8, xab_mix(d));
    store64(r + XR_TO + 12, xab_mix(d ^ 1));
    store64(r + XR_TOKEN, 0xc020);
    store64(r + XR_TOKEN + 8, 0);
    store64(r + XR_TOKEN + 12, 1 << 56);
    let raw = bufaddr(xab_raw) + 200 * i;
    let j = 0;
    while j < 25 fuel 25 {
        store64(raw + 8 * j, wadd(h, j));
        j = j + 1;
    }
    return 0;
}

@total fn xab_line(run: u64, n: u64, b: u64, k: u64, pool: u64, an: u64, pn: u64, fn0: u64, adm: u64) -> u64 {
    put('x'); put('e'); put('_'); put('a'); put('d'); put('m'); put('_'); put('b'); put('e'); put('n'); put('c'); put('h');
    put(' '); put('r'); put('u'); put('n'); put('='); put_num(run);
    put(' '); put('n'); put('='); put_num(n);
    put(' '); put('b'); put('='); put_num(b);
    put(' '); put('k'); put('='); put_num(k);
    put(' '); put('p'); put('o'); put('o'); put('l'); put('='); put_num(pool);
    put(' '); put('a'); put('d'); put('m'); put('i'); put('t'); put('_'); put('n'); put('s'); put('='); put_num(an);
    put(' '); put('p'); put('o'); put('p'); put('_'); put('n'); put('s'); put('='); put_num(pn);
    put(' '); put('f'); put('i'); put('n'); put('_'); put('n'); put('s'); put('='); put_num(fn0);
    put(' '); put('a'); put('d'); put('m'); put('i'); put('t'); put('t'); put('e'); put('d'); put('='); put_num(adm);
    put(10);
    flush();
    return 0;
}

fn main() -> u64 {
    let n = xab_num(1, 1000000);
    let b = xab_num(2, 256);
    let k = xab_num(3, 1000);
    let pool = xab_num(4, 40000);
    let runs = xab_num(5, 3);
    if b == 0 || b > 256 {
        b = 256;
    }
    if k == 0 || k > 65536 {
        k = 1000;
    }
    if pool > 100000 {
        pool = 100000;
    }
    // the account index and the pool in xe_mem.tl's region, prefaulted
    if xai_plan(262144) != 0 || xm_plan(XM_R_RECS, XAD_PMIN * XAD_SLOTB, 2097152) != 0 || xm_open(XO_POP) != 0 || xai_init(131072, 7) != 0 {
        return 2;
    }
    if xe_adm_init(xm_at(XM_R_RECS, XAD_PMIN * XAD_SLOTB), XAD_PMIN * XAD_SLOTB, XAD_PMIN) != 0 {
        return 2;
    }
    xe_adm_touch();
    let now = 1000;
    xe_adm_head(now, 0, 0);
    let t = 0;
    let bad = 0;
    let run = 0;
    while run < runs && run < 100 fuel 100 {
        let ta = 0;
        let tp = 0;
        let tf = 0;
        let adm = 0;
        let done = 0;
        let it = 0;
        while done < n && it < 100000000 fuel 100000000 {
            it = it + 1;
            let m = b;
            if m > n - done {
                m = n - done;
            }
            let j = 0;
            while j < m && j < 1024 fuel 1024 {
                xab_put(j, t, k, now);
                t = wadd(t, 1);
                j = j + 1;
            }
            if m > 1024 {
                m = 1024;
            }
            let t0 = xab_now();
            let a = xe_adm_batch(bufaddr(xab_recs), m, bufaddr(xab_raw), 204800, bufaddr(xab_out));
            let t1 = xab_now();
            let p = xe_adm_pop(bufaddr(xab_pop), 1024);
            let t2 = xab_now();
            if a != m {
                bad = wadd(bad, wsub(m, a));
            }
            adm = wadd(adm, a);
            let q = 0;
            while q < p && q < 1024 fuel 1024 {
                xab_fl[xab_ft & 1048575] = xad_ld32(bufaddr(xab_pop), 1024, q);
                xab_ft = wadd(xab_ft, 1);
                q = q + 1;
            }
            // finalize the oldest blocks of b while over pool
            let t3 = xab_now();
            let w = 0;
            while wsub(xab_ft, xab_fh) > pool && w < 1024 fuel 1024 {
                let f = 0;
                while f < b && xab_fh != xab_ft && f < 1024 fuel 1024 {
                    xad_st32(bufaddr(xab_fin), 1024, f, xab_fl[xab_fh & 1048575]);
                    xab_fh = wadd(xab_fh, 1);
                    f = f + 1;
                }
                xe_adm_fin(bufaddr(xab_fin), f);
                w = w + 1;
            }
            let t4 = xab_now();
            ta = wadd(ta, wsub(t1, t0));
            tp = wadd(tp, wsub(t2, t1));
            tf = wadd(tf, wsub(t4, t3));
            done = wadd(done, m);
        }
        let d = done;
        if d == 0 {
            d = 1;
        }
        xab_line(run, done, b, k, pool, ta / d, tp / d, tf / d, adm);
        run = run + 1;
    }
    if bad != 0 {
        return 1;
    }
    return 0;
}
