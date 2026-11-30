// xe_kernbench.tl: the X-M0 kernel microbenchmark and check for
// src-tl/xe/xe_kern.tl (scripts/engine/xe_kern.sh builds and runs it).
//
//   xe_kernbench 0 T A PF PARTS HUGE TOKS SEED FILL MEMO   time T transactions over A
//       accounts on one core, PF records ahead prefetched (0: none), PARTS
//       the XP_* parts on (7: all), HUGE 1 to ask for 2 MiB pages, TOKS 0
//       every transfer in pathUSD (the fee token), 1 alternating pathUSD and
//       AlphaUSD (node-build/bench.sh's signing groups), 2 all AlphaUSD;
//       FILL 1 (default) starts from a full ring of expired hashes (the
//       steady state: every transaction evicts one), 0 from an empty one;
//       MEMO the percent of transfers that are transferWithMemo (default
//       0; public-mix's transfers are 40 memo to 25 plain, about 62%)
//   xe_kernbench 0 T A PF PARTS HUGE TOKS SEED FILL MEMO ALGO WIN
//       the same with ALGO 1 (TigerBeetle's prefetch phase, xe_kb_pf
//       below): windows of WIN positions (a divisor or a multiple of
//       XE_BATCH, at most XE_KB_WIN; default XE_BATCH), each
//       prefetched whole before its first transaction runs, then run by
//       xe_batch with no prefetch of its own (PF ignored); ALGO 2 prefetches
//       window k + 1 whole before running window k; ALGO 0 (default) is
//       xe_batch's own prefetch, PF ahead (scripts/engine/xe_tb.sh)
//   xe_kernbench 1                               the correctness check
//   xe_kernbench 2 T                             keccak of the slot keys
//
// The state is the steady state at load: the 3,000,000-slot ring full of
// expired hashes (each transaction evicts one), balances in tokens 0
// (pathUSD, the fee token) and 1 for every account. Records (XR, admitted
// shape: xe_rec.tl) are generated first (random sender, recipient, replay
// hash) into one slab with the refs 0, 1, 2, ... (admission's pool hands
// its slots out in about that order), then timed in batches of XE_BATCH
// with the block's timestamp advanced one second per 100,000.
// Prints one line: xe_kern bench=kernel accounts= txs= pf= parts= toks=
// huge= memo= ns_tx= ok= revert= slow= inv=.

const XB_TMAX = 4193792;          // records at most (2^22 - 2 * XE_BATCH)
const XB_RB = 1073741824;         // 2^22 * XR_SZ
const XB_REFB = 16777216;         // 2^22 * 4: the refs
const XB_RESB = 33554432;         // 2^22 * XE_RES: the result cells
const XB_TPS = 100000;            // simulated transactions a second
const XB_NOW0 = 1800000000;
const XB_GL = 100000;
const XB_MAXF = 20000000000;      // 20 gwei: 2,000 token units of max fee at XB_GL
const XB_BF = 10000000000;

var xb_arg: [u8; 64];
var xb_rng: u64;
var xb_fail: u64;
var xb_ws: [u8; 49152];          // XE_WSB
var xb_tmp: [u8; 64];

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte xb_arg; its length") fn xb_argv(i: u64) -> u64 {
    return argv(i, xb_arg, 0, 60);
}

fn xb_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = xb_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = xb_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

// splitmix64
@total fn xb_next() -> u64 {
    xb_rng = wadd(xb_rng, 0x9e3779b97f4a7c15);
    let z = xb_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

var xb_words: [u8; 512] = "xe_kern bench=kernel accounts=| txs=| pf=| parts=| toks=| huge=| ns_tx=| ok=| revert=| slow=| inv=|xe_kern bench=keccak set=| way=| k64=| k32=|xe_kern check fail=| pass=|xe_kern check FAIL |slot|seen|root| memo=| algo=| win=|";

@total fn xb_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 512 && w < k fuel 512 {
        if xb_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 512 && xb_words[i] != '|' fuel 512 {
        put(xb_words[i]);
        i = i + 1;
    }
    return 0;
}

// x / 100 with two decimals
@total fn xb_put2(x: u64) -> u64 {
    put_num(x / 100);
    put('.');
    let f = x % 100;
    if f < 10 {
        put('0');
    }
    put_num(f);
    return 0;
}

// Calldata tokens of transfer(to, amount) with an amount below 2^64 (EIP-7623
// tokens: a zero byte 1, any other 4): the selector's 4 bytes, the address
// word's 12 zero bytes and 20 nonzero ones (the generator's addresses have
// no zero byte), the amount word's.
@total fn xb_tokens(amount: u64) -> u64 {
    let nz = 0;
    let x = amount;
    let i = 0;
    while i < 8 fuel 8 {
        if (x & 255) != 0 && nz < 8 {
            nz = nz + 1;
        }
        x = x >> 8;
        i = i + 1;
    }
    return 16 + 12 + 80 + (32 - nz) + 4 * nz;
}

// A transferWithMemo's 32-byte memo word, 32 nonzero bytes (txgen's
// random_bytes: 32): 128 more tokens.
const XB_MEMO_TOK = 128;

// The state's misc words, its token config and fee manager.
@total @span(m, XE_BYTES) @pre(fm < XE_MAXA) fn xb_misc(m: u64, fm: u64, parts: u64) -> u64 {
    let mi = m + XE_MISC;
    store64(mi + XM_PTR, 0);
    store64(mi + XM_NOW, XB_NOW0);
    store64(mi + XM_BASEFEE, XB_BF);
    store64(mi + XM_GASLIM, 500000000);
    store64(mi + XM_FM, fm);
    store64(mi + XM_PARTS, parts);
    store64(mi + XM_CFG, XC_PLAIN | XC_FEE);
    store64(mi + XM_CFG + 8, XC_PLAIN);
    store64(mi + XM_CFG + 16, XC_PLAIN);
    store64(mi + XM_CFG + 24, XC_PLAIN);
    store8(m + XE_FLG + fm, XF_SLOW);
    return 0;
}

@total @span(m, XE_BYTES) @pre(tok < XE_NTOK && a < XE_MAXA) fn xb_setbal(m: u64, tok: u64, a: u64, lo: u64) -> u64 {
    let b = m + XE_COLB * tok + 16 * a;
    store64(b, lo);
    store64(b + 8, 0);
    return 0;
}

@total @span(m, XE_BYTES) @pre(tok < XE_NTOK && a < XE_MAXA) fn xb_bal(m: u64, tok: u64, a: u64) -> u64 {
    return load64(m + XE_COLB * tok + 16 * a);
}

// Ring slot p holds a fresh random hash seen until ex.
@total @span(m, XE_BYTES) @pre(p < XE_RN) fn xb_ring_fill(m: u64, p: u64, ex: u64) -> u64 {
    let h = m + XE_RING + 32 * p;
    store64(h, xb_next());
    store64(h + 8, xb_next());
    store64(h + 16, xb_next());
    store64(h + 24, xb_next());
    xe_seen_put(m, h, p, ex);
    return 0;
}

// An admitted hot record's line 0 and 1 fields (XR, xe_rec.tl): accounts,
// token column tok, fee column 0 (pathUSD), flags with kind k, the fees,
// gas limit XB_GL, valid_before vb, the amount, intrinsic gas ig; no
// valid_after.
@total @span(r, XR_SZ) fn xb_xr(r: u64, s: u64, t: u64, tok: u64, k: u64, amount: u64, vb: u64, ig: u64) -> u64 {
    xr_set_idx(r, s, t);
    xr_set_colf(r, tok, 0, XR_F_HOT | XR_F_SENDER | XR_F_ADMIT | ((k & 15) << XR_K_SHIFT));
    store64(r + XR_GAS, XB_GL);
    store64(r + XR_VB, vb);
    store64(r + XR_MAXFEE, XB_MAXF);
    store64(r + XR_PRIO, XB_MAXF);   // txgen's tip20 preset: priority fee = max fee
    store64(r + XR_AMT, amount);
    store64(r + XR_AMT + 8, 0);
    xr_set_len(r, 0, ig);
    store64(r + XR_VA, 0);
    return 0;
}

// Ref i (u32) of the refs at p, little-endian.
@total @span(p, XB_REFB) @pre(i < 4194304) fn xb_setref(p: u64, i: u64, v: u64) -> u64 {
    let a = p + 4 * i;
    store8(a, v & 255);
    store8(a + 1, (v >> 8) & 255);
    store8(a + 2, (v >> 16) & 255);
    store8(a + 3, (v >> 24) & 255);
    return 0;
}

// Record k of the n at recs.
// memo 1: transferWithMemo (XR_K_MEMO, its memo's tokens), else transfer (XR_K_TRANSFER).
@total @span(recs, XB_RB) @pre(k < XB_TMAX && memo <= 1) fn xb_rec(recs: u64, k: u64, s: u64, t: u64, tok: u64, amount: u64, now: u64, memo: u64) -> u64 {
    let r = recs + XR_SZ * k;
    let tk = xb_tokens(amount) + memo * XB_MEMO_TOK;
    if tk > 512 {
        tk = 512;
    }
    xb_xr(r, s, t, tok, XR_K_TRANSFER + memo, amount, wadd(now, 10), 21000 + 4 * tk + 13000);
    store64(r + XR_REPLAY, xb_next());
    store64(r + XR_REPLAY + 8, xb_next());
    store64(r + XR_REPLAY + 16, xb_next());
    store64(r + XR_REPLAY + 24, xb_next());
    return 0;
}

// The invalid statuses' counters are summed as plain numbers from this one.
const XB_INV0 = XeStat.InvPrice;
@total @span(m, XE_BYTES) @pre(st < XE_NSTAT) fn xb_stat(m: u64, st: u64) -> u64 {
    return load64(m + XE_MISC + XM_STAT + 8 * st);
}

// ---- TigerBeetle's prefetch phase (docs/engine/xe_tigerbeetle.md) ----
//
// TigerBeetle runs a batch of up to 8,189 transfers as one unit: a
// prefetch phase loads every object the batch names (each transfer's
// accounts, the transfers its ids name) before the first event runs, and
// then one loop executes the batch with nothing left to load
// (src/state_machine.zig: prefetch, then commit's execute loop). xe's
// state is in memory, so its prefetch is the CPU cache's: xe_kb_pf issues,
// for positions i0 .. i0 + n - 1 of a block of nr refs into the slab of ns
// records (XR), in three passes before any of them runs: every record's
// three lines xe_tx reads; every state cell the records name (xe_pf_tx:
// the three balance cells, the recipient's flags, the replay hash's seen
// cell); and the n ring slots from ptr on, which those transactions mark,
// with the seen cell of the hash each holds (xe_pf_ring: the evictions).
// xe_batch with pf 0 then runs the window. Nothing is written; a ref at or
// past ns is skipped (xe_batch halts on it). xe_batch's own prefetch (pf
// ahead of each transaction, as it runs) is what it is measured against
// (scripts/engine/xe_tb.sh); it lost there, so it lives in this driver,
// not in the kernel.
const XE_KB_WIN = 131072;         // positions one phase covers at most (a whole block of 100k)

@total @span(m, XE_BYTES, slab, ns * XR_SZ, refs, nr * 4) @pre(n <= XE_KB_WIN) fn xe_kb_pf(m: u64, slab: u64, ns: u64, refs: u64, nr: u64, i0: u64, n: u64, ptr: u64) -> u64 {
    if i0 >= nr || n > nr - i0 {
        return 0;
    }
    let k = 0;
    while k < n fuel XE_KB_WIN {
        let i = wadd(i0, k);
        if i < nr {
            let q = xe_ref(refs, nr, i);
            if q < ns {
                xe_pf_rec(slab + XR_SZ * q);
            }
        }
        k = k + 1;
    }
    k = 0;
    while k < n fuel XE_KB_WIN {
        let i = wadd(i0, k);
        if i < nr {
            let q = xe_ref(refs, nr, i);
            if q < ns {
                xe_pf_tx(m, slab + XR_SZ * q);
            }
        }
        k = k + 1;
    }
    let p = ptr;
    k = 0;
    while k < n && p < XE_RN fuel XE_KB_WIN {
        xe_pf_ring(m, p);
        p = p + 1;
        if p >= XE_RN {
            p = 0;
        }
        k = k + 1;
    }
    return 0;
}

// TigerBeetle's batch shape (xe_kb_pf) over the n records: windows of win
// positions (a divisor or a multiple of XE_BATCH); algo 1 runs each
// window's prefetch phase and then the window, algo 2 runs window k + 1's
// prefetch phase before window k (the first window's before the loop).
// Each window runs through xe_batch with pf 0 in batches of XE_BATCH (of
// win when smaller), the clock set per batch from its first position as
// xb_bench's own loop does: every algo gives the same results.
@span(m, XE_BYTES, recs, XB_RB, refs, XB_REFB, res, XB_RESB) fn xb_kb(m: u64, recs: u64, refs: u64, n: u64, res: u64, algo: u64, win: u64) -> u64 {
    if n == 0 || n > XB_TMAX || win == 0 || win > XE_KB_WIN || (win % XE_BATCH != 0 && XE_BATCH % win != 0) {
        return 0;
    }
    let st = XE_BATCH;
    if win < XE_BATCH {
        st = win;
    }
    if st == 0 {
        return 0;
    }
    let mi = m + XE_MISC;
    if algo == 2 {
        let c0 = n;
        if c0 > win {
            c0 = win;
        }
        let p0 = load64(mi + XM_PTR);
        if p0 >= XE_RN {
            p0 = 0;
        }
        xe_kb_pf(m, recs, XB_TMAX, refs, n, 0, c0, p0);
    }
    let nb = n / st;
    if n % st != 0 {
        nb = nb + 1;
    }
    let k = 0;
    while k < nb && k < XB_TMAX fuel XB_TMAX {
        let b = k * st;
        if b >= n {
            return 0;
        }
        if b % win == 0 {
            let ptr = load64(mi + XM_PTR);
            if ptr >= XE_RN {
                ptr = 0;
            }
            if algo == 1 {
                let c = n - b;
                if c > win {
                    c = win;
                }
                xe_kb_pf(m, recs, XB_TMAX, refs, n, b, c, ptr);
            } else {
                let w1 = b + win;
                if w1 < n {
                    let c1 = n - w1;
                    if c1 > win {
                        c1 = win;
                    }
                    let p1 = ptr + win;
                    if p1 >= XE_RN {
                        p1 = p1 - XE_RN;
                    }
                    xe_kb_pf(m, recs, XB_TMAX, refs, n, w1, c1, p1);
                }
            }
        }
        store64(mi + XM_NOW, XB_NOW0 + b / XB_TPS);
        let c = n - b;
        if c > st {
            c = st;
        }
        xe_batch(m, recs, XB_TMAX, refs, n, b, c, res, bufaddr(xb_ws), 0);
        k = k + 1;
    }
    return 0;
}

// Touch every 4 KiB page of the state (when MADV_POPULATE_WRITE is refused).
fn xb_bench() -> u64 {
    let n = xb_num(2, 1000000);
    let na = xb_num(3, 20000);
    let pf = xb_num(4, 8);
    let parts = xb_num(5, 7);
    let huge = xb_num(6, 1);
    let toks = xb_num(7, 1);
    xb_rng = xb_num(8, 1);
    let mpct = xb_num(10, 0);
    let algo = xb_num(11, 0);
    let win = xb_num(12, XE_BATCH);
    if n == 0 || n > XB_TMAX || na < 2 || na >= XE_MAXA - 1 || pf > 64 || parts > 7 || mpct > 100 || algo > 2 || win == 0 || win > XE_KB_WIN || (win % XE_BATCH != 0 && XE_BATCH % win != 0) {
        return 2;
    }
    let mopt = XO_POP;
    if huge == 1 {
        mopt = XO_HUGETLB | XO_POP;
    }
    let m = xo_map(XE_BYTES, mopt);
    xb_hg = 0;
    if xo_got == XoGot.HugeTlb {
        xb_hg = 1;
    }
    xb_misc(m, na, parts);
    let a = 0;
    while a < na && a < XE_MAXA fuel XE_MAXA {
        xb_setbal(m, 0, a, 1000000000000000 + a);
        xb_setbal(m, 1, a, 1000000000000000 + a);
        a = a + 1;
    }
    // the ring full of expired hashes
    let fill = xb_num(9, 1);
    let p = 0;
    while p < XE_RN && fill == 1 fuel XE_RN {
        xb_ring_fill(m, p, XB_NOW0 - 1);
        p = p + 1;
    }
    let recs = xo_map(XB_RB, XO_PRIV);
    let refs = xo_map(XB_REFB, XO_PRIV);
    let res = xo_map(XB_RESB, XO_PRIV | XO_POP);
    let k = 0;
    while k < n && k < XB_TMAX fuel XB_TMAX {
        let s = xb_next() % na;
        let t = xb_next() % (na - 1);
        if t >= s {
            t = t + 1;
        }
        let tok = 0;
        if toks == 2 || (toks == 1 && (k & 1) == 1) {
            tok = 1;
        }
        // MEMO 0 draws nothing more: the stream is the one before memos
        let mm = 0;
        if mpct != 0 && xb_next() % 100 < mpct {
            mm = 1;
        }
        xb_rec(recs, k, s, t, tok, 1 + k % 1000, XB_NOW0 + k / XB_TPS, mm);
        xb_setref(refs, k, k);
        k = k + 1;
    }
    let t0 = xo_now();
    if algo != 0 {
        xb_kb(m, recs, refs, n, res, algo, win);
    }
    let b = 0;
    while algo == 0 && b < n && b < XB_TMAX fuel XB_TMAX {
        store64(m + XE_MISC + XM_NOW, XB_NOW0 + b / XB_TPS);
        let c = n - b;
        if c > XE_BATCH {
            c = XE_BATCH;
        }
        xe_batch(m, recs, XB_TMAX, refs, n, b, c, res, bufaddr(xb_ws), pf);
        b = b + XE_BATCH;
    }
    let t1 = xo_now();
    let ns = wsub(t1, t0);
    xb_word(0); put_num(na); xb_word(1); put_num(n); xb_word(2); put_num(pf); xb_word(3); put_num(parts);
    xb_word(4); put_num(toks); xb_word(5); put_num(xb_hg); xb_word(21); put_num(mpct); xb_word(22); put_num(algo); xb_word(23); put_num(win); xb_word(6); xb_put2(wmul(ns, 100) / n);
    let inv = 0;
    let st = XB_INV0;
    while st <= XeStat.InvRing fuel 8 {
        inv = wadd(inv, xb_stat(m, st));
        st = st + 1;
    }
    xb_word(7); put_num(xb_stat(m, XeStat.Ok)); xb_word(8); put_num(xb_stat(m, XeStat.Revert));
    xb_word(9); put_num(xb_stat(m, XeStat.Slow)); xb_word(10); put_num(inv);
    put(10);
    flush();
    return 0;
}

// ---- keccak of the slot keys -------------------------------------------
// Per transaction the hashes the design still needs where nothing caches
// them: set slot, the 64-byte mapping preimages (seen[h], seen[old],
// ring[ptr], balances[from], balances[to]: keccak(key . slot)); set seen,
// the one of them nothing can cache (seen[h], new every transaction); set
// root, the 32-byte secure-trie paths r3 hashes for each written slot
// (keccak(slot key): balances from, to and the payer's fee balance or the
// fee manager's, seen[h], seen[old], ring[ptr]). way 1: keccak256 one at a
// time; 8: keccak256_many over XE_BATCH transactions' messages.
const XB_KM = 1536;               // messages a batch: XE_BATCH * 6
var xb_kmsg: [u8; 98304];         // XB_KM * 64
var xb_kdst: [u8; 49152];         // XB_KM * 32
var xb_ksrc: [u8; 12288];         // XB_KM * 8
var xb_klen: [u8; 12288];
var xb_kdsa: [u8; 12288];

@total fn xb_kfill() -> u64 {
    let i = 0;
    while i < 12288 fuel 12288 {
        xb_kmsg[i] = xb_next() & 255;
        i = i + 1;
    }
    return 0;
}

// keccak256 of messages of len bytes, per tx per transaction, n transactions:
// ns per transaction * 100.
@pre(per <= 6 && len <= 64) fn xb_kset(n: u64, per: u64, len: Len, way: u64) -> u64 {
    let src = bufaddr(xb_ksrc);
    let lns = bufaddr(xb_klen);
    let dsa = bufaddr(xb_kdsa);
    let i = 0;
    while i < XB_KM fuel XB_KM {
        store64(src + 8 * i, bufaddr(xb_kmsg) + 64 * i);
        store64(lns + 8 * i, len);
        store64(dsa + 8 * i, bufaddr(xb_kdst) + 32 * i);
        i = i + 1;
    }
    let t0 = xo_now();
    let done = 0;
    let it = 0;
    while done < n && it < 16777216 fuel 16777216 {
        it = it + 1;
        let c = n - done;
        if c > XE_BATCH {
            c = XE_BATCH;
        }
        let cnt = wmul(c, per);
        if way == 8 {
            keccak256_many(cnt, src, lns, dsa);
        } else {
            let j = 0;
            while j < cnt && j < XB_KM fuel XB_KM {
                keccak256(bufaddr(xb_kmsg) + 64 * j, len, bufaddr(xb_kdst) + 32 * j);
                j = j + 1;
            }
        }
        done = wadd(done, c);
    }
    let t1 = xo_now();
    if n == 0 {
        return 0;
    }
    return wmul(wsub(t1, t0), 100) / n;
}

@pre(set < 3 && way <= 8) fn xb_kline(n: u64, set: u64, k64: u64, k32: u64, way: u64) -> u64 {
    let v = 0;
    if k64 != 0 && k64 <= 6 {
        v = wadd(v, xb_kset(n, k64, 64, way));
    }
    if k32 != 0 && k32 <= 6 {
        v = wadd(v, xb_kset(n, k32, 32, way));
    }
    xb_word(11); xb_word(18 + set); xb_word(12); put_num(way); xb_word(13); put_num(k64); xb_word(14); put_num(k32);
    xb_word(6); xb_put2(v); put(10);
    flush();
    return 0;
}

fn xb_keccak() -> u64 {
    let n = xb_num(2, 1000000);
    xb_rng = 7;
    keccak_use_jit();
    xb_kfill();
    let way = 1;
    while way <= 8 fuel 2 {
        xb_kline(n, 0, 5, 0, way);
        xb_kline(n, 1, 1, 0, way);
        xb_kline(n, 2, 0, 6, way);
        way = way + 7;
    }
    return 0;
}

// ---- the correctness check -----------------------------------------------
// Hand-built transactions on a small state, each outcome, gas, fee, balance,
// nonce cell and write-set entry checked against values worked out from
// node/handler_ft.tl's rules (docs/engine/xe_kernel_shape.md).

@total fn xb_ck(ok: u64, id: u64) -> u64 {
    if ok == 0 {
        xb_fail = wadd(xb_fail, 1);
        xb_word(17); put_num(id); put(10);
    }
    return 0;
}

// intrinsic 21000 + 4 * 146 + 13000 = 34,584: xb_tokens(amount) is 146
// for amounts below 2^16 (the floor, 21000 + 10 * 146 = 22,460, is less)
@total @span(r, XR_SZ) fn xb_hrec(r: u64, s: u64, t: u64, tok: u64, amount: u64, vb: u64, hseed: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store64(r + 8 * i, 0);
        i = i + 1;
    }
    xb_xr(r, s, t, tok, XR_K_TRANSFER, amount, vb, 34584);
    store64(r + XR_REPLAY, wmul(hseed, 0x9e3779b97f4a7c15));
    store64(r + XR_REPLAY + 8, hseed);
    return 0;
}

// xb_hrec's transaction as transferWithMemo with a memo of 32 nonzero
// bytes: 146 + 128 = 274 calldata tokens, intrinsic 21,000 + 4 * 274 +
// 13,000 = 35,096 (the floor 21,000 + 10 * 274 = 23,740 is less).
@total @span(r, XR_SZ) fn xb_mrec(r: u64, s: u64, t: u64, tok: u64, amount: u64, vb: u64, hseed: u64) -> u64 {
    xb_hrec(r, s, t, tok, amount, vb, hseed);
    xr_set_colf(r, tok, 0, XE_XF_WANT | (XR_K_MEMO << XR_K_SHIFT));
    xr_set_len(r, 0, 35096);
    return 0;
}

var xb_res: [u8; 64];            // the check's result cell (one transaction a batch)
var xb_ref0: [u8; 64];           // its ref: 0, the record at the front of xb_recs

@total fn xb_st(r: u64) -> XeStat {
    return XeStat(load64(bufaddr(xb_res)) & 255);
}

@total fn xb_gas(r: u64) -> Gas {
    return load64(bufaddr(xb_res)) >> 8;
}

@total @span(m, XE_BYTES, r, XR_SZ) fn xb_fee(m: u64, r: u64) -> u64 {
    return xe_res_fee(m, r, load64(bufaddr(xb_res)));
}

@total @span(m, XE_BYTES) fn xb_ptr(m: u64) -> u64 {
    return load64(m + XE_MISC + XM_PTR);
}

@total @span(m, XE_BYTES) @pre(t < XE_NTOK) fn xb_coll(m: u64, t: u64) -> u64 {
    return load64(m + XE_MISC + XM_COLL + 16 * t);
}

// seen[h of record r]: its expiry, 0 when absent.
@total @span(m, XE_BYTES, h, 32) fn xb_seen(m: u64, h: u64) -> u64 {
    let c = xe_seen_find(m, h);
    if c == 0 || c > XE_SCAP {
        return 0;
    }
    return xe_seen_exp(m, c - 1);
}

// The ring slot seen[h]'s cell names + 1, 0 when absent.
@total @span(m, XE_BYTES, h, 32) fn xb_seen_pos(m: u64, h: u64) -> u64 {
    let c = xe_seen_find(m, h);
    if c == 0 || c > XE_SCAP {
        return 0;
    }
    return load64(m + XE_SEEN + 8 * (c - 1)) & XE_PMASK;
}

// The live seen cells in [lo, hi), each found at its own cell from its
// home through its ring slot's hash (xe_seen_find); XE_U64 when one is not.
@total @span(m, XE_BYTES) fn xb_cells_ok(m: u64, lo: u64, hi: u64) -> u64 {
    if hi > XE_SCAP || lo > hi {
        return XE_U64;
    }
    let n = 0;
    let c = lo;
    while c < hi fuel XE_SCAP {
        let cw = load64(m + XE_SEEN + 8 * c);
        if cw != 0 {
            let pos = wsub(cw & XE_PMASK, 1);
            if pos >= XE_RN {
                return XE_U64;
            }
            if xe_seen_find(m, m + XE_RING + 32 * pos) != c + 1 {
                return XE_U64;
            }
            n = wadd(n, 1);
        }
        c = c + 1;
    }
    return n;
}

// Case 21's planted hash k (homed at cell hh) at h: odd ones share the
// tag of the transactions' hash (hh << 22 | 77 << 45), so only the ring's
// whole hash tells them apart.
@total @span(h, 32) @pre(k < 64) fn xb_phash(h: u64, hh: u64, k: u64) -> u64 {
    let tg = k + 100;
    if (k & 1) == 1 {
        tg = 77;
    }
    store64(h, ((hh & XE_SMASK) << 22) | (tg << 45));
    store64(h + 8, k + 1000);
    store64(h + 16, 0);
    store64(h + 24, 0);
    return 0;
}

// Planted hash k's cell + 1 (its ring slot 2,000,000 + k).
@total @span(m, XE_BYTES) @pre(k < 64) fn xb_pcell(m: u64, k: u64) -> u64 {
    return xe_seen_find(m, m + XE_RING + 32 * (2000000 + k));
}

@total @span(m, XE_BYTES) fn xb_srun(m: u64) -> u64 {
    return load64(m + XE_MISC + XM_SRUN);
}

@total @span(m, XE_BYTES) fn xb_spend(m: u64) -> u64 {
    return load64(m + XE_MISC + XM_SPEND);
}

@total @span(w, XE_WSB) @pre(o <= XE_WSL_E) fn xb_wsw(w: u64, o: u64, k: u64) -> u64 {
    return load64(w + o + 8 * (k & 3));
}

// One transaction alone (a batch of one, the record at r its slab's only
// one): the write set's length. The result cell (xb_res) is set to a
// sentinel first, so a run that wrote none fails the check.
@total @span(m, XE_BYTES, r, XR_SZ) fn xb_one(m: u64, r: u64) -> u64 {
    store64(bufaddr(xb_res), 255);
    return xe_batch(m, r, 1, bufaddr(xb_ref0), 1, 0, 1, bufaddr(xb_res), bufaddr(xb_ws), 0);
}

var xb_hg: u64;                  // 1 when the state got hugetlb pages
var xb_recs: [u8; 256];          // XR_SZ: the check's record

fn xb_check() -> u64 {
    let m = xo_map(XE_BYTES, 0);
    let fm = 15;
    xb_misc(m, fm, 7);
    let now = XB_NOW0;
    let i = 0;
    while i < 15 fuel 15 {
        xb_setbal(m, 0, i, 1000000000);
        xb_setbal(m, 1, i, 1000000);
        i = i + 1;
    }
    store8(m + XE_FLG + 5, XF_POLICY);
    let r = bufaddr(xb_recs);
    let w = bufaddr(xb_ws);
    // 1: pathUSD 0 -> 1, the fee token's own transfer: call gas 9,646, used
    // 34,584 + 9,646 = 44,230, fee ceil(44,230 * 2e10 / 1e12) = 885
    xb_setbal(m, 0, 1, 500);
    xb_hrec(r, 0, 1, 0, 1000, now + 10, 1);
    let n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok, 101);
    xb_ck(xb_gas(r) == 44230, 102);
    xb_ck(xb_fee(m, r) == 885, 103);
    xb_ck(xb_bal(m, 0, 0) == 1000000000 - 885 - 1000, 104);
    xb_ck(xb_bal(m, 0, 1) == 1500, 105);
    xb_ck(xb_bal(m, 0, fm) == 885 && xb_coll(m, 0) == 885, 106);
    xb_ck(xb_ptr(m) == 1 && xb_seen(m, r + XR_REPLAY) == now + 10, 107);
    xb_ck(n == 128, 108);
    xb_ck(xb_wsw(w, 0, 0) == XwKind.Nonce && xb_wsw(w, 0, 1) == now + 10 && xb_wsw(w, 32, 0) == load64(r + XR_REPLAY), 109);
    xb_ck(xb_wsw(w, 64, 0) == (XwKind.Bal | (1 << 32)) && xb_wsw(w, 64, 1) == 1500, 110);
    xb_ck(xb_wsw(w, 96, 0) == XwKind.Bal && xb_wsw(w, 96, 1) == 1000000000 - 1885, 111);
    let h1a = load64(r + XR_REPLAY);
    let h1b = load64(r + XR_REPLAY + 8);
    // 2: AlphaUSD 2 -> 3, fee in pathUSD: call gas 20,446, used 55,030, fee 1,101
    xb_setbal(m, 1, 2, 100);
    xb_setbal(m, 1, 3, 50);
    xb_hrec(r, 2, 3, 1, 7, now + 10, 2);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_gas(r) == 55030 && xb_fee(m, r) == 1101, 201);
    xb_ck(xb_bal(m, 1, 2) == 93 && xb_bal(m, 1, 3) == 57 && xb_bal(m, 0, 2) == 1000000000 - 1101, 202);
    xb_ck(xb_bal(m, 0, fm) == 1986 && xb_coll(m, 0) == 1986 && xb_ptr(m) == 2, 203);
    xb_ck(n == 160 && xb_wsw(w, 64, 0) == (XwKind.Bal | (1 << 8) | (2 << 32)) && xb_wsw(w, 96, 0) == (XwKind.Bal | (1 << 8) | (3 << 32)) && xb_wsw(w, 128, 0) == (XwKind.Bal | (2 << 32)), 204);
    // 3: a failing debit (InsufficientBalance): the call reverts after
    // 2,790 gas, used 37,374, fee 748; the nonce is marked, the fee taken
    xb_setbal(m, 0, 4, 5000000);
    xb_hrec(r, 4, 1, 0, 10000000, now + 10, 3);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Revert && xb_gas(r) == 37374 && xb_fee(m, r) == 748, 301);
    xb_ck(xb_bal(m, 0, 4) == 5000000 - 748 && xb_bal(m, 0, 1) == 1500 && xb_bal(m, 0, fm) == 2734 && xb_ptr(m) == 3, 302);
    xb_ck(n == 96 && xb_wsw(w, 64, 0) == (XwKind.Bal | (4 << 32)), 303);
    // 4: a replay of 1's hash while it lives: invalid, nothing written
    xb_hrec(r, 6, 7, 0, 5, now + 10, 1);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.InvReplay && n == 0 && xb_ptr(m) == 3 && xb_bal(m, 0, 6) == 1000000000, 401);
    // 5: the payer's balance below max fee (2,000): invalid
    xb_setbal(m, 0, 6, 1999);
    xb_hrec(r, 6, 7, 0, 5, now + 10, 5);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.InvFee && n == 0 && xb_ptr(m) == 3 && xb_bal(m, 0, 6) == 1999 && xb_seen(m, r + XR_REPLAY) == 0, 501);
    // 6: a recipient with a receive policy: the generic path, nothing written
    xb_hrec(r, 7, 5, 0, 5, now + 10, 6);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Slow && n == 0 && xb_ptr(m) == 3 && xb_bal(m, 0, 7) == 1000000000 && xb_seen(m, r + XR_REPLAY) == 0, 601);
    // 7: the sender's balance to exactly 0 (a TIP-1060 credit): generic
    xb_setbal(m, 0, 7, 2000 + 5);
    xb_hrec(r, 7, 8, 0, 5, now + 10, 7);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Slow && n == 0 && xb_bal(m, 0, 7) == 2005 && xb_bal(m, 0, 8) == 1000000000, 701);
    // 8: a full ring at its last slot holding an expired hash: evicted,
    // the pointer wraps to 0
    store64(m + XE_MISC + XM_PTR, XE_RN - 1);
    xb_ring_fill(m, XE_RN - 1, now);
    let oh = bufaddr(xb_tmp);
    store64(oh, load64(m + XE_RING + 32 * (XE_RN - 1)));
    store64(oh + 8, load64(m + XE_RING + 32 * (XE_RN - 1) + 8));
    store64(oh + 16, load64(m + XE_RING + 32 * (XE_RN - 1) + 16));
    store64(oh + 24, load64(m + XE_RING + 32 * (XE_RN - 1) + 24));
    xb_ck(xb_seen(m, oh) == now, 800);
    xb_hrec(r, 8, 9, 0, 1, now + 10, 8);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_ptr(m) == 0 && xb_gas(r) == 44230 && xb_fee(m, r) == 885, 801);
    xb_ck(xb_seen(m, oh) == 0 && xb_seen(m, r + XR_REPLAY) == now + 10, 802);
    xb_ck(load64(m + XE_RING + 32 * (XE_RN - 1)) == load64(r + XR_REPLAY), 803);
    xb_ck(n == 160 && xb_wsw(w, 0, 0) == (XwKind.Nonce | (1 << 8) | ((XE_RN - 1) << 32)) && xb_wsw(w, 64, 0) == load64(oh) && xb_wsw(w, 64, 3) == load64(oh + 24), 804);
    // 9: the pointer at slot 0, which holds 1's live hash: the ring is full
    xb_hrec(r, 10, 11, 0, 1, now + 10, 9);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.InvRing && n == 0 && xb_ptr(m) == 0 && xb_bal(m, 0, 10) == 1000000000, 901);
    // 10: past 1's expiry the same transaction evicts it
    now = now + 20;
    store64(m + XE_MISC + XM_NOW, now);
    xb_hrec(r, 10, 11, 0, 1, now + 10, 10);
    n = xb_one(m, r);
    store64(oh, h1a);
    store64(oh + 8, h1b);
    store64(oh + 16, 0);
    store64(oh + 24, 0);
    xb_ck(xb_st(r) == XeStat.Ok && xb_ptr(m) == 1 && xb_seen(m, oh) == 0 && xb_seen(m, r + XR_REPLAY) == now + 10, 1001);
    // 11: valid_before past the 300 s window, or not after now: invalid
    xb_hrec(r, 10, 11, 0, 1, now + 301, 11);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.InvTime && n == 0, 1101);
    xb_hrec(r, 10, 11, 0, 1, now, 12);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.InvTime && n == 0 && xb_ptr(m) == 1, 1102);
    // 12: colliding seen cells (one home, different hashes): deleting the
    // first keeps the others findable (backward shift)
    let hx = bufaddr(xb_tmp);
    let k = 0;
    while k < 3 fuel 3 {
        let q = m + XE_RING + 32 * (100 + k);
        store64(q, (k + 1) << 50);   // equal bits 22..44: one home cell
        store64(q + 8, k + 7);
        store64(q + 16, 0);
        store64(q + 24, 0);
        xe_seen_put(m, q, 100 + k, now + 100 + k);
        k = k + 1;
    }
    let c0 = xe_seen_find(m, m + XE_RING + 3200);
    xb_ck(c0 != 0 && xb_seen(m, m + XE_RING + 3232) == now + 101 && xb_seen(m, m + XE_RING + 3264) == now + 102, 1201);
    if c0 != 0 && c0 <= XE_SCAP {
        xe_seen_del(m, c0 - 1);
    }
    xb_ck(xb_seen(m, m + XE_RING + 3200) == 0 && xb_seen(m, m + XE_RING + 3232) == now + 101 && xb_seen(m, m + XE_RING + 3264) == now + 102, 1202);
    store64(hx, 1 << 50);
    store64(hx + 8, 99);
    store64(hx + 16, 0);
    store64(hx + 24, 0);
    xb_ck(xb_seen(m, hx) == 0, 1203);   // the tag matches, the hash does not
    // 13: the block close: the fee manager's pathUSD balance, collected fees, pointer
    let cw = xe_close(m, w, 0);
    xb_ck(cw == 96 && xb_wsw(w, 0, 0) == (XwKind.Bal | (fm << 32)) && xb_wsw(w, 32, 0) == XwKind.Coll && xb_wsw(w, 64, 0) == XwKind.Ptr && xb_wsw(w, 64, 1) == 1, 1301);
    xb_ck(xb_wsw(w, 32, 1) == xb_bal(m, 0, fm) && xb_bal(m, 0, fm) == 2734 + 885 + 885 && xb_coll(m, 0) == 1986 + 748 + 885 + 885, 1302);
    // 14: a hash in two ring slots (docs/engine/xe_parallel.md item 7): h
    // marked at slot a, expired, marked again at slot b; its one cell names
    // b, so evicting a is refused while b's expiry lives, clears seen[h]
    // once it passed, and a later eviction of b finds nothing
    let sa = 1000;
    let sb = 2000;
    store64(m + XE_MISC + XM_PTR, sa);
    xb_hrec(r, 12, 13, 0, 1, now + 10, 14);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_ptr(m) == sa + 1 && xb_seen(m, r + XR_REPLAY) == now + 10 && xb_seen_pos(m, r + XR_REPLAY) == sa + 1, 1401);
    store64(oh, load64(r + XR_REPLAY));
    store64(oh + 8, load64(r + XR_REPLAY + 8));
    store64(oh + 16, 0);
    store64(oh + 24, 0);
    now = now + 20;
    store64(m + XE_MISC + XM_NOW, now);
    store64(m + XE_MISC + XM_PTR, sb);
    xb_hrec(r, 12, 13, 0, 1, now + 10, 14);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && n == 128 && xb_ptr(m) == sb + 1 && xb_seen(m, oh) == now + 10 && xb_seen_pos(m, oh) == sb + 1, 1402);
    xb_ck(xe_eq32(m + XE_RING + 32 * sa, oh) == 1 && xe_eq32(m + XE_RING + 32 * sb, oh) == 1, 1403);
    store64(m + XE_MISC + XM_PTR, sa);
    xb_hrec(r, 12, 13, 0, 1, now + 10, 15);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.InvRing && n == 0 && xb_ptr(m) == sa && xb_seen(m, oh) == now + 10 && xb_seen(m, r + XR_REPLAY) == 0, 1404);
    now = now + 20;
    store64(m + XE_MISC + XM_NOW, now);
    xb_hrec(r, 12, 13, 0, 1, now + 10, 15);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_ptr(m) == sa + 1 && xb_seen(m, oh) == 0 && xb_seen(m, r + XR_REPLAY) == now + 10 && xb_seen_pos(m, r + XR_REPLAY) == sa + 1, 1405);
    xb_ck(n == 160 && xb_wsw(w, 0, 0) == (XwKind.Nonce | (1 << 8) | (sa << 32)) && xb_wsw(w, 64, 0) == load64(oh) && xb_wsw(w, 64, 1) == load64(oh + 8), 1406);
    let h15 = load64(r + XR_REPLAY);
    store64(m + XE_MISC + XM_PTR, sb);
    xb_hrec(r, 12, 13, 0, 1, now + 10, 16);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_ptr(m) == sb + 1 && xb_seen(m, oh) == 0 && xb_seen(m, r + XR_REPLAY) == now + 10 && xb_seen_pos(m, r + XR_REPLAY) == sb + 1, 1407);
    xb_ck(n == 160 && xb_wsw(w, 0, 0) == (XwKind.Nonce | (1 << 8) | (sb << 32)) && xb_wsw(w, 64, 0) == load64(oh), 1408);
    xb_hrec(r, 12, 13, 0, 1, now + 10, 15);
    xb_ck(load64(r + XR_REPLAY) == h15 && xb_seen(m, r + XR_REPLAY) == now + 10 && xb_seen_pos(m, r + XR_REPLAY) == sa + 1, 1409);
    // 15: the layout: 2 MiB regions, the seen cell's pos + 1 fits 22 bits
    xb_ck(XE_RN + 1 <= XE_PMASK && XE_EXP == XE_SEEN + 8 * XE_SCAP && XE_MISC >= XE_EXP + 8 * XE_RN && XE_BYTES == XE_MISC + 2097152, 1501);
    xb_ck(XE_SEEN % 2097152 == 0 && XE_EXP % 2097152 == 0 && XE_MISC % 2097152 == 0 && XE_SEEN >= XE_RING + 32 * XE_RN, 1502);
    // 16-20: transferWithMemo (XR_K_MEMO), from ring slot 3000 on (empty:
    // no eviction; memos change nothing in the nonce's handling)
    let fm0 = xb_bal(m, 0, fm);
    let cl0 = xb_coll(m, 0);
    store64(m + XE_MISC + XM_PTR, 3000);
    // 16: transferWithMemo in pathUSD (the fee token) 11 -> 12: call gas
    // 9,646 + 30 (a fourth input word) + 2,131 (TransferWithMemo, LOG4 with
    // 32 data bytes) = 11,807, used 35,096 + 11,807 = 46,903, fee
    // ceil(46,903 * 2e10 / 1e12) = 939. The state changes as a transfer's.
    xb_setbal(m, 0, 11, 1000000000);
    xb_setbal(m, 0, 12, 500);
    xb_mrec(r, 11, 12, 0, 1000, now + 10, 31);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_gas(r) == 46903 && xb_fee(m, r) == 939, 1601);
    xb_ck(xb_bal(m, 0, 11) == 1000000000 - 939 - 1000 && xb_bal(m, 0, 12) == 1500 && xb_ptr(m) == 3001 && xb_seen(m, r + XR_REPLAY) == now + 10, 1602);
    xb_ck(n == 128 && xb_wsw(w, 0, 0) == (XwKind.Nonce | (3000 << 32)) && xb_wsw(w, 64, 0) == (XwKind.Bal | (12 << 32)) && xb_wsw(w, 64, 1) == 1500 && xb_wsw(w, 96, 0) == (XwKind.Bal | (11 << 32)) && xb_wsw(w, 96, 1) == 1000000000 - 1939, 1603);
    // 17: transferWithMemo of AlphaUSD 13 -> 14, fee in pathUSD: call gas
    // 20,446 + 2,161 = 22,607, used 57,703, fee 1,155
    xb_setbal(m, 0, 13, 1000000000);
    xb_setbal(m, 1, 13, 100);
    xb_setbal(m, 1, 14, 50);
    xb_mrec(r, 13, 14, 1, 7, now + 10, 32);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_gas(r) == 57703 && xb_fee(m, r) == 1155, 1701);
    xb_ck(xb_bal(m, 1, 13) == 93 && xb_bal(m, 1, 14) == 57 && xb_bal(m, 0, 13) == 1000000000 - 1155 && xb_ptr(m) == 3002, 1702);
    xb_ck(n == 160 && xb_wsw(w, 64, 0) == (XwKind.Bal | (1 << 8) | (13 << 32)) && xb_wsw(w, 96, 0) == (XwKind.Bal | (1 << 8) | (14 << 32)) && xb_wsw(w, 128, 0) == (XwKind.Bal | (13 << 32)), 1703);
    // 18: transferWithMemo's failing debit in the fee token: the call
    // reverts after 2,790 + 30 = 2,820 (no log), used 37,916, fee 759
    xb_setbal(m, 0, 6, 5000000);
    xb_setbal(m, 0, 1, 1500);
    xb_mrec(r, 6, 1, 0, 10000000, now + 10, 33);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Revert && xb_gas(r) == 37916 && xb_fee(m, r) == 759, 1801);
    xb_ck(xb_bal(m, 0, 6) == 5000000 - 759 && xb_bal(m, 0, 1) == 1500 && xb_ptr(m) == 3003, 1802);
    xb_ck(n == 96 && xb_wsw(w, 0, 0) == (XwKind.Nonce | (3002 << 32)) && xb_wsw(w, 64, 0) == (XwKind.Bal | (6 << 32)), 1803);
    // 19: the failing debit in another token (AlphaUSD), fee in pathUSD:
    // transfer reverts after 90 + 100 + 3 x 2,100 + 100 + 2,100 + 2,100 =
    // 10,790 (used 34,584 + 10,790 = 45,374, fee 908), transferWithMemo
    // after 10,820 (used 45,916, fee 919)
    xb_setbal(m, 0, 7, 1000000000);
    xb_setbal(m, 1, 7, 5);
    xb_setbal(m, 1, 1, 1000000);
    xb_hrec(r, 7, 1, 1, 10, now + 10, 34);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Revert && xb_gas(r) == 45374 && xb_fee(m, r) == 908, 1901);
    xb_ck(xb_bal(m, 0, 7) == 1000000000 - 908 && xb_bal(m, 1, 7) == 5 && xb_bal(m, 1, 1) == 1000000 && n == 96, 1902);
    xb_mrec(r, 7, 1, 1, 10, now + 10, 35);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Revert && xb_gas(r) == 45916 && xb_fee(m, r) == 919, 1903);
    xb_ck(xb_bal(m, 0, 7) == 1000000000 - 908 - 919 && xb_bal(m, 1, 7) == 5 && xb_bal(m, 1, 1) == 1000000 && n == 96 && xb_ptr(m) == 3005, 1904);
    // 20: records the kernel leaves to the generic path, nothing written:
    // a refusal code beside the memo kind, a kind past XR_K_MEMO or none,
    // a record not admitted, not hot or without its sender, an unknown
    // flag bit, a token or fee column outside the kernel's (XR_NOCOL: the
    // general tier), a valid_after
    xb_mrec(r, 8, 9, 0, 5, now + 10, 36);
    xr_set_colf(r, 0, 0, XE_XF_WANT | (XR_K_MEMO << XR_K_SHIFT) | (1 << 8));
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Slow && n == 0 && xb_ptr(m) == 3005 && xb_seen(m, r + XR_REPLAY) == 0, 2001);
    xr_set_colf(r, 0, 0, XE_XF_WANT | (3 << XR_K_SHIFT));
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Slow && n == 0 && xb_ptr(m) == 3005 && xb_seen(m, r + XR_REPLAY) == 0, 2003);
    let bad = 0;
    while bad < 9 fuel 9 {
        xb_mrec(r, 8, 9, 0, 5, now + 10, 36);
        let fl = XE_XF_WANT | (XR_K_MEMO << XR_K_SHIFT);
        let tc = 0;
        let fc = 0;
        if bad == 0 {
            fl = XE_XF_WANT;                                   // no kind
        } else if bad == 1 {
            fl = fl & not(XR_F_ADMIT);
        } else if bad == 2 {
            fl = fl & not(XR_F_HOT);
        } else if bad == 3 {
            fl = fl & not(XR_F_SENDER);
        } else if bad == 4 {
            fl = fl | 8;                                       // bit 3
        } else if bad == 5 {
            fl = fl | (1 << 28);
        } else if bad == 6 {
            tc = XR_NOCOL;
        } else if bad == 7 {
            fc = XE_NTOK;
        }
        xr_set_colf(r, tc, fc, fl);
        if bad == 8 {
            store64(r + XR_VA, now - 1);
        }
        n = xb_one(m, r);
        xb_ck(xb_st(r) == XeStat.Slow && n == 0 && xb_ptr(m) == 3005 && xb_seen(m, r + XR_REPLAY) == 0, 2010 + bad);
        bad = bad + 1;
    }
    // the bits the kernel ignores: the calldata's offset (16-27)
    xb_mrec(r, 8, 9, 0, 5, now + 10, 37);
    xr_set_colf(r, 0, 0, XE_XF_WANT | (XR_K_MEMO << XR_K_SHIFT) | (4095 << XR_CD_SHIFT));
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_gas(r) == 46903 && xb_fee(m, r) == 939 && xb_ptr(m) == 3006, 2020);
    // the fee manager and collected fees took every fee of 16-20
    xb_ck(xb_bal(m, 0, fm) == wadd(fm0, 939 + 1155 + 759 + 908 + 919 + 939) && xb_coll(m, 0) == wadd(cl0, 939 + 1155 + 759 + 908 + 919 + 939), 2002);
    // 21: seen runs longer than XE_SK (xe_kern.tl's hot probes): XE_SK + 8
    // hashes planted at one home cell hh (cells hh .. hh + 39, ring slots
    // 2,000,000 + kp, expired but 35); each transaction's probe reads past
    // XE_SK cells, xe_tx1 finishes it off the hot path (XM_SRUN), and the
    // results are the uncapped kernel's, counted once
    let hh = 6000000;
    let sr0 = xb_srun(m);
    let ok0 = xb_stat(m, XeStat.Ok);
    let rp0 = xb_stat(m, XeStat.InvReplay);
    xb_ck(xb_cells_ok(m, hh - 8, hh + 80) == 0, 2100);
    let kp = 0;
    while kp < 40 fuel 40 {          // XE_SK + 8
        let pq = m + XE_RING + 32 * (2000000 + kp);
        xb_phash(pq, hh, kp);
        let pex = now - 1;
        if kp == 35 {
            pex = now + 100;
        }
        xe_seen_put(m, pq, 2000000 + kp, pex);
        kp = kp + 1;
    }
    xb_ck(xb_cells_ok(m, hh - 8, hh + 80) == XE_SK + 8 && xb_pcell(m, 0) == hh + 1 && xb_pcell(m, 39) == hh + 40, 2101);
    kp = 20;
    while kp < 28 fuel 8 {
        xb_setbal(m, 0, kp, 1000000000);
        kp = kp + 1;
    }
    // a: a new hash homed at hh (no eviction): its lookup reads XE_SK
    // occupied cells (run again with the exact cells: absent), and its
    // insert takes the run's empty cell hh + 40 (deferred)
    store64(m + XE_MISC + XM_PTR, 2500000);
    xb_hrec(r, 20, 21, 0, 1, now + 10, 40);
    xb_phash(r + XR_REPLAY, hh, 1);
    store64(r + XR_REPLAY + 8, 5000);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_gas(r) == 44230 && xb_fee(m, r) == 885 && n == 128 && xb_ptr(m) == 2500001, 2102);
    xb_ck(xb_seen(m, r + XR_REPLAY) == now + 10 && xe_seen_find(m, r + XR_REPLAY) == hh + 41 && xb_seen_pos(m, r + XR_REPLAY) == 2500001, 2103);
    xb_ck(xb_srun(m) == wadd(sr0, 1) && xb_spend(m) == 0 && xb_stat(m, XeStat.Ok) == wadd(ok0, 1) && xb_cells_ok(m, hh - 8, hh + 80) == XE_SK + 9, 2104);
    xb_ck(xb_bal(m, 0, 20) == 1000000000 - 886 && xb_bal(m, 0, 21) == 1000000001, 2105);
    // b: a replay of planted hash 35 (live, cell hh + 35): invalid, nothing
    // written
    xb_hrec(r, 22, 23, 0, 1, now + 10, 41);
    xb_phash(r + XR_REPLAY, hh, 35);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.InvReplay && n == 0 && xb_ptr(m) == 2500001 && xb_bal(m, 0, 22) == 1000000000, 2106);
    xb_ck(xb_srun(m) == wadd(sr0, 2) && xb_stat(m, XeStat.InvReplay) == wadd(rp0, 1) && xb_cells_ok(m, hh - 8, hh + 80) == XE_SK + 9, 2107);
    // c: evicting planted hash 1 (cell hh + 1, expired): the shift runs
    // over the 39 cells after it (deferred, with the new hash's insert);
    // every later cell of the run moves back one
    store64(m + XE_MISC + XM_PTR, 2000001);
    xb_hrec(r, 24, 25, 0, 1, now + 10, 42);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_gas(r) == 44230 && n == 160 && xb_ptr(m) == 2000002 && xb_seen(m, r + XR_REPLAY) == now + 10, 2108);
    let oh2 = bufaddr(xb_tmp);
    xb_phash(oh2, hh, 1);
    xb_ck(xb_seen(m, oh2) == 0 && xb_srun(m) == wadd(sr0, 3) && xb_spend(m) == 0 && xb_cells_ok(m, hh - 8, hh + 80) == XE_SK + 8, 2109);
    xb_ck(xb_pcell(m, 0) == hh + 1 && xb_pcell(m, 2) == hh + 2 && xb_pcell(m, 39) == hh + 39, 2110);
    // d: evicting planted hash 36 (now at cell hh + 35, expired): the
    // ring slot's lookup reads XE_SK cells (run again with the exact
    // cells), the shift after it is short
    store64(m + XE_MISC + XM_PTR, 2000036);
    xb_hrec(r, 26, 27, 0, 1, now + 10, 43);
    n = xb_one(m, r);
    xb_ck(xb_st(r) == XeStat.Ok && xb_gas(r) == 44230 && n == 160 && xb_ptr(m) == 2000037 && xb_seen(m, r + XR_REPLAY) == now + 10, 2111);
    xb_phash(oh2, hh, 36);
    xb_ck(xb_seen(m, oh2) == 0 && xb_srun(m) == wadd(sr0, 4) && xb_cells_ok(m, hh - 8, hh + 80) == XE_SK + 7, 2112);
    xb_ck(xb_pcell(m, 35) == hh + 35 && xb_pcell(m, 37) == hh + 36 && xb_pcell(m, 39) == hh + 38 && xb_seen(m, oh2) == 0, 2113);
    xb_ck(xb_stat(m, XeStat.Ok) == wadd(ok0, 3) && xb_stat(m, XeStat.InvReplay) == wadd(rp0, 1), 2114);
    xb_word(15); put_num(xb_fail); xb_word(16); put_num(xb_fail == 0); put(10);
    flush();
    if xb_fail != 0 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    let mode = xb_num(1, 0);
    if mode == 1 {
        return xb_check();
    }
    if mode == 2 {
        return xb_keccak();
    }
    return xb_bench();
}
