// eth_gasPrice, eth_maxPriorityFeePerGas and eth_blobBaseFee for the tl
// follower, beside node/rpc.tl (rpc_gas_dispatch, called from its
// dispatcher).
//
// The tip follows reth's GasPriceOracle::suggest_tip_cap (rpc-eth-types
// gas_oracle.rs at the reth tempo v1.18.3 pins) with the config tempo
// starts it with (bin/tempo defaults.rs: reth's defaults, but
// gpo.ignoreprice 0 and gpo.default-suggested-fee 0): from the head
// back, at most min(head number, 2 * 1024) blocks, each block gives the
// SAMPLE_NUMBER (3) lowest effective tips of its txs (min(max priority
// fee, max fee - base fee), or gas price - base fee; a tx whose fee cap is
// under the base fee and one whose sender is the block's beneficiary are
// skipped), or one 0 when it gives none; the walk stops once 20 blocks
// gave tips. The tip is the sorted values' element (len - 1) * 60 / 100,
// capped at 500 gwei; with no values (head 0) the last price, 0 at start.
// reth keeps the last price per head hash and each block's tips in an
// LRU; so does this (rg_lk/rg_lp, and per store slot the block's tips,
// keyed by number and hash). A follower that started past genesis walks
// only the blocks it holds (reth would read the rest from its database).
// eth_maxPriorityFeePerGas is that tip, eth_gasPrice the tip plus the
// head's own base fee (LoadFee::gas_price), eth_blobBaseFee the next
// block's blob base fee from the head's excess and used blob gas
// (LoadFee::blob_base_fee: node/rpc_fee.tl's Prague parameters).

@deterministic;

const RG_BLOCKS = 20;          // gpo.blocks
const RG_PCT = 60;             // gpo.percentile
const RG_SAMPLE = 3;           // SAMPLE_NUMBER
const RG_WALK = 2048;          // 2 * max_block_history
const RG_IGNORE = 0;           // gpo.ignoreprice (tempo)
const RG_MAX = 500000000000;   // gpo.maxprice
const RG_DEFAULT = 0;          // gpo.default-suggested-fee (tempo)
const RG_E = 48;               // cache entry: number + 1, hash key, count, 3 tips
const RG_EW = 6;               // RG_E / 8 words
const RG_CW = 393216;          // RS_SLOTS * RG_EW words
const RG_CN = 3145728;         // RS_SLOTS * RG_E bytes

var rn_gasPrice: [u8; 16] = "eth_gasPrice";
var rn_maxPrio: [u8; 32] = "eth_maxPriorityFeePerGas";
var rn_blobBaseFee: [u8; 16] = "eth_blobBaseFee";
var rm_rg_nohdr: [u8; 24] = "header not found";
var rm_rg_noblob: [u8; 32] = "excess blob gas missing";

var rg_cache: u64;             // RS_SLOTS entries of RG_E bytes, RG_CN (mmap on first use)
var rg_lk: u64;                // hash key of the head rg_lp was computed for, 0 none
var rg_lp: u64;                // RG_DEFAULT (0) until the first walk
var rg_v: [u64; 64];           // tips of the populated blocks walked
var rg_nv: u64;

// The cache entry of store slot s (s < RS_SLOTS), filled from its block
// when stale: its first word in rg_cache. A slot past RS_SLOTS halts.
// rg_block's cache, mapped on first use (at startup by node/val_glue.tl
// nd_warm).
@total fn rg_cache_buf() -> u64 {
    if rg_cache == 0 {
        rg_cache = nd_mmap(RG_CN);
    }
    return 0;
}

fn rg_block(s: u64) -> u64 {
    rg_cache_buf();
    if s >= RS_SLOTS {
        exit(99);
    }
    let e = s * RG_EW;
    let rec = rs_rec(s);
    let num = mem_ld64(rec, 10, 0);
    let k = rs_key(rec + 32);
    if rg_cache == 0 {
        exit(99);                       // never: nd_mmap halts on failure
    }
    if mem_ld64(rg_cache, RG_CW, e) == wadd(num, 1) && mem_ld64(rg_cache, RG_CW, e + 1) == k {
        return e;
    }
    // the RG_SAMPLE lowest tips, ascending
    let t0 = 0;
    let t1 = 0;
    let t2 = 0;
    let c = 0;
    rs_pool_mark();
    if rpc_open(s) == 1 {
        let bf = rpc_basefee();
        let ben = pool_span(fld(imp_inner(fld(rpc_root, 0)), 2), 20);
        let n = mem_ld64(rpc_hdr(), 10, 1);
        let i = 0;
        while i < n && i < IMP_MAX_TX fuel IMP_MAX_TX {
            let ep = rpc_eff_price(rpc_tx_slot(i), bf);
            if ep >= bf && ep - bf >= RG_IGNORE && mem_eq(rpc_txe(i), ben, 20) == 0 {
                let tip = ep - bf;
                if c == 0 {
                    t0 = tip;
                    c = 1;
                } else if c == 1 {
                    if t0 > tip { t1 = t0; t0 = tip; } else { t1 = tip; }
                    c = 2;
                } else if c == 2 {
                    if t1 > tip {
                        t2 = t1;
                        if t0 > tip { t1 = t0; t0 = tip; } else { t1 = tip; }
                    } else {
                        t2 = tip;
                    }
                    c = 3;
                } else if t2 > tip {
                    if t1 > tip {
                        t2 = t1;
                        if t0 > tip { t1 = t0; t0 = tip; } else { t1 = tip; }
                    } else {
                        t2 = tip;
                    }
                }
            }
            i = i + 1;
        }
    }
    rs_pool_release();
    if rg_cache == 0 {
        exit(99);                       // never: set above
    }
    if c >= 1 { mem_st64(rg_cache, RG_CW, e + 3, t0); }
    if c >= 2 { mem_st64(rg_cache, RG_CW, e + 4, t1); }
    if c >= 3 { mem_st64(rg_cache, RG_CW, e + 5, t2); }
    mem_st64(rg_cache, RG_CW, e, wadd(num, 1));
    mem_st64(rg_cache, RG_CW, e + 1, k);
    mem_st64(rg_cache, RG_CW, e + 2, c);
    return e;
}

// The suggested tip at the head; rg_err = 1 when there is no head.
var rg_err: u64;
fn rg_tip() -> u64 {
    rg_err = 0;
    if rs_have == 0 {
        rg_err = 1;
        return 0;
    }
    let hs = rs_slot(rs_head);
    if hs == RS_NONE {
        rg_err = 1;
        return 0;
    }
    let hk = rs_key(rs_rec(hs) + 32);
    if rg_lk != 0 && rg_lk == hk {
        return rg_lp;
    }
    let maxb = rs_head;
    if maxb > RG_WALK { maxb = RG_WALK; }
    // at most RG_BLOCKS blocks give RG_SAMPLE tips each: rg_nv <= 60
    rg_nv = 0;
    let zeros = 0;
    let filled = 0;
    let i = 0;
    while i < maxb && i < RG_WALK fuel RG_WALK {
        if i > rs_head { break; }       // never: maxb <= rs_head
        let s = rs_slot(rs_head - i);
        if s >= RS_SLOTS { break; }     // RS_NONE
        rg_block(s);
        let e = s * RG_EW;              // rg_block's entry
        if rg_cache == 0 { break; }     // never: rg_block maps it
        let c = mem_ld64(rg_cache, RG_CW, e + 2);
        if c == 0 {
            if zeros < RG_WALK { zeros = zeros + 1; }   // always: zeros <= i
        } else {
            let j = 0;
            while j < c && j < RG_SAMPLE && rg_nv < 64 fuel RG_SAMPLE {
                rg_v[rg_nv] = mem_ld64(rg_cache, RG_CW, e + 3 + j);
                rg_nv = rg_nv + 1;
                j = j + 1;
            }
            filled = filled + 1;
        }
        if filled >= RG_BLOCKS { break; }
        i = i + 1;
    }
    let price = rg_lp;
    let nv = rg_nv;
    let total = wadd(zeros, nv);
    // total <= RG_WALK + 60 and nv <= 60 (the walk's bounds)
    if total > 0 && total <= RG_WALK + 64 && nv <= 64 {
        // insertion sort of the (at most 60) tips; the zeros sort first
        let a = 1;
        while a < nv && a < 64 fuel 64 {
            let v = rg_v[a];
            let b = a;
            while b > 0 && b < 64 && rg_v[b - 1] > v fuel 64 {
                rg_v[b] = rg_v[b - 1];
                b = b - 1;
            }
            rg_v[b] = v;
            a = a + 1;
        }
        let idx = (total - 1) * RG_PCT / 100;
        if idx < zeros {
            price = 0;
        } else {
            let q = idx - zeros;
            if q < nv && q < 64 {
                price = rg_v[q];
            }
        }
    }
    if price > RG_MAX { price = RG_MAX; }
    rg_lp = price;
    rg_lk = hk;
    return price;
}

fn m_gas_price(with_base: u64) -> u64 {
    let tip = rg_tip();
    if rg_err == 1 {
        return rpc_fail(1, 32001, rm_rg_nohdr, 24);
    }
    if with_base == 0 {
        return rj_qty(tip);
    }
    rs_pool_mark();
    let bf = 0;
    if rpc_open(rs_slot(rs_head)) == 1 {
        bf = rpc_basefee();
    }
    rs_pool_release();
    let g = 18446744073709551615;       // saturate: a base fee this high is not a real header's
    if bf <= 18446744073709551615 - tip {
        g = tip + bf;
    }
    return rj_qty(g);
}

fn m_blob_base_fee() -> u64 {
    if rs_have == 0 || rs_slot(rs_head) == RS_NONE {
        return rpc_fail(1, 32001, rm_rg_nohdr, 24);
    }
    rs_pool_mark();
    if rpc_open(rs_slot(rs_head)) == 0 {
        rs_pool_release();
        return rpc_fail(1, 32001, rm_rg_nohdr, 24);
    }
    let inner = imp_inner(fld(rpc_root, 0));
    if pool_l(inner) <= 18 {
        rs_pool_release();
        return rpc_fail(1, 32000, rm_rg_noblob, 32);
    }
    let xe = pool_v(fld(inner, 18));
    let xu = pool_v(fld(inner, 17));
    let x = 18446744073709551615;       // saturate: no real header's sum overflows
    if xe <= 18446744073709551615 - xu {
        x = xe + xu;
    }
    rs_pool_release();
    if x < RF_BLOB_TARGET { x = 0; } else { x = x - RF_BLOB_TARGET; }
    return rj_qty(rf_blob_fee(x));
}

// Called from rpc_dispatch (node/rpc.tl): 1 when m is one of these
// methods, its answer's return in rpc_gas_ret.
var rpc_gas_ret: u64;
@roots(report) @span(m, mn) fn rpc_gas_dispatch(m: u64, mn: u64) -> u64 {
    if mn > 65536 {
        return 0;                       // no method name here is that long
    }
    if rq_eq(m, mn, rn_gasPrice) == 1 { rpc_gas_ret = m_gas_price(1); return 1; }
    if rq_eq(m, mn, rn_maxPrio) == 1 { rpc_gas_ret = m_gas_price(0); return 1; }
    if rq_eq(m, mn, rn_blobBaseFee) == 1 { rpc_gas_ret = m_blob_base_fee(); return 1; }
    return 0;
}

unitless rpc_gas_ret "the return value of the gas method rpc_gas_dispatch ran (its status), not gas";
