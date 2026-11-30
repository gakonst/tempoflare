// eth_feeHistory, the follower's f64 output and the other block methods
// added beside node/rpc.tl: eth_getHeaderByNumber / eth_getHeaderByHash,
// eth_getUncleByBlock{Number,Hash}AndIndex and debug_getRawReceipts.
//
// eth_feeHistory follows reth's EthFees::fee_history (rpc-eth-api
// helpers/fee.rs, headers path) and calculate_reward_percentiles_for_block
// (rpc-eth-types fee_history.rs): block count 0 answers the empty history;
// more than 100 percentiles, one outside 0..=100 or a decreasing list is
// -32602; the count is capped at 1024 and at the newest block + 1; a
// newest block number past the head is -32602 (pending reads as latest).
// Per block: base fee, gas used / gas limit, the blob base fee (Prague's
// update fraction; 1 at excess 0) and blob gas used / Prague's max, and for
// each percentile the effective tip of the tx whose cumulative gas (txs by
// tip, ascending) first reaches total gas * p / 100. The base fees end with
// the next block's (TempoChainSpec::next_block_base_fee at the newest
// block's own timestamp, import.tl imp_t7_base_fee from T7), the blob fees
// with the next block's. Percentiles are read as decimals with at most 6
// fraction digits, and the threshold is computed exactly rather than in
// f64 (they differ only when total * p / 100 lands within an f64 rounding
// of an integer).
//
// A live Rust node answers recent ranges from its FeeHistoryCache (the
// blocks it saw arrive, at most 1124 below its head): there each block has
// a reward row even for an empty percentile list, and each percentile is
// rounded to the cache's resolution (0.25) first (approximate_percentile);
// older ranges, and every range on a node that imported its blocks, come
// from the headers, without rows for an empty list. The follower takes the
// cache path when its head block's timestamp is within RF_LIVE_S of its
// wall clock and the range starts at most RF_CACHE blocks below its head:
// a live follower beside a long-running Rust node; the recorded windows
// replayed by tests/node/rpc are old, so they take the headers path, as
// the Rust node did when they were recorded.
//
// f64 values (gasUsedRatio, blobGasUsedRatio) are written as serde_json
// writes them (ryu): the shortest decimal that reads back as the same
// double, "0.000205884", "1.0", "1.5e-6". rf_ratio rounds u / d to the
// nearest double by long division, then picks the digits with Steele and
// White's free-format algorithm on 160-bit integers (5 limbs of 32 bits).

@deterministic;

const RF_MAXB = 1024;          // reth max_block_history / max_header_history
const RF_MAXP = 100;           // reth max_reward_percentile_count
const RF_PSCALE = 1000000;     // percentiles as integers * 10^6
const RF_BLOB_FRAC = 5007716;  // Prague blob base fee update fraction
const RF_BLOB_TARGET = 786432; // Prague target blob gas per block
const RF_BLOB_MAX = 1179648;   // Prague max blob gas per block
const RF_CACHE = 1124;         // FeeHistoryCacheConfig max_blocks
const RF_RES = 4;              // FeeHistoryCacheConfig resolution
const RF_LIVE_S = 600;

// ---- 160-bit naturals: 5 limbs of 32 bits, little-endian, in u64 cells ----
const RFB_L = 5;
var rfb_r: [u8; 40];
var rfb_s: [u8; 40];
var rfb_mp: [u8; 40];
var rfb_mm: [u8; 40];
var rfb_t: [u8; 40];

@total @span(a, 40) fn rfb_set(a: u64, v: u64) -> u64 {
    store64(a, v & 4294967295);
    store64(a + 8, v >> 32);
    let i = 2;
    while i < RFB_L fuel 8 {
        store64(a + i * 8, 0);
        i = i + 1;
    }
    return 0;
}

@total @span(a, 40) @pre(k < 160) fn rfb_pow2(a: u64, k: u64) -> u64 {
    rfb_set(a, 0);
    store64(a + (k / 32) * 8, 1 << (k % 32));
    return 0;
}

// a *= m (m < 2^32)
@total @span(a, 40) fn rfb_mul(a: u64, m: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < RFB_L fuel 8 {
        let t = wadd(wmul(load64(a + i * 8), m), c);
        store64(a + i * 8, t & 4294967295);
        c = t >> 32;
        i = i + 1;
    }
    return c;
}

// d = a + b
@total @span(d, 40, a, 40, b, 40) fn rfb_add(d: u64, a: u64, b: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < RFB_L fuel 8 {
        let t = wadd(wadd(load64(a + i * 8), load64(b + i * 8)), c);
        store64(d + i * 8, t & 4294967295);
        c = t >> 32;
        i = i + 1;
    }
    return c;
}

// a -= b (a >= b)
@total @span(a, 40, b, 40) fn rfb_sub(a: u64, b: u64) -> u64 {
    let br = 0;
    let i = 0;
    while i < RFB_L fuel 8 {
        let x = load64(a + i * 8);
        let y = wadd(load64(b + i * 8), br);
        if x >= y {
            store64(a + i * 8, x - y);
            br = 0;
        } else {
            store64(a + i * 8, wsub(wadd(x, 4294967296), y));
            br = 1;
        }
        i = i + 1;
    }
    return 0;
}

// 0: a < b, 1: equal, 2: a > b
@total @span(a, 40, b, 40) fn rfb_cmp(a: u64, b: u64) -> u64 {
    let i = RFB_L;
    while i > 0 fuel 8 {
        i = i - 1;
        let x = load64(a + i * 8);
        let y = load64(b + i * 8);
        if x < y { return 0; }
        if x > y { return 2; }
    }
    return 1;
}

// a / m (m < 2^32) as a u64 (the quotient must fit)
@total @span(a, 40) @pre(m > 0 && m < 4294967296) fn rfb_div_u64(a: u64, m: u64) -> u64 {
    let r = 0;
    let q = 0;
    let i = RFB_L;
    while i > 0 fuel 8 {
        i = i - 1;
        let x = (r << 32) | load64(a + i * 8);
        q = (q << 32) | (x / m);
        r = x % m;
    }
    return q;
}

// x (r + m+ for the high test) reaches s: x >= s when bounds are accepted
@total @span(x, 40) fn rf_high(x: u64, ok: u64) -> u64 {
    let c = rfb_cmp(x, rfb_s);
    if ok == 1 { return c >= 1; }
    return c == 2;
}

var rf_dig: [u8; 32];
var rf_nd: u64;
var rf_k: u64;               // decimal point position + 64 (v = 0.d1d2.. * 10^(k-64))
var rf_m: u64;               // the double's 53-bit mantissa
var rf_e: u64;               // its binary exponent + 2048 (v = m * 2^(e-2048))

// u / d (0 < d < 2^62, u <= d * 2^52) to the nearest double, ties to
// even, as rf_m * 2^(rf_e - 2048); 0 when u is 0. The rt_fatal(99) checks
// hold the invariants (r < d, m < 2^nb) the arithmetic relies on: they never
// fire inside the contract, and u > d * 2^52 halts.
@halts("unreviewed") @pre(d > 0 && d < 4611686018427387904) fn rf_to_double(u: u64, d: u64) -> u64 {
    if u == 0 {
        return 0;
    }
    let ip = u / d;
    let r = u % d;
    if ip > 4503599627370496 || r >= d {
        rt_fatal(99);
        return 0;
    }
    let m = 0;
    let e = 2048;
    let nb = 0;
    if ip > 0 {
        let x = ip;
        while x > 0 && nb < 64 fuel 64 {
            nb = nb + 1;
            x = x >> 1;
        }
        m = ip;
    } else {
        // skip the fraction's leading zero bits
        let z = 0;
        while z < 1100 fuel 1100 {
            if r >= d {
                rt_fatal(99);
                return 0;
            }
            r = r * 2;
            if r >= d {
                r = r - d;
                break;
            }
            z = z + 1;
        }
        m = 1;
        nb = 1;
        e = e - z - 1;
    }
    // the loop below lowers e once per bit
    if nb < 53 {
        e = e - (53 - nb);
    }
    while nb < 53 fuel 64 {
        if r >= d || m >= 4503599627370496 {
            rt_fatal(99);
            return 0;
        }
        r = r * 2;
        m = m * 2;
        if r >= d {
            r = r - d;
            m = m + 1;
        }
        nb = nb + 1;
    }
    // round bit, sticky
    if r >= d || m >= 9007199254740992 {
        rt_fatal(99);
        return 0;
    }
    r = r * 2;
    let g = 0;
    if r >= d {
        r = r - d;
        g = 1;
    }
    if g == 1 && (r != 0 || (m & 1) == 1) {
        m = m + 1;
        if m == 9007199254740992 {
            m = 4503599627370496;
            e = e + 1;
        }
    }
    rf_m = m;
    rf_e = e;
    return 1;
}

// The shortest digits of rf_m * 2^(rf_e - 2048) (e < 0, 2 - e < 160) that
// read back as it, nearest on a tie (Steele & White / Burger & Dybvig
// free-format, accepting the interval's ends when the mantissa is even, as
// ryu does): rf_dig[0..rf_nd], rf_k.
fn rf_shortest() -> u64 {
    let m0 = rf_m;
    let e0 = rf_e;
    if m0 >= 9007199254740992 || e0 > 2048 {
        rt_fatal(99);
        return 0;
    }
    let ne = 2048 - e0;
    if ne > 157 {
        rt_fatal(99);
        return 0;
    }
    if m0 == 4503599627370496 {
        rfb_set(rfb_r, m0 * 4);
        rfb_pow2(rfb_s, ne + 2);
        rfb_set(rfb_mp, 2);
        rfb_set(rfb_mm, 1);
    } else {
        rfb_set(rfb_r, m0 * 2);
        rfb_pow2(rfb_s, ne + 1);
        rfb_set(rfb_mp, 1);
        rfb_set(rfb_mm, 1);
    }
    let ok = 1 - (m0 & 1);
    // k = 64 + up - dn; a scaling loop that would have run out of fuel halts
    let up = 0;
    rfb_add(rfb_t, rfb_r, rfb_mp);
    while up < 400 && rf_high(rfb_t, ok) == 1 fuel 400 {
        rfb_mul(rfb_s, 10);
        up = up + 1;
    }
    if up >= 400 && rf_high(rfb_t, ok) == 1 {
        rt_fatal(99);
        return 0;
    }
    let dn = 0;
    rfb_add(rfb_t, rfb_r, rfb_mp);
    rfb_mul(rfb_t, 10);
    while dn < 400 && rf_high(rfb_t, ok) == 0 fuel 400 {
        rfb_mul(rfb_r, 10);
        rfb_mul(rfb_mp, 10);
        rfb_mul(rfb_mm, 10);
        dn = dn + 1;
        rfb_add(rfb_t, rfb_r, rfb_mp);
        rfb_mul(rfb_t, 10);
    }
    let k = 64 + up;
    if (dn >= 400 && rf_high(rfb_t, ok) == 0) || dn > k {
        rt_fatal(99);
        return 0;
    }
    k = k - dn;
    let nd = 0;
    while nd < 30 fuel 32 {
        rfb_mul(rfb_r, 10);
        rfb_mul(rfb_mp, 10);
        rfb_mul(rfb_mm, 10);
        let dg = 0;
        while dg < 10 && rfb_cmp(rfb_r, rfb_s) >= 1 fuel 10 {
            rfb_sub(rfb_r, rfb_s);
            dg = dg + 1;
        }
        if dg >= 10 && rfb_cmp(rfb_r, rfb_s) >= 1 {
            rt_fatal(99);
            return 0;
        }
        let c = rfb_cmp(rfb_r, rfb_mm);
        let lo = 0;
        if ok == 1 { lo = c <= 1; } else { lo = c == 0; }
        rfb_add(rfb_t, rfb_r, rfb_mp);
        let hi = rf_high(rfb_t, ok);
        // the last digit, rounded, when either end is within reach
        let stop = 0;
        if lo == 1 || hi == 1 {
            if lo == 1 && hi == 1 {
                rfb_add(rfb_t, rfb_r, rfb_r);
                if rfb_cmp(rfb_t, rfb_s) >= 1 { dg = dg + 1; }
            } else if hi == 1 {
                dg = dg + 1;
            }
            stop = 1;
        }
        rf_dig[nd] = dg;
        nd = nd + 1;
        if stop == 1 { break; }
    }
    rf_nd = nd;
    rf_k = k;
    return 0;
}

@total fn rf_digit(i: u64) -> u64 {
    return rj_b('0' + rf_dig[i & 31] % 10);
}

// The JSON number of u / d as serde_json writes the f64 (ryu's format64).
// d < 2^62 (gas limits, Prague's max blob gas); a larger one halts.
fn rf_ratio(u: u64, d: u64) -> u64 {
    rj_pre();
    if u == 0 || d == 0 {
        rj_b('0'); rj_b('.'); return rj_b('0');
    }
    if d >= 4611686018427387904 {
        rt_fatal(99);
        return 0;
    }
    if rf_to_double(u, d) == 0 {
        rj_b('0'); rj_b('.'); return rj_b('0');
    }
    rf_shortest();
    let n = rf_nd;
    let kk = rf_k;
    // rf_shortest leaves at most 30 digits and 64 + 400 for k
    if n > 30 || kk > 464 {
        rt_fatal(99);
        return 0;
    }
    // kk: 10^(kk-1) <= v < 10^kk, here kk = rf_k - 64 (signed)
    let i = 0;
    if kk >= 64 + n && kk <= 64 + 16 {
        // 1234e7 -> 12340000000.0
        while i < n fuel 32 { rf_digit(i); i = i + 1; }
        while i < kk - 64 && i < 16 fuel 32 { rj_b('0'); i = i + 1; }
        rj_b('.'); return rj_b('0');
    }
    if kk > 64 && kk <= 64 + 16 {
        // 1234e-2 -> 12.34
        while i < n fuel 32 {
            if i == kk - 64 { rj_b('.'); }
            rf_digit(i);
            i = i + 1;
        }
        return 0;
    }
    if kk + 5 > 64 && kk <= 64 {
        // 1234e-6 -> 0.001234
        rj_b('0'); rj_b('.');
        while i < 64 - kk && i < 8 fuel 8 { rj_b('0'); i = i + 1; }
        i = 0;
        while i < n fuel 32 { rf_digit(i); i = i + 1; }
        return 0;
    }
    rf_digit(0);
    if n > 1 {
        rj_b('.');
        i = 1;
        while i < n fuel 32 { rf_digit(i); i = i + 1; }
    }
    rj_b('e');
    if kk >= 65 {
        rj_afterkey = 1;
        return rj_num(kk - 65);
    }
    rj_b('-');
    rj_afterkey = 1;
    return rj_num(65 - kk);
}

// ---- eth_feeHistory --------------------------------------------------------
var rn_feeHistory: [u8; 16] = "eth_feeHistory";
var rk_baseFeePerGas2: [u8; 16] = "baseFeePerGas";
var rk_gasUsedRatio: [u8; 16] = "gasUsedRatio";
var rk_baseFeePerBlobGas: [u8; 24] = "baseFeePerBlobGas";
var rk_blobGasUsedRatio: [u8; 24] = "blobGasUsedRatio";
var rk_oldestBlock: [u8; 16] = "oldestBlock";
var rk_reward: [u8; 8] = "reward";
var rm_badpct: [u8; 32] = "invalid reward percentiles";
var rm_beyond: [u8; 32] = "request beyond head block";
var rm_nohdr: [u8; 24] = "header not found";

var rf_pct: [u64; 100];
var rf_np: u64;
var rf_bf: [u64; 1024];
var rf_gu: [u64; 1024];
var rf_gl: [u64; 1024];
var rf_bu: [u64; 1024];
var rf_bx: [u64; 1024];      // excess blob gas + 1, 0 when the header has none
var rf_ts: Timestamp;
var rf_tip: [u64; IMP_MAX_TX];  // rf_rewards: the block's tips, ascending
var rf_tg: [u64; IMP_MAX_TX];   // and each one's gas

// A JSON number (non-negative, at most 6 fraction digits) as an integer
// * RF_PSCALE; rpc_bad on anything else, rf_neg when it is negative.
var rf_neg: u64;
@span(a, n) @total fn rf_pct_num(a: u64, n: u64) -> u64 {
    rpc_bad = 0;
    rf_neg = 0;
    let p = 0;
    if n > 0 && load8(a) == '-' {
        rf_neg = 1;
        p = 1;
    }
    let v = 0;
    let nd = 0;
    let fd = 0;
    let frac = 0;
    // p < 64 never stops it: at most 13 digits and one '.' are read
    while p < n && p < 64 fuel 64 {
        let c = load8(a + p);
        if c >= '0' && c <= '9' {
            // v < 10^nd, so v >= 10^12 only when nd > 12
            if nd > 12 || v >= 1000000000000 { rpc_bad = 1; return 0; }
            v = v * 10 + (c - '0');
            nd = nd + 1;
            if frac == 1 { fd = wadd(fd, 1); }
        } else if c == '.' && frac == 0 {
            frac = 1;
        } else {
            break;
        }
        p = p + 1;
    }
    let ex = 0;
    let exneg = 0;
    if p < n && (load8(a + p) == 'e' || load8(a + p) == 'E') {
        p = p + 1;
        if p < n && (load8(a + p) == '-' || load8(a + p) == '+') {
            exneg = load8(a + p) == '-';
            p = p + 1;
        }
        let ed = 0;
        while p < n && ed < 8 fuel 8 {
            let c = load8(a + p);
            if c < '0' || c > '9' { break; }
            if ex >= 10000000 { break; } // never: ex < 10^ed
            ex = ex * 10 + (c - '0');
            ed = ed + 1;
            p = p + 1;
        }
        if ed == 0 { rpc_bad = 1; return 0; }
    }
    if nd == 0 || p != n {
        rpc_bad = 1;
        return 0;
    }
    // v * 10^(6 - fd +- ex)
    if ex >= 100000000 { rpc_bad = 1; return 0; } // never: at most 8 digits
    let sh = 6 + ex;
    if exneg == 1 {
        if ex > 6 + 12 { rpc_bad = 1; return 0; }
        sh = 6;
        fd = wadd(fd, ex);
    }
    // the it < 64 bounds stop only runs that ran out of fuel before
    let it = 0;
    while fd > 0 && sh > 0 && it < 64 fuel 64 {
        fd = fd - 1;
        sh = sh - 1;
        it = it + 1;
    }
    it = 0;
    while fd > 0 && it < 64 fuel 64 {
        if v % 10 != 0 { rpc_bad = 1; return 0; }
        v = v / 10;
        fd = fd - 1;
        it = it + 1;
    }
    it = 0;
    while sh > 0 && it < 64 fuel 64 {
        if v > 1000000000000 { return 1000000000000; }
        v = v * 10;
        sh = sh - 1;
        it = it + 1;
    }
    return v;
}

// A u64 param given as a quantity string or a JSON integer.
@span(a, n) @pre(n <= 268435456) fn rf_u64_param(a: u64, n: u64) -> u64 {
    rpc_bad = 0;
    if n > 0 && load8(a) == '"' {
        let v = rq_qty(a, n);
        rpc_bad = rq_bad;
        return v;
    }
    let v = 0;
    let i = 0;
    if n == 0 || n > 20 { rpc_bad = 1; return 0; }
    while i < n fuel 24 {
        let c = load8(a + i);
        if c < '0' || c > '9' { rpc_bad = 1; return 0; }
        // above 2^64 - 1 trapped before
        if v > 1844674407370955161 { rpc_bad = 1; return 0; }
        let t = v * 10;
        let dd = c - '0';
        if dd > 18446744073709551615 - t { rpc_bad = 1; return 0; }
        v = t + dd;
        i = i + 1;
    }
    return v;
}

// fake_exponential(1, excess, RF_BLOB_FRAC) (EIP-4844). An overflow or a
// series past 4096 terms halts (rt_fatal(99)), where it trapped before.
const RF_U64_MAX = 18446744073709551615;
@halts("unreviewed") fn rf_blob_fee(excess: u64) -> u64 {
    if excess == 0 {
        return 1;
    }
    let i = 1;
    let out = 0;
    let acc = RF_BLOB_FRAC;
    while acc > 0 && i <= 4096 fuel 4096 {
        if out > RF_U64_MAX - acc || acc > RF_U64_MAX / excess {
            rt_fatal(99);
            return 0;
        }
        out = out + acc;
        acc = acc * excess / (RF_BLOB_FRAC * i);
        i = i + 1;
    }
    if acc > 0 {
        rt_fatal(99);
        return 0;
    }
    return out / RF_BLOB_FRAC;
}

// Receipt k < ntx (checked) of the open block as its EIP-2718 hex string.
@halts("unreviewed") fn rpc_rcpt_hex(k: u64) -> u64 {
    if rs_bloom == 0 {
        return 0;
    }
    let e = rpc_txe(k);
    let i = 0;
    while i < 256 fuel 256 {
        store8(rs_bloom + i, 0);
        i = i + 1;
    }
    let ln = rs_logs_len(rpc_rs, e);
    let lp = rs_logs_at(rpc_rs, e, ln);
    if ln > 0 {
        imp_logs_bloom(rs_bloom, lp, ln);
    }
    enc_init();
    let ty = TxType(pool_o(rpc_tx_slot(k)));
    if ty != TxType.Legacy {
        enc_byte(ty);
    }
    let ls = enc_list_begin();
    enc_u64(load64(e + 88));
    enc_u64(load64(e + 96));
    if rs_bloom == 0 {
        return 0;
    }
    enc_str(rs_bloom, 256);
    if ln > 0 {
        enc_copy(lp, ln);
    } else {
        enc_byte(192);
    }
    enc_list_end(ls);
    let n = wp;
    if n > ENC_CAP {
        rt_fatal(99);
        return 0;
    }
    return rj_hex(enc_at(0, n), n);
}


// The rewards row of the open block (rpc_open) for rf_pct. A block with
// more than IMP_MAX_TX txs or a decreasing cumulative gas halts, where it
// trapped before.
fn rf_rewards(bf: u64) -> u64 {
    let n = rpc_ntx();
    if n > IMP_MAX_TX {
        rt_fatal(99);
        return 0;
    }
    let prev = 0;
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        let cum = load64(rpc_txe(k) + 96);
        let ep = rpc_eff_price(rpc_tx_slot(k), bf);
        let tip = 0;
        if ep > bf { tip = ep - bf; }
        if cum < prev {
            rt_fatal(99);
            return 0;
        }
        // insertion by tip, ascending
        let j = k;
        while j > 0 && rf_tip[j - 1] > tip fuel IMP_MAX_TX {
            rf_tip[j] = rf_tip[j - 1];
            rf_tg[j] = rf_tg[j - 1];
            j = j - 1;
        }
        rf_tip[j] = tip;
        rf_tg[j] = cum - prev;
        prev = cum;
        k = k + 1;
    }
    let total = prev;
    rj_arr();
    let ti = 0;
    let acc = 0;
    if n > 0 { acc = rf_tg[0]; }
    let i = 0;
    while i < rf_np && i < RF_MAXP fuel RF_MAXP {
        if n == 0 {
            rj_qty(0);
        } else {
            rfb_set(rfb_t, total);
            rfb_mul(rfb_t, rf_pct[i]);
            let th = rfb_div_u64(rfb_t, 100 * RF_PSCALE);
            let it = 0;
            while it < IMP_MAX_TX && acc < th && ti + 1 < n fuel IMP_MAX_TX {
                it = it + 1;
                ti = ti + 1;
                let g = rf_tg[ti];
                if acc > RF_U64_MAX - g {
                    rt_fatal(99);
                    return 0;
                }
                acc = acc + g;
            }
            if ti >= IMP_MAX_TX {
                rt_fatal(99);
                return 0;
            }
            rj_qty(rf_tip[ti]);
        }
        i = i + 1;
    }
    rj_end_arr();
    return 0;
}

fn m_fee_history() -> u64 {
    if rpc_np < 2 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    let n1 = rpc_pl[1];
    if n0 > RQ_CAP || n1 > RQ_CAP {
        return rpc_inv();
    }
    let cnt = rf_u64_param(rq_param(0, n0), n0);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    // newest block: a tag or number (not a hash)
    if n1 == 0 || load8(rq_param(1, 1)) != '"' {
        return rpc_inv();
    }
    let s0 = rpc_sel_tag(rq_param(1, n1), n1);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    // pending reads as latest
    if rpc_sel_pend == 1 && rs_have == 1 {
        s0 = rs_slot(rs_head);
    }
    let has_p = 0;
    rf_np = 0;
    let pnull = 1;
    if rpc_np > 2 {
        pnull = rpc_pl[2] == 4 && load8(rq_param(2, 1)) == 'n';
    }
    if pnull == 0 {
        let n2 = rpc_pl[2];
        if n2 > RQ_CAP {
            return rpc_inv();
        }
        let c = rq_elems(rq_param(2, n2), n2);
        if c == 4294967295 {
            return rpc_inv();
        }
        has_p = 1;
        let i = 0;
        let bad = 0;
        // rq_elems keeps the first 64 elements only
        while i < c && i < 64 fuel 64 {
            let en = rq_en[i];
            let v = rf_pct_num(rq_elem(i, en), en);
            if rpc_bad == 1 { return rpc_inv(); }
            if rf_neg == 1 && v != 0 { bad = 1; }
            if v > 100 * RF_PSCALE { bad = 1; }
            if i < RF_MAXP {
                rf_pct[i] = v;
                if i > 0 && rf_pct[i - 1] > v { bad = 1; }
            }
            i = i + 1;
        }
        if c > 64 {
            bad = 1;
        }
        if cnt != 0 && (c > RF_MAXP || bad == 1) {
            return rpc_fail(1, 32602, rm_badpct, 32);
        }
        // c <= RF_MAXP whenever cnt != 0; with cnt 0 rf_np is not read
        if c <= RF_MAXP {
            rf_np = c;
        }
    }
    if cnt == 0 {
        rj_obj();
        rj_key(rk_gasUsedRatio); rj_arr(); rj_end_arr();
        rj_key(rk_oldestBlock); rj_qty(0);
        return rj_end_obj();
    }
    if cnt > RF_MAXB {
        cnt = RF_MAXB;
    }
    let tagged = load8(rq_param(1, 2) + 1) != '0';
    if tagged == 0 && (rs_have == 0 || rpc_sel_num > rs_head) {
        return rpc_fail(1, 32602, rm_beyond, 32);
    }
    if s0 == RS_NONE {
        return rpc_fail(1, 32001, rm_nohdr, 24);
    }
    let end = rpc_sel_num;
    // a held block's number (a tag reads the head or below it)
    if end >= 4611686018427387904 {
        rt_fatal(99);
        return 0;
    }
    let e1 = end + 1;
    if e1 < cnt {
        cnt = e1;
    }
    if cnt > e1 {
        rt_fatal(99);
        return 0;
    }
    let start = e1 - cnt;
    // the headers, all held
    let i = 0;
    while i < cnt fuel RF_MAXB {
        let s = rs_slot(start + i);
        if s == RS_NONE {
            return rpc_fail(1, 32602, rm_badrange, 32);
        }
        rs_pool_mark();
        if rpc_open(s) == 0 {
            rs_pool_release();
            return rpc_fail(1, 32602, rm_badrange, 32);
        }
        let inner = imp_inner(fld(rpc_root, 0));
        rf_bf[i] = rpc_basefee();
        rf_gu[i] = pool_v(fld(inner, 10));
        rf_gl[i] = pool_v(fld(inner, 9));
        rf_bu[i] = 0;
        rf_bx[i] = 0;
        if pool_l(inner) > 18 {
            rf_bu[i] = pool_v(fld(inner, 17));
            let x = pool_v(fld(inner, 18));
            if x == RF_U64_MAX {
                rt_fatal(99);
                return 0;
            }
            rf_bx[i] = x + 1;
        }
        rf_ts = rpc_ts();
        rs_pool_release();
        i = i + 1;
    }
    let last = cnt - 1;
    rj_obj();
    rj_key(rk_baseFeePerGas2);
    rj_arr();
    i = 0;
    while i < cnt fuel RF_MAXB { rj_qty(rf_bf[i]); i = i + 1; }
    let f = imp_hf_at(rf_ts);
    if hf_at(f, Hardfork.T7) {
        rj_qty(imp_t7_base_fee(rf_bf[last], rf_gu[last]));
    } else if hf_at(f, Hardfork.T1) {
        rj_qty(T1_BASE_FEE);
    } else {
        rj_qty(T0_BASE_FEE);
    }
    rj_end_arr();
    rj_key(rk_gasUsedRatio);
    rj_arr();
    i = 0;
    while i < cnt fuel RF_MAXB { rf_ratio(rf_gu[i], rf_gl[i]); i = i + 1; }
    rj_end_arr();
    rj_key(rk_baseFeePerBlobGas);
    rj_arr();
    i = 0;
    while i < cnt fuel RF_MAXB {
        let bx = rf_bx[i];
        if bx == 0 { rj_qty(0); } else { rj_qty(rf_blob_fee(bx - 1)); }
        i = i + 1;
    }
    let bxl = rf_bx[last];
    if bxl == 0 {
        rj_qty(0);
    } else {
        let b = bxl - 1;
        let u = rf_bu[last];
        if b > RF_U64_MAX - u {
            rt_fatal(99);
            return 0;
        }
        let x = b + u;
        if x < RF_BLOB_TARGET { x = 0; } else { x = x - RF_BLOB_TARGET; }
        rj_qty(rf_blob_fee(x));
    }
    rj_end_arr();
    rj_key(rk_blobGasUsedRatio);
    rj_arr();
    i = 0;
    while i < cnt fuel RF_MAXB { rf_ratio(rf_bu[i], RF_BLOB_MAX); i = i + 1; }
    rj_end_arr();
    rj_key(rk_oldestBlock); rj_qty(start);
    let cached = 0;
    if rs_head < start + RF_CACHE {
        rs_pool_mark();
        if rpc_open(rs_slot(rs_head)) == 1 {
            let now = fol_now_us() / 1000000;
            let ts = rpc_ts();
            if ts > RF_U64_MAX - RF_LIVE_S {
                rt_fatal(99);
                return 0;
            }
            if now < ts + RF_LIVE_S {
                cached = 1;
            }
        }
        rs_pool_release();
    }
    if cached == 1 {
        // approximate_percentile: round to the nearest 1 / RF_RES
        i = 0;
        while i < rf_np && i < RF_MAXP fuel RF_MAXP {
            let p = rf_pct[i];
            if p > 100 * RF_PSCALE {
                rt_fatal(99);
                return 0;
            }
            let q = (p * RF_RES + RF_PSCALE / 2) / RF_PSCALE;
            rf_pct[i] = q * (RF_PSCALE / RF_RES);
            i = i + 1;
        }
    }
    if has_p == 1 {
        rj_key(rk_reward);
        rj_arr();
        if rf_np > 0 || cached == 1 {
            i = 0;
            while i < cnt fuel RF_MAXB {
                rs_pool_mark();
                if rpc_open(rs_slot(start + i)) == 1 {
                    rf_rewards(rf_bf[i]);
                }
                rs_pool_release();
                i = i + 1;
            }
        }
        rj_end_arr();
    }
    return rj_end_obj();
}

// ---- headers, uncles, raw receipts ------------------------------------------
var rn_headerByNumber: [u8; 24] = "eth_getHeaderByNumber";
var rn_headerByHash: [u8; 24] = "eth_getHeaderByHash";
var rn_uncleByNumIdx: [u8; 40] = "eth_getUncleByBlockNumberAndIndex";
var rn_uncleByHashIdx: [u8; 40] = "eth_getUncleByBlockHashAndIndex";

fn m_header_by(by_hash: u64) -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let s = rpc_sel0(by_hash);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    if s == RS_NONE {
        return rj_null();
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    rpc_head_json(3);
    rs_pool_release();
    return 0;
}

// Tempo blocks have no ommers: null for any block and index.
fn m_uncle_by(by_hash: u64) -> u64 {
    if rpc_np < 2 {
        return rpc_inv();
    }
    rpc_sel0(by_hash);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    let n1 = rpc_pl[1];
    if n1 > RQ_CAP {
        return rpc_inv();
    }
    rq_qty(rq_param(1, n1), n1);
    if rq_bad == 1 {
        return rpc_inv();
    }
    return rj_null();
}

var rm_blocknf: [u8; 16] = "block not found";
// debug_getRawReceipts: each receipt's EIP-2718 encoding (type byte, then
// rlp([status, cumulative gas, bloom, logs])).
fn m_raw_receipts() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let s = 0;
    let n0 = rpc_pl[0];
    if n0 > RQ_CAP {
        return rpc_inv();
    }
    if n0 == 68 && load8(rq_param(0, 2) + 1) == '0' {
        s = rpc_sel_hashv(rq_param(0, n0), n0);
    } else {
        s = rpc_sel_tag(rq_param(0, n0), n0);
    }
    if rpc_bad == 1 {
        return rpc_inv();
    }
    // reth: receipts_by_block_id(..).ok_or(HeaderNotFound)
    if s == RS_NONE {
        return rpc_fail(1, 32001, rm_blocknf, 16);
    }
    // a block without txs (genesis among them) has no receipts to keep
    let rec = rs_rec(s);
    if (load64(rec + 24) & RS_F_RCPT) == 0 && load64(rec + 8) != 0 {
        return rpc_fail(1, 32001, rm_blocknf, 16);
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rpc_fail(1, 32001, rm_blocknf, 16);
    }
    rj_arr();
    let ntx = rpc_ntx();
    let k = 0;
    while k < ntx && k < IMP_MAX_TX fuel IMP_MAX_TX {
        rpc_rcpt_hex(k);
        k = k + 1;
    }
    if k < ntx {
        rt_fatal(99);
        return 0;
    }
    rj_end_arr();
    rs_pool_release();
    return 0;
}

// Called from rpc_extra (node/rpc.tl): 1 when m is one of these methods,
// its answer's return in rpc_extra_ret. m holds the mn bytes of the
// request's method name; a name past 65536 bytes is none of them.
@roots(report) @span(m, mn) fn rpc_more(m: u64, mn: u64) -> u64 {
    if mn > 65536 { return 0; }
    if rq_eq(m, mn, rn_feeHistory) == 1 { rpc_extra_ret = m_fee_history(); return 1; }
    if rq_eq(m, mn, rn_headerByNumber) == 1 { rpc_extra_ret = m_header_by(0); return 1; }
    if rq_eq(m, mn, rn_headerByHash) == 1 { rpc_extra_ret = m_header_by(1); return 1; }
    if rq_eq(m, mn, rn_uncleByNumIdx) == 1 { rpc_extra_ret = m_uncle_by(0); return 1; }
    if rq_eq(m, mn, rn_uncleByHashIdx) == 1 { rpc_extra_ret = m_uncle_by(1); return 1; }
    if rq_eq(m, mn, rn_rawReceipts) == 1 { rpc_extra_ret = m_raw_receipts(); return 1; }
    return 0;
}

unitless m_header_by.by_hash "a 0/1 flag: select the block by hash rather than by number, not a hash";
unitless m_uncle_by.by_hash "a 0/1 flag: select the block by hash rather than by number, not a hash";
