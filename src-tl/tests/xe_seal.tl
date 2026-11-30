// xe_seal's roots (src-tl/xe/xe_seal.tl) against the node's code for the
// same blocks. Ordered tries: xsl_root against store/mpt.tl's builder, the
// code node/propose.tl pr_root and node/import.tl imp_rq_roots hash
// through store/trie_iface.tl, keys rlp(k) from node/rlp.tl's enc_u64 as
// theirs. Hot receipts: each one byte for byte against the node's encoder
// (node/rlp.tl's enc_* in import.tl imp_receipt_enc's order, its log list
// in node/rlp.tl's generic list encoding, its bloom by a copy of import.tl
// imp_logs_bloom and imp_bloom_add), and the block's transactions root,
// receipts root and bloom against the same reference.
//
//   xe_seal 1 SEED       tries of n = 0, 1, 2, 3, 15, 16, 17, 127, 128, 129,
//                        255, 256, 1000, 40000 and 24 random n, value sizes
//                        random (1 to 400 bytes, a quarter under 32), and
//                        of every n to 300 with values of 1 or 2 bytes (inline leaves and branches)
//   xe_seal 2 SEED N M H hot blocks (H 1: with the helper, xsl_start):
//                        random hot transactions (M percent
//                        transferWithMemo, default 55; reverts, zero
//                        fees, 4 tokens, 3,000 accounts) with every
//                        tenth one a generic receipt (xsl_put_gen), blocks
//                        of 0, 1, 2, 17, 129, 300, 2000 and N transactions
//   xe_seal 3 SEED       the canary: a value byte changed after the
//                        reference, a status flipped in xe_seal's inputs
//                        and a transferWithMemo put as a transfer must all
//                        be caught (exit 1 when they are)
//   xe_seal 4 N SEED R M the microbenchmark: N hot transactions (M percent
//                        transferWithMemo, default 55; a 190-byte transfer,
//                        a 222-byte memo transfer, 2,000 accounts), xsl_block cold, then
//                        wall time without and with the helper (wall, wall2; cpu2 this
//                        process's CPU with it), then
//                        warm R times, the transactions root alone, and the
//                        reference path (mpt.tl ordered tries, imp_receipt_enc's
//                        encoding and imp_logs_bloom); prints ns per transaction
//
// Prints one line; exit 0 iff no mismatch (mode 3: exit 1 iff caught).

const XT_POOL = 268435456;        // values, records and reference receipts
const XT_RREF = 134217728;        // reference receipts from here (offsets xt_qo)
const XT_RECB = 100663296;        // records from here (XR_SZ each)
const XT_MAXN = 131072;
const XT_NA = 3000;

var xt_pool: u64;
var xt_rng: u64;
var xt_bad: u64;
var xt_n_ok: u64;
var xt_arg: [u8; 64];
var xt_ts: [u8; 16];
var xt_off: [u64; XT_MAXN];       // value k at xt_pool + xt_off[k], xt_len[k] bytes
var xt_len: [u64; XT_MAXN];
var xt_qo: [u64; XT_MAXN];        // reference receipt k at xt_pool + XT_RREF + xt_qo[k]
var xt_ql: [u64; XT_MAXN];
var xt_gen: [u64; XT_MAXN];       // 1: put as a generic receipt
var xt_st: [u64; XT_MAXN];
var xt_gas: [u64; XT_MAXN];
var xt_fee: [u64; XT_MAXN];
var xt_addr: [u8; 60000];         // XT_NA addresses
var xt_tok: [u8; 100];            // 5 tokens: pathUSD (the fee token), then 4 others
var xt_fm: [u8; 32];
var xt_topic: [u8; 32];
var xt_w1: [u8; 32];
var xt_w2: [u8; 32];
var xt_amt: [u8; 32];
var xt_feew: [u8; 32];
var xt_logs: [u8; 4096];
var xt_rb: [u8; 256];
var xt_bl: [u8; 256];             // the reference block bloom
var xt_out: [u8; 320];
var xt_ref: [u8; 64];
var xt_rcpt: [u8; 4096];
var xt_tsig: [u8; 40] = "Transfer(address,address,uint256)";
var xt_msig: [u8; 56] = "TransferWithMemo(address,address,uint256,bytes32)";
var xt_mtopic: [u8; 32];
var xt_mo: [u64; XT_MAXN];        // 1: a transferWithMemo

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte xt_arg; its length") fn xt_argv(i: u64) -> u64 {
    return argv(i, xt_arg, 0, 60);
}

fn xt_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = xt_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = xt_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

var xt_tw: [u8; 16];
@trusted("raw syscall: clock_gettime(CLOCK_MONOTONIC) into its own 16-byte xt_tw; nanoseconds") fn xt_wall() -> u64 {
    syscall6(228, 1, bufaddr(xt_tw), 0, 0, 0, 0);
    return load64(bufaddr(xt_tw)) * 1000000000 + load64(bufaddr(xt_tw) + 8);
}

@trusted("raw syscall: clock_gettime(CLOCK_PROCESS_CPUTIME_ID) into its own 16-byte xt_ts; this process's CPU time in nanoseconds (the bench is single-threaded, and CPU time leaves out time other processes take)") fn xt_now() -> u64 {
    syscall6(228, 2, bufaddr(xt_ts), 0, 0, 0, 0);
    return load64(bufaddr(xt_ts)) * 1000000000 + load64(bufaddr(xt_ts) + 8);
}

// splitmix64
@total fn xt_next() -> u64 {
    xt_rng = wadd(xt_rng, 0x9e3779b97f4a7c15);
    let z = xt_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// xt_pool[off .. off + n), checked against the pool.
@trusted("xt_pool is the XT_POOL-byte mapping main made; off + n <= XT_POOL is checked (halts otherwise)") @span(return, n) fn xt_p(off: u64, n: u64) -> u64 {
    if xt_pool == 0 || off > XT_POOL || n > XT_POOL - off {
        exit(97);
    }
    return xt_pool + off;
}

fn xt_fail(what: u64, a: u64, b: u64) -> u64 {
    if xt_bad < 10 {
        put('M'); put(' ');
        put_num(what); put(' ');
        put_num(a); put(' ');
        put_num(b); put(10);
        flush();
    }
    xt_bad = wadd(xt_bad, 1);
    return 0;
}

@span(a, n, b, n) fn xt_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// random bytes into xt_pool[off .. off + n)
fn xt_fill(off: u64, n: u64) -> u64 {
    let p = xt_p(off, n);
    let i = 0;
    while i < n fuel 1048576 {
        store8(p + i, xt_next() & 255);
        i = i + 1;
    }
    return 0;
}

// ---- the reference ordered trie (store/mpt.tl, keys enc_u64(k)) ----

// The root of n entries, entry k's value at xt_pool + off(k): the raw
// values (t 0) or the reference receipts (t 1).
@trusted("the reference trie: offsets and lengths xt_vals and xt_mkblock wrote inside the pool") fn xt_ref_root(t: u64, n: u64, out: u64) -> u64 {
    let m = mpt_mark();
    let k = 0;
    while k < n && k < XT_MAXN fuel XT_MAXN {
        enc_init();
        enc_u64(k);
        let kl = wp;
        if t == 0 {
            mpt_put(enc_at(0, kl), kl, xt_p(xt_off[k], xt_len[k]), xt_len[k]);
        } else {
            mpt_put(enc_at(0, kl), kl, xt_p(XT_RREF + xt_qo[k], xt_ql[k]), xt_ql[k]);
        }
        k = k + 1;
    }
    mpt_root(m, mpt_sl(bufaddr(xt_ref), 64, 32 * t, 32));
    mpt_truncate(m);
    return 0;
}

// ---- mode 1: tries ----

// n values at xt_pool from offset 0: sizes random (tiny: 1 or 2 bytes).
@trusted("test driver: sums of value sizes stay far below XT_POOL") fn xt_vals(n: u64, tiny: u64) -> u64 {
    let off = 0;
    let k = 0;
    while k < n && k < XT_MAXN fuel XT_MAXN {
        let r = xt_next();
        let l = 0;
        if tiny == 1 {
            l = 1 + (r & 1);
        } else {
            let c = (r >> 8) & 7;
            if c == 0 {
                l = 1;
            } else if c == 1 {
                l = 2 + (r >> 16) % 30;
            } else if c == 2 {
                l = 32 + (r >> 16) % 25;
            } else {
                l = 57 + (r >> 16) % 344;
            }
        }
        xt_off[k] = off;
        xt_len[k] = l;
        xt_fill(off, l);
        if xsl_val(k, xt_p(off, l), l) != 0 {
            xt_fail(1, k, l);
        }
        off = off + l;
        k = k + 1;
    }
    return 0;
}

// xsl_mpt_root over xt_vals's n values put into mpt.tl: keys 0..n-1 give
// the reference root (n >= 2; 0 otherwise), keys 1..n are refused (0).
@trusted("the reference trie's values: offsets and lengths xt_vals wrote inside the pool") fn xt_mroot(n: u64) -> u64 {
    let o = mpt_sl(bufaddr(xt_out), 320, 32, 32);
    let b = 0;
    while b < 2 fuel 2 {
        let m = mpt_mark();
        let k = 0;
        while k < n && k < XT_MAXN fuel XT_MAXN {
            enc_init();
            enc_u64(k + b);
            let kl = wp;
            mpt_put(enc_at(0, kl), kl, xt_p(xt_off[k], xt_len[k]), xt_len[k]);
            k = k + 1;
        }
        let r = xsl_mpt_root(m, o);
        mpt_truncate(m);
        if b == 0 && n >= 2 {
            if r != 1 {
                return xt_fail(4, n, r);
            }
            if xt_eq(o, mpt_sl(bufaddr(xt_ref), 64, 0, 32), 32) != 1 {
                return xt_fail(5, n, 0);
            }
        } else if r != 0 {
            return xt_fail(6, n, b);
        }
        b = b + 1;
    }
    return 0;
}

@trusted("test driver: counters") fn xt_trie(n: u64, tiny: u64) -> u64 {
    xt_vals(n, tiny);
    xt_ref_root(0, n, 0);
    let o = bufaddr(xt_out);
    let e = xsl_root(n, mpt_sl(o, 320, 0, 32));
    if e != 0 {
        return xt_fail(2, n, e);
    }
    if xt_eq(mpt_sl(o, 320, 0, 32), mpt_sl(bufaddr(xt_ref), 64, 0, 32), 32) != 1 {
        return xt_fail(3, n, tiny);
    }
    xt_mroot(n);
    xt_n_ok = xt_n_ok + 1;
    return 0;
}

fn xt_mode1() -> u64 {
    xt_trie(0, 0);
    xt_trie(1, 0);
    xt_trie(2, 0);
    xt_trie(3, 0);
    xt_trie(15, 0);
    xt_trie(16, 0);
    xt_trie(17, 0);
    xt_trie(127, 0);
    xt_trie(128, 0);
    xt_trie(129, 0);
    xt_trie(255, 0);
    xt_trie(256, 0);
    xt_trie(1000, 0);
    xt_trie(40000, 0);
    let i = 0;
    while i < 24 fuel 24 {
        let r = xt_next();
        let n = 1 + r % 600;
        if i % 4 == 3 {
            n = 1 + r % 70000;
        }
        xt_trie(n, 0);
        i = i + 1;
    }
    let n = 1;
    while n <= 300 fuel 300 {
        xt_trie(n, 1);
        n = n + 1;
    }
    xt_trie(4096, 1);
    return 0;
}

// ---- the reference receipt (node/rlp.tl, import.tl's order) ----

// A copy of node/import.tl's bloom code (imp_bloom_bits, imp_bloom_add
// with its cache, imp_bloom_item, imp_logs_bloom).
const XR_BM_N = 262144;
const XR_BM_BYTES = 10485760;
var xr_bm: u64;
var xr_bh: [u8; 32];

@trusted("test: import.tl imp_bloom_bits") @span(bloom, 256) fn xr_bloom_bits(bloom: u64, m: u64) -> u64 {
    let i = 0;
    while i < 3 fuel 3 {
        let bit = (m >> (11 * i)) & 2047;
        let at = bloom + (255 - bit / 8);
        store8(at, load8(at) | (1 << (bit % 8)));
        i = i + 1;
    }
    return 0;
}

@trusted("test: import.tl imp_bloom_add, its cache in an nd_mmap of XR_BM_BYTES") @span(bloom, 256, a, n) fn xr_bloom_add(bloom: u64, a: u64, n: u64) -> u64 {
    let k0 = 0;
    let k1 = 0;
    let k2 = 0;
    let k3 = 0;
    let o = 0;
    let c = 0;
    if (n == 20 || n == 32) && n >= 20 {
        if xr_bm == 0 {
            xr_bm = nd_mmap(XR_BM_BYTES);
        }
        k0 = load64(a);
        k1 = load64(a + 8);
        k2 = load64(a + 12);
        if n == 32 {
            k2 = load64(a + 16);
            k3 = load64(a + 24);
        }
        let h = wmul(k0 ^ wmul(k1, 0x9E3779B97F4A7C15) ^ wmul(k2 ^ k3 ^ n, 0xC2B2AE3D27D4EB4F), 0x165667B19E3779F9);
        o = 40 * ((h >> 40) & (XR_BM_N - 1));
        if xr_bm != 0 {
            c = 1;
            let m = load64(xr_bm + o + 32);
            if m != 0 && load64(xr_bm + o) == k0 && load64(xr_bm + o + 8) == k1 && load64(xr_bm + o + 16) == k2 && load64(xr_bm + o + 24) == k3 && (m >> 33) == n {
                return xr_bloom_bits(bloom, m);
            }
        }
    }
    let hb = bufaddr(xr_bh);
    keccak256(a, n, hb);
    let m = n << 33;
    let i = 0;
    while i < 3 fuel 3 {
        let bit = (load8(hb + 2 * i) * 256 + load8(hb + 2 * i + 1)) & 2047;
        m = m | (bit << (11 * i));
        i = i + 1;
    }
    if c == 1 && xr_bm != 0 {
        store64(xr_bm + o, k0);
        store64(xr_bm + o + 8, k1);
        store64(xr_bm + o + 16, k2);
        store64(xr_bm + o + 24, k3);
        store64(xr_bm + o + 32, m);
    }
    return xr_bloom_bits(bloom, m);
}

@trusted("test: import.tl imp_bloom_item") @span(bloom, 256, p, n) fn xr_bloom_item(bloom: u64, p: u64, n: u64, t: u64, lim: u64, k: u64) -> u64 {
    if rlp_fixed(t, lim, k) != 0 || rd_off < p {
        return 1;
    }
    let o = rd_off - p;
    if o > 1099511627776 || o + 32 > n {
        if k == 20 && o <= 1099511627776 && o + 20 <= n {
            return xr_bloom_add(bloom, p + o, 20);
        }
        return 1;
    }
    return xr_bloom_add(bloom, p + o, k);
}

@trusted("test: import.tl imp_logs_bloom") @span(bloom, 256, p, n) fn xr_logs_bloom(bloom: u64, p: u64, n: u64) -> u64 {
    if rlp_list(p, wadd(p, n)) != 0 {
        return 1;
    }
    let q = rd_off;
    let end = rd_end;
    let it = 0;
    while it < 1048576 fuel 1048576 {
        if q >= end {
            return 0;
        }
        if rlp_list(q, end) != 0 {
            return 1;
        }
        let next = rd_end;
        if xr_bloom_item(bloom, p, n, rd_off, next, 20) != 0 || rlp_list(rd_end, next) != 0 {
            return 1;
        }
        let t = rd_off;
        let te = rd_end;
        let j = 0;
        while j < 1048576 fuel 1048576 {
            if t >= te {
                break;
            }
            if xr_bloom_item(bloom, p, n, t, te, 32) != 0 {
                return 1;
            }
            t = rd_end;
            j = j + 1;
        }
        q = next;
        it = it + 1;
    }
    return 1;
}

// The address a as a word into w.
@span(w, 32, a, 20) fn xt_word(w: u64, a: u64) -> u64 {
    let i = 0;
    while i < 12 fuel 12 {
        store8(w + i, 0);
        i = i + 1;
    }
    rlp_copy(w + 12, a, 20);
    return 0;
}

// v as a 32-byte big-endian word into w (hi << 64 | lo).
@span(w, 32) fn xt_be(w: u64, hi: u64, lo: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        store8(w + i, 0);
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        store8(w + 16 + i, (hi >> (56 - 8 * i)) & 255);
        store8(w + 24 + i, (lo >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// One log, as node/logs.tl lists it: rlp([address, [topic, w1, w2], data]).
@span(a, 20) fn xt_enc_log(a: u64) -> u64 {
    let s = enc_list_begin();
    enc_str(a, 20);
    let t = enc_list_begin();
    enc_str(bufaddr(xt_topic), 32);
    enc_str(bufaddr(xt_w1), 32);
    enc_str(bufaddr(xt_w2), 32);
    enc_list_end(t);
    enc_str(bufaddr(xt_amt), 32);
    enc_list_end(s);
    return 0;
}

@trusted("test: a record's XR_SZ bytes at rec") @span(return, 20) fn xt_rf(rec: u64, o: u64) -> u64 {
    return rec + o;
}

// Reference receipt k (hot: its record at rec, status, cumulative gas cum,
// fee) at the reference area's offset qo: its length, its bloom ORed into
// xt_bl (and left in xt_rb).
@trusted("the reference receipt: rec is a record of XR_SZ bytes in the pool") fn xt_ref_rcpt(k: u64, rec: u64, st: u64, cum: u64, fee: u64, qo: u64, memo: u64) -> u64 {
    // the log list (handler_ft.tl's token Transfer, then hd_logs_build's fee Transfer)
    enc_init();
    let s = enc_list_begin();
    if st == 1 {
        xt_word(bufaddr(xt_w1), xt_rf(rec, XR_SENDER));
        xt_word(bufaddr(xt_w2), xt_rf(rec, XR_TO));
        xt_be(bufaddr(xt_amt), load64(rec + XR_AMT + 8), load64(rec + XR_AMT));
        xt_enc_log(xt_rf(rec, XR_TOKEN));
        if memo != 0 {
            // pc_tip20.tl np_t20_ev_memo: TransferWithMemo(from, to, amount, memo)
            let s3 = enc_list_begin();
            enc_str(rec + XR_TOKEN, 20);
            let t3 = enc_list_begin();
            enc_str(bufaddr(xt_mtopic), 32);
            enc_str(bufaddr(xt_w1), 32);
            enc_str(bufaddr(xt_w2), 32);
            enc_str(memo, 32);
            enc_list_end(t3);
            enc_str(bufaddr(xt_amt), 32);
            enc_list_end(s3);
        }
    }
    if fee != 0 {
        xt_word(bufaddr(xt_w1), xt_rf(rec, XR_SENDER));
        xt_word(bufaddr(xt_w2), bufaddr(xt_fm));
        xt_be(bufaddr(xt_amt), 0, fee);
        xt_enc_log(bufaddr(xt_tok));
    }
    enc_list_end(s);
    let ll = wp;
    if ll > 4096 {
        exit(98);
    }
    rlp_copy(bufaddr(xt_logs), enc_at(0, ll), ll);
    // imp_receipt_enc: its bloom, then 0x76 rlp([status, cum, bloom, logs])
    let rb = bufaddr(xt_rb);
    let i = 0;
    while i < 256 fuel 256 {
        store8(rb + i, 0);
        i = i + 1;
    }
    if xr_logs_bloom(rb, bufaddr(xt_logs), ll) != 0 {
        xt_fail(20, k, 0);
    }
    i = 0;
    while i < 256 fuel 256 {
        xt_bl[i] = xt_bl[i] | xt_rb[i];
        i = i + 1;
    }
    enc_init();
    enc_byte(0x76);
    let s2 = enc_list_begin();
    enc_u64(st);
    enc_u64(cum);
    enc_str(rb, 256);
    enc_copy(bufaddr(xt_logs), ll);
    enc_list_end(s2);
    let vl = wp;
    rlp_copy(xt_p(XT_RREF + qo, vl), enc_at(0, vl), vl);
    return vl;
}

// ---- mode 2: hot blocks ----

@trusted("test: address j of xt_addr (j < XT_NA)") @span(return, 20) fn xt_a(j: u64) -> u64 {
    if j >= XT_NA {
        exit(97);
    }
    return bufaddr(xt_addr) + 20 * j;
}

@trusted("test: token j of xt_tok (j < 5)") @span(return, 20) fn xt_t(j: u64) -> u64 {
    if j >= 5 {
        exit(97);
    }
    return bufaddr(xt_tok) + 20 * j;
}

// A block of n random transactions (accounts from the first na addresses;
// bench 1: all hot, successful, with fees, 190-byte transactions), put
// into xe_seal and encoded by the reference: xt_ref gets the reference roots.
@trusted("test driver: sums of sizes and gas stay far below their limits") fn xt_mkblock(n: u64, na: u64, bench: u64, mpct: u64) -> u64 {
    let off = 0;
    let qo = 0;
    let cum = 0;
    let i = 0;
    while i < 256 fuel 256 {
        xt_bl[i] = 0;
        i = i + 1;
    }
    let k = 0;
    while k < n && k < XT_MAXN fuel XT_MAXN {
        let r = xt_next();
        let rl = 150 + (r & 127);
        if bench == 1 {
            rl = 190;
        }
        // a transferWithMemo (mpct percent): its calldata at cd, the memo at cd + 68
        let r2 = xt_next();
        let mo = (r2 % 100) < mpct;
        let cd = 8 + (r2 >> 8) % 48;
        if bench == 1 {
            cd = 54;
        }
        if mo {
            rl = rl + 32;
            if rl < cd + 100 {
                rl = cd + 100;
            }
        }
        xt_off[k] = off;
        xt_len[k] = rl;
        xt_fill(off, rl);
        store8(xt_p(off, 1), 0x76);
        let rec = xt_p(XT_RECB + XR_SZ * k, XR_SZ);
        xt_fill(XT_RECB + XR_SZ * k, XR_SZ);
        let s = (r >> 8) % na;
        let t = (r >> 24) % na;
        rlp_copy(rec + XR_SENDER, xt_a(s), 20);
        rlp_copy(rec + XR_TO, xt_a(t), 20);
        rlp_copy(rec + XR_TOKEN, xt_t((r >> 40) % 5), 20);
        // the flags: the kind (bits 4-7), the calldata's offset (16-27), the other bits random
        let kind = 1;
        if mo {
            kind = 2;
        }
        let fl = ((r2 >> 32) & 0xf000ff0f) | (kind << 4) | (cd << 16);
        store64(rec + XR_COLF, (load64(rec + XR_COLF) & 0xffffffff) | (fl << 32));
        let mp = 0;
        xt_mo[k] = 0;
        if mo {
            mp = xt_p(off + cd + 68, 32);
            xt_mo[k] = 1;
        }
        if (r >> 44) % 3 != 0 {
            store64(rec + XR_AMT + 8, 0);
        }
        let st = 1;
        let fee = (xt_next() & 0xffffffffffff) + 1;
        let gas = 21000 + (r >> 48) % 60000;
        if bench == 0 {
            if (r >> 56) % 8 == 0 {
                st = 0;
            }
            if (r >> 59) % 8 == 1 {
                fee = 0;
            }
            if (r >> 60) % 4 == 2 {
                fee = (r >> 33) % 7;
            }
        }
        cum = cum + gas;
        xt_st[k] = st;
        xt_gas[k] = gas;
        xt_fee[k] = fee;
        xt_gen[k] = 0;
        let ql = xt_ref_rcpt(k, rec, st, cum, fee, qo, mp);
        xt_qo[k] = qo;
        xt_ql[k] = ql;
        let e = 0;
        if bench == 0 && k % 10 == 7 {
            xt_gen[k] = 1;
            e = xsl_put_gen(k, xt_p(off, rl), rl, xt_p(XT_RREF + qo, ql), ql, gas, bufaddr(xt_rb));
        } else if k % 2 == 1 {
            // through the record: its raw bytes by offset and length
            store64(rec + XR_RAW, off);
            store64(rec + XR_LEN, rl);
            e = xsl_put_xr(k, rec, xt_p(0, XT_RECB), XT_RECB, st, gas, fee);
        } else {
            e = xsl_put(k, xt_p(off, rl), rl, rec, st, gas, fee);
        }
        if e != 0 {
            xt_fail(21, k, e);
        }
        off = off + rl;
        qo = qo + ql;
        k = k + 1;
    }
    return 0;
}

// xsl_block of the block xt_mkblock put, against the reference.
@trusted("test driver: counters and the reference offsets xt_mkblock wrote") fn xt_check(n: u64) -> u64 {
    xt_ref_root(0, n, 0);
    xt_ref_root(1, n, 0);
    let o = bufaddr(xt_out);
    let e = xsl_block(n, o);
    if e != 0 {
        return xt_fail(30, n, e);
    }
    if xt_eq(mpt_sl(o, 320, 0, 32), mpt_sl(bufaddr(xt_ref), 64, 0, 32), 32) != 1 {
        xt_fail(31, n, 0);
    }
    if xt_eq(mpt_sl(o, 320, 32, 32), mpt_sl(bufaddr(xt_ref), 64, 32, 32), 32) != 1 {
        xt_fail(32, n, 0);
    }
    if xt_eq(mpt_sl(o, 320, 64, 256), bufaddr(xt_bl), 256) != 1 {
        xt_fail(33, n, 0);
    }
    let k = 0;
    while k < n && k < XT_MAXN fuel XT_MAXN {
        if xt_gen[k] == 0 {
            let l = xsl_receipt(k, bufaddr(xt_rcpt), 4096, 0);
            if l != xt_ql[k] || xt_eq(bufaddr(xt_rcpt), xt_p(XT_RREF + xt_qo[k], l), l) != 1 {
                xt_fail(34, n, k);
            }
        }
        k = k + 1;
    }
    xt_n_ok = xt_n_ok + 1;
    return 0;
}

fn xt_hot(n: u64) -> u64 {
    xt_mkblock(n, XT_NA, 0, xt_mpct);
    return xt_check(n);
}

fn xt_mode2(big: u64) -> u64 {
    xt_hot(0);
    xt_hot(1);
    xt_hot(2);
    xt_hot(17);
    xt_hot(129);
    xt_hot(300);
    xt_hot(2000);
    xt_hot(big);
    xt_hot(300);
    return 0;
}

// ---- mode 3: the canary ----

@trusted("test driver: the record of a transaction xt_mkblock wrote") fn xt_mode3() -> u64 {
    // a value byte changed after the reference root: the roots must differ
    xt_vals(500, 0);
    xt_ref_root(0, 500, 0);
    let p = xt_p(xt_off[77], 1);
    store8(p, load8(p) ^ 1);
    let o = bufaddr(xt_out);
    xsl_root(500, mpt_sl(o, 320, 0, 32));
    let c1 = xt_eq(mpt_sl(o, 320, 0, 32), mpt_sl(bufaddr(xt_ref), 64, 0, 32), 32) == 0;
    // a status flipped in xe_seal's inputs only: receipt and root must differ
    xt_mkblock(300, XT_NA, 0, 55);
    let k = 41;
    xsl_put(k, xt_p(xt_off[k], xt_len[k]), xt_len[k], xt_p(XT_RECB + XR_SZ * k, XR_SZ), 1 - xt_st[k], xt_gas[k], xt_fee[k]);
    let b0 = xt_bad;
    xt_check(300);
    let c2 = xt_bad > b0;
    // a successful transferWithMemo put as a plain transfer: its memo log missing must be caught
    xt_mkblock(300, XT_NA, 0, 55);
    let m = 0;
    while m < 300 && (xt_mo[m] == 0 || xt_st[m] == 0 || xt_gen[m] == 1) fuel 300 {
        m = m + 1;
    }
    let c3 = 0;
    if m < 300 {
        let rec = xt_p(XT_RECB + XR_SZ * m, XR_SZ);
        store64(rec + XR_COLF, (load64(rec + XR_COLF) & not(0xf000000000)) | (1 << 36));
        xsl_put(m, xt_p(xt_off[m], xt_len[m]), xt_len[m], rec, xt_st[m], xt_gas[m], xt_fee[m]);
        let b1 = xt_bad;
        xt_check(300);
        c3 = xt_bad > b1;
    }
    put('x'); put('e'); put('_'); put('s'); put('e'); put('a'); put('l'); put(' ');
    put('c'); put('a'); put('n'); put('a'); put('r'); put('y'); put(' ');
    put_num(c1); put(' '); put_num(c2); put(' '); put_num(c3); put(10);
    flush();
    if c1 && c2 && c3 {
        exit(1);
    }
    return 0;
}

// ---- mode 4: the microbenchmark ----

// The reference path for the block xt_mkblock put: pr_root's transactions
// root and imp_rq_roots's receipts root and bloom (each receipt encoded and
// its bloom worked out by imp_logs_bloom, then hashed through mpt.tl).
@trusted("the reference path: offsets and lengths xt_mkblock wrote inside the pool") fn xt_ref_path(n: u64) -> u64 {
    let m = mpt_mark();
    let k = 0;
    while k < n && k < XT_MAXN fuel XT_MAXN {
        enc_init();
        enc_u64(k);
        let kl = wp;
        mpt_put(enc_at(0, kl), kl, xt_p(xt_off[k], xt_len[k]), xt_len[k]);
        k = k + 1;
    }
    mpt_root(m, mpt_sl(bufaddr(xt_ref), 64, 0, 32));
    mpt_truncate(m);
    // receipts: the reference receipt's log list is at its end (after the
    // 3-byte list header, status, cumulative gas and the 259-byte bloom)
    let i = 0;
    while i < 256 fuel 256 {
        xt_bl[i] = 0;
        i = i + 1;
    }
    m = mpt_mark();
    k = 0;
    while k < n && k < XT_MAXN fuel XT_MAXN {
        let q = xt_p(XT_RREF + xt_qo[k], xt_ql[k]);
        let lo = 4 + 1 + xsl_ulen(xt_cum_of(k)) + 259;
        let ll = xt_ql[k] - lo;
        let rb = bufaddr(xt_rb);
        let j = 0;
        while j < 256 fuel 256 {
            store8(rb + j, 0);
            j = j + 1;
        }
        xr_logs_bloom(rb, q + lo, ll);
        j = 0;
        while j < 256 fuel 256 {
            xt_bl[j] = xt_bl[j] | xt_rb[j];
            j = j + 1;
        }
        enc_init();
        enc_u64(k);
        let kl = wp;
        enc_byte(0x76);
        let s = enc_list_begin();
        enc_u64(xt_st[k]);
        enc_u64(xt_cum_of(k));
        enc_str(rb, 256);
        enc_copy(q + lo, ll);
        enc_list_end(s);
        let vl = wp - kl;
        mpt_put(enc_at(0, kl), kl, enc_at(kl, vl), vl);
        k = k + 1;
    }
    mpt_root(m, mpt_sl(bufaddr(xt_ref), 64, 32, 32));
    mpt_truncate(m);
    return 0;
}

var xt_cum: [u64; XT_MAXN];
var xt_mpct: u64;
var xt_save: [u8; 320];
var xt_cpu2: u64;                 // with the helper: this process's CPU a block, the best run

// The best of reps blocks' wall time (the block xt_mkblock put, again),
// with the helper (h 1: xsl_start first, xsl_stop after) or without.
@trusted("test driver: clock differences and the records xt_mkblock wrote") fn xt_bwall(n: u64, reps: u64, h: u64) -> u64 {
    if h == 1 && xsl_start() != 0 {
        xt_fail(42, n, 0);
    }
    let best = 0;
    let r = 0;
    while r < reps fuel 1000 {
        let k = 0;
        while k < n && k < XT_MAXN fuel XT_MAXN {
            xsl_put(k, xt_p(xt_off[k], xt_len[k]), xt_len[k], xt_p(XT_RECB + XR_SZ * k, XR_SZ), xt_st[k], xt_gas[k], xt_fee[k]);
            k = k + 1;
        }
        let a = xt_wall();
        let c = xt_now();
        xsl_block(n, bufaddr(xt_out));
        let b = xt_wall();
        let d = xt_now();
        if best == 0 || b - a < best {
            best = b - a;
            if h == 1 {
                xt_cpu2 = d - c;
            }
        }
        r = r + 1;
    }
    if h == 1 {
        xsl_stop();
    }
    return best;
}                 // the share of transferWithMemo, percent
var xt_ks: [u64; 4096];
var xt_kl: [u64; 4096];
var xt_kd: [u64; 4096];

// The best of reps runs of keccak256_many over n messages of l bytes in
// the pool (batches of 4096, digests into the record area): nanoseconds.
@trusted("test driver: messages and digests inside the pool") fn xt_kfloor(n: u64, l: u64, reps: u64) -> u64 {
    let best = 0;
    let r = 0;
    while r < reps fuel 1000 {
        let a = xt_now();
        let k = 0;
        while k < n fuel XT_MAXN {
            let m = n - k;
            if m > 4096 {
                m = 4096;
            }
            let j = 0;
            while j < m fuel 4096 {
                xt_ks[j] = xt_p(((k + j) * l) % 67108864, l);
                xt_kl[j] = l;
                xt_kd[j] = xt_p(XT_RECB + 32 * j, 32);
                j = j + 1;
            }
            keccak256_many(m, xt_ks, xt_kl, xt_kd);
            k = k + m;
        }
        let b = xt_now();
        if best == 0 || b - a < best {
            best = b - a;
        }
        r = r + 1;
    }
    return best;
}

fn xt_cum_of(k: u64) -> u64 {
    if k >= XT_MAXN {
        exit(97);
    }
    return xt_cum[k];
}

@trusted("test driver: clock differences and counters") fn xt_mode4(n: u64, reps: u64) -> u64 {
    if n == 0 || n > XT_MAXN {
        exit(2);
    }
    xt_mkblock(n, 2000, 1, xt_mpct);
    let cum = 0;
    let k = 0;
    while k < n && k < XT_MAXN fuel XT_MAXN {
        cum = cum + xt_gas[k];
        xt_cum[k] = cum;
        k = k + 1;
    }
    let o = bufaddr(xt_out);
    let t0 = xt_now();
    xsl_block(n, o);
    let t1 = xt_now();
    let best = 0;
    let r = 0;
    while r < reps fuel 1000 {
        k = 0;
        while k < n && k < XT_MAXN fuel XT_MAXN {
            xsl_put(k, xt_p(xt_off[k], xt_len[k]), xt_len[k], xt_p(XT_RECB + XR_SZ * k, XR_SZ), xt_st[k], xt_gas[k], xt_fee[k]);
            k = k + 1;
        }
        let a = xt_now();
        xsl_block(n, o);
        let b = xt_now();
        if best == 0 || b - a < best {
            best = b - a;
        }
        r = r + 1;
    }
    // wall time a block, without the helper, then with it (xsl_start): the
    // same roots and bloom
    let w1 = xt_bwall(n, reps, 0);
    rlp_copy(bufaddr(xt_save), o, 320);
    let w2 = xt_bwall(n, reps, 1);
    if xt_eq(bufaddr(xt_save), o, 320) != 1 {
        xt_fail(41, n, 0);
    }
    let bt = 0;
    r = 0;
    while r < reps fuel 1000 {
        let a = xt_now();
        xsl_root(n, mpt_sl(bufaddr(xt_rcpt), 4096, 0, 32));
        let b = xt_now();
        if bt == 0 || b - a < bt {
            bt = b - a;
        }
        r = r + 1;
    }
    // the parts: xsl_prep (cumulative gas, address bits, the bloom), then
    // the receipts trie alone (the transactions trie is xsl_root's above)
    let bp = 0;
    let bh = 0;
    r = 0;
    while r < reps fuel 1000 {
        let a = xt_now();
        xsl_prep(n);
        let b = xt_now();
        xsl_hash(1, mpt_sl(bufaddr(xt_rcpt), 4096, 0, 32));
        let c = xt_now();
        if bp == 0 || b - a < bp {
            bp = b - a;
        }
        if bh == 0 || c - b < bh {
            bh = c - b;
        }
        r = r + 1;
    }
    // the hot receipts alone, encoded one after another (no trie, no hash)
    let be = 0;
    r = 0;
    while r < reps fuel 1000 {
        let a = xt_now();
        k = 0;
        while k < n && k < XT_MAXN fuel XT_MAXN {
            xsl_receipt(k, bufaddr(xt_rcpt), 4096, 0);
            k = k + 1;
        }
        let b = xt_now();
        if be == 0 || b - a < be {
            be = b - a;
        }
        r = r + 1;
    }
    // keccak alone: n messages of 640 and of 200 bytes (a hot receipt's
    // leaf, a transaction's), keccak256_many batches of 4096
    let k640 = xt_kfloor(n, 640, reps);
    let k200 = xt_kfloor(n, 200, reps);
    let br = 0;
    r = 0;
    while r < reps fuel 1000 {
        let a = xt_now();
        xt_ref_path(n);
        let b = xt_now();
        if br == 0 || b - a < br {
            br = b - a;
        }
        r = r + 1;
    }
    let same = xt_eq(mpt_sl(o, 320, 0, 32), mpt_sl(bufaddr(xt_ref), 64, 0, 32), 32) == 1 && xt_eq(mpt_sl(o, 320, 32, 32), mpt_sl(bufaddr(xt_ref), 64, 32, 32), 32) == 1 && xt_eq(mpt_sl(o, 320, 64, 256), bufaddr(xt_bl), 256) == 1;
    if !same {
        xt_fail(40, n, 0);
    }
    put_s4('x', 'e', '_', 's'); put_s4('e', 'a', 'l', ' ');
    put_s4('b', 'e', 'n', 'c'); put_s4('h', ' ', 'n', '='); put_num(n);
    put_s4(' ', 'c', 'o', 'l'); put_s4('d', '_', 'n', 's'); put_s4('_', 't', 'x', '='); put_num((t1 - t0) / n);
    put_s4(' ', 'b', 'l', 'o'); put_s4('c', 'k', '_', 'n'); put_s4('s', '_', 't', 'x'); put('='); put_num(best / n);
    put_s4(' ', 't', 'x', 'r'); put_s4('o', 'o', 't', '_'); put_s4('n', 's', '_', 't'); put_s4('x', '=', 0, 0); put_num(bt / n);
    put_s4(' ', 'w', 'a', 'l'); put_s4('l', '_', 'n', 's'); put_s4('_', 't', 'x', '='); put_num(w1 / n);
    put_s4(' ', 'w', 'a', 'l'); put_s4('l', '2', '_', 'n'); put_s4('s', '_', 't', 'x'); put('='); put_num(w2 / n);
    put_s4(' ', 'c', 'p', 'u'); put_s4('2', '_', 'n', 's'); put_s4('_', 't', 'x', '='); put_num(xt_cpu2 / n);
    put_s4(' ', 'p', 'r', 'e'); put_s4('p', '_', 'n', 's'); put_s4('_', 't', 'x', '='); put_num(bp / n);
    put_s4(' ', 'r', 'c', 'r'); put_s4('o', 'o', 't', '_'); put_s4('n', 's', '_', 't'); put_s4('x', '=', 0, 0); put_num(bh / n);
    put_s4(' ', 'r', 'e', 'n'); put_s4('c', '_', 'n', 's'); put('='); put_num(be / n);
    put_s4(' ', 'k', '6', '4'); put_s4('0', '_', 'n', 's'); put('='); put_num(k640 / n);
    put_s4(' ', 'k', '2', '0'); put_s4('0', '_', 'n', 's'); put('='); put_num(k200 / n);
    put_s4(' ', 'r', 'e', 'f'); put_s4('_', 'n', 's', '_'); put_s4('t', 'x', '=', 0); put_num(br / n);
    put_s4(' ', 's', 'a', 'm'); put_s4('e', '=', 0, 0); put_num(same);
    put(10);
    flush();
    return 0;
}

fn put_s4(a: u64, b: u64, c: u64, d: u64) -> u64 {
    if a != 0 { put(a); }
    if b != 0 { put(b); }
    if c != 0 { put(c); }
    if d != 0 { put(d); }
    return 0;
}

fn main() -> u64 {
    let mode = xt_num(1, 1);
    keccak_use_jit();
    mpt_init();
    // shared: a helper (xsl_start) reads the raw transactions here too
    xt_pool = nd_mmap_shared(XT_POOL);
    let seed = xt_num(2, 1);
    if mode == 4 {
        seed = xt_num(3, 1);
    }
    xt_rng = wmul(seed, 0x2545F4914F6CDD1D);
    let i = 0;
    while i < 60000 fuel 60000 {
        xt_addr[i] = xt_next() & 255;
        i = i + 1;
    }
    i = 0;
    while i < 100 fuel 100 {
        xt_tok[i] = xt_next() & 255;
        i = i + 1;
    }
    // pathUSD 0x20c0..00 (the fee token), the fee manager 0xfeec..00
    i = 0;
    while i < 20 fuel 20 {
        xt_tok[i] = 0;
        xt_fm[i] = 0;
        i = i + 1;
    }
    xt_tok[0] = 0x20;
    xt_tok[1] = 0xc0;
    xt_fm[0] = 0xfe;
    xt_fm[1] = 0xec;
    keccak256(bufaddr(xt_tsig), 33, bufaddr(xt_topic));
    keccak256(bufaddr(xt_msig), 49, bufaddr(xt_mtopic));
    xsl_init(bufaddr(xt_tok));
    if mode == 1 {
        xt_mode1();
    } else if mode == 2 {
        xt_mpct = xt_num(4, 55);
        if xt_num(5, 0) == 1 && xsl_start() != 0 {
            xt_fail(50, 0, 0);
        }
        xt_mode2(xt_num(3, 40000));
        xsl_stop();
    } else if mode == 3 {
        xt_mode3();
        return 0;
    } else {
        xt_mpct = xt_num(5, 55);
        xt_mode4(xt_num(2, 40000), xt_num(4, 3));
    }
    put_s4('x', 'e', '_', 's'); put_s4('e', 'a', 'l', ' ');
    put_s4('m', 'o', 'd', 'e'); put('='); put_num(mode);
    put_s4(' ', 's', 'e', 'e'); put_s4('d', '=', 0, 0); put_num(seed);
    put_s4(' ', 'o', 'k', '='); put_num(xt_n_ok);
    put_s4(' ', 'm', 'i', 's'); put_s4('m', 'a', 't', 'c'); put_s4('h', 'e', 's', '='); put_num(xt_bad);
    put(10);
    flush();
    if xt_bad != 0 {
        exit(1);
    }
    return 0;
}
