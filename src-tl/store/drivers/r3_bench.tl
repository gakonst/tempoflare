// r3_bench.tl: the r3 root engine (store/r3.tl) under the scoreboard's
// write pattern: per transaction an expiring-nonce insert (seen[new]), a
// ring update (ring[ptr]) and a delete (seen[old], W transactions back),
// plus BAL balance writes into T token tries, and 3 fee writes a block.
//
//   r3_bench R TXS BLOCKS RING WINDOW BLOAT HOLDERS FLUSH SEED [LAG [PACE [AHK [NOHOT [WS]]]]]
//
// R workers (0: inline). The nonce trie is filled first (RING ring slots
// and WINDOW seen entries, in unmeasured blocks of 262,144 writes). The
// token tries are virtual with BLOAT leaves each (the provider below
// answers summaries of uniformly random keys: full branches down to the
// depth where fewer than 8 x 16 leaves remain, then those leaves), the
// shape of a bloated state without its memory; the account trie is
// virtual with BLOAT / 4 accounts. HOLDERS hot balance slots per token.
// Each measured block: TXS transactions' writes, close, root; prints one
// line per block and a summary: close-to-root ms (median, p90, max),
// writes, the executor's ns per transaction in the ring calls, and the
// workers' CPU per transaction (apply, hash-ahead, phase 1, phase 2) from
// their stats. LAG 1 writes block n + 1 before reading root n. PACE: the
// block time in ms the producer spreads each block's writes over (sleeping
// between 256-transaction chunks; 0: as fast as it can), as transactions
// arrive in a node, so close-to-root is the work left at the close rather
// than a backlog. cpu_us_tx is the workers' process CPU (not wall) per
// transaction. AHK: the hash-ahead depth cutoff (r3_config_ahead). NOHOT 1:
// hash-ahead passes hash hot leaves too (r3_config_hot). WS 1: the
// measured blocks' writes go into an xe-style write set instead of SLOT
// records (store/r3.tl "write-set ranges"): a 40-byte entry per write (kid
// | kind 0 << 32, the value) in a ring and, for a key's first write, its
// 128-byte key-table row (hashed owner, hashed slot: the bench's keys are
// already hashed), as xe's leader interns it; a WSR every B_WSN entries
// and at the close (the fill stays on SLOT records: the same tries). Kids
// come from 16 class counters (kid & 15 = the slot's first nibble, as
// xe_st.tl interns), a new one for every nonce write (xe would reuse a
// ring position's or a seen key's kid; r3 reads only the row) and one per
// hot balance, given before the measured blocks; the table and the ring
// are faulted in at the start, as xe_st.tl's xs_shm does. exec_ns_tx is
// then the producer's cost of the write set and WSR posts, cpu_us_tx the
// workers' cost of reading it in place; compare with WS 0.

const BT = 4;              // tokens
var b_tok: [u8; 128];      // token owner keys
var b_non: [u8; 32];       // the nonce precompile's key
var b_fee: [u8; 32];
var b_key: [u8; 32];
var b_val: [u8; 32];
var b_zero: [u8; 32];
var b_one: [u8; 32];
var b_code: [u8; 32];
var b_root: [u8; 32];
var b_ts: [u8; 16];
var b_arg: [u8; 64];
var b_bloat: u64;
var b_seed: u64;
var b_lat: [u64; 4096];
var b_sv: [u64; 16];
var b_svw: [u64; 256];     // each worker's stats at the first measured block

// ---- WS 1: the write set (r3_ws_attach, r3_wsr) ----
const B_WSCAP = 1048576;   // ring entries
const B_WSN = 4096;        // entries a WSR
var b_wsm: u64;            // WS, once the measured blocks start
var b_wh: u64;             // the ring's head
var b_wp: u64;             // its first entry not posted
var b_wm: u64;             // measured transactions (TXS * BLOCKS): the kid spaces' size
var b_i0: u64;             // the first measured transaction
var b_wbad: u64;           // waits for the ring (ranges not done)
var b_cn: [u64; 16];       // each class's next kid index
var b_kcap: u64;
var b_bk: [u64; 4194304];  // the hot balances' kids, BT x HOLDERS

// A new kid for hashed slot key: its class's next.
@span(key, 32) fn b_newkid(key: u64) -> u64 {
    let c = pf_r8(key, 32, 0) >> 4;
    let j = b_cn[c];
    if j >= (b_kcap >> 4) {
        return pf_halt(77);
    }
    b_cn[c] = j + 1;
    return (j << 4) | c;
}

// Post the pending entries as one WSR.
@total fn b_ws_flush() -> u64 {
    if b_wh == b_wp {
        return 0;
    }
    r3_wsr(r3_prod(0), b_wp, wsub(b_wh, b_wp));
    b_wp = b_wh;
    return 0;
}

// The write of key (own, key) = val as a write-set entry; row 1: a new
// kid, its key-table row written (the key's intern), else kid as given.
@span(own, 32, key, 32, val, 32) fn b_ws_put(kid0: u64, own: u64, key: u64, val: u64, row: u64) -> u64 {
    let kid = kid0;
    if row == 1 {
        kid = b_newkid(key);
        let ke = r3_kte(kid);
        rlp_copy_from(ke, 128, 0, own, 32, 0, 32);
        rlp_copy_from(ke, 128, 32, key, 32, 0, 32);
    }
    // never past a range a worker has not finished
    if b_wh >= B_WSCAP && r3_ws_done(wsub(wadd(b_wh, 1), B_WSCAP)) == 0 {
        b_ws_flush();
        b_wbad = wadd(b_wbad, 1);
        let it = 0;
        while r3_ws_done(wsub(wadd(b_wh, 1), B_WSCAP)) == 0 && it < 1099511627776 fuel 1099511627776 {
            it = it + 1;
        }
    }
    let e = r3_wse(b_wh);
    pf_w64(e, 40, 0, kid);
    rlp_copy_from(e, 40, 8, val, 32, 0, 32);
    b_wh = wadd(b_wh, 1);
    if wsub(b_wh, b_wp) >= B_WSN {
        b_ws_flush();
    }
    return 0;
}

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte b_arg; its length") fn b_argv(i: u64) -> u64 {
    return argv(i, b_arg, 0, 60);
}

fn b_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = b_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = b_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

@total fn b_mix(x: u64) -> u64 {
    let z = wadd(x, 11400714819323198485);
    z = (z ^ (z >> 30)) ^ rotl(z, 17);
    z = z ^ (z >> 27) ^ rotl(z, 41);
    z = z ^ (z >> 31) ^ rotl(z, 7);
    return z;
}

// 32 pseudo-random bytes at p from (a, b).
@span(p, 32) fn b_k32(p: u64, a: u64, b: u64) -> u64 {
    let x = b_mix(a ^ rotl(b, 21) ^ b_seed);
    let j = 0;
    while j < 4 fuel 4 {
        x = b_mix(x ^ j);
        pf_w64(p, 32, 8 * j, x);
        j = j + 1;
    }
    return 0;
}

// A small nonzero value at p from x.
@span(p, 32) fn b_v32(p: u64, x: u64) -> u64 {
    pf_zero(p, 32);
    pf_w64(p, 32, 24, bswap(b_mix(x) >> 8 | 1));
    return 0;
}

@span(p, 32) fn b_tokp(p: u64) -> u64 {
    return 0;
}

@span(return, 32) fn b_tk(t: u64) -> u64 {
    return mpt_sl(bufaddr(b_tok), 128, 32 * (t % BT), 32);
}

// ---- the virtual bloat provider ----

// 1: owner is one of the token tries.
@span(owner, 32) fn b_isbloat(owner: u64) -> u64 {
    let t = 0;
    while t < BT fuel 4 {
        if pf_cmp(owner, b_tk(t)) == 1 {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// The prefix's seed: its first d nibbles and the trie.
@span(key, 32) fn b_pseed(st: u64, owner: u64, key: u64, d: u64) -> u64 {
    let h = b_mix(st ^ d);
    let i = 0;
    while i < d && i < 64 fuel 64 {
        h = b_mix(h ^ (pf_nib(key, i) << 8) ^ i);
        i = i + 1;
    }
    return h;
}

// Leaves of the virtual trie under a prefix at depth d (16^d >= n/128).
var b_lvk: [u8; 32];

@total fn b_count(n: u64, d: u64) -> u64 {
    let c = n;
    let i = 0;
    while i < d && i < 16 fuel 16 {
        c = c / 16;
        i = i + 1;
    }
    return c;
}

@span(owner, 32, key, 32, out, 288) fn r3p_sum(st: u64, owner: u64, key: u64, d: u64, out: u64) -> R3Sum {
    let n = b_bloat / 4;
    if st == 1 {
        if b_isbloat(owner) == 0 {
            return R3Sum.Empty;
        }
        n = b_bloat;
    }
    if n == 0 {
        return R3Sum.Empty;
    }
    if b_count(n, d) >= 128 {
        // a full branch at depth d
        let h = b_pseed(st, owner, key, d);
        rlp_copy_from(out, 288, 0, key, 32, 0, 32);
        pf_w64(out, 288, 32, d);
        pf_w64(out, 288, 40, 33);
        pf_w8(out, 288, 48, 0xa0);
        b_k32(mpt_sl(out, 288, 49, 32), h, 7);
        return R3Sum.Node;
    }
    return R3Sum.Leaves;
}

@span(owner, 32, key, 32, buf, 917504) fn r3p_leaves(st: u64, owner: u64, key: u64, d: u64, buf: u64, cap: u64) -> u64 {
    let n = b_bloat / 4;
    if st == 1 {
        n = b_bloat;
    }
    let h = b_pseed(st, owner, key, d);
    let c = b_count(n, d);
    if c > 4096 {
        c = 4096;
    }
    // c or c + 1 leaves (uniform keys under the prefix)
    if (h & 1) == 1 {
        c = c + 1;
    }
    let i = 0;
    while i < c && i < 4096 fuel 4096 {
        let e = R3_LE * i;
        b_k32(bufaddr(b_lvk), h, i + 1);
        // the prefix's first d nibbles, the rest random
        let j = 0;
        while j < d && j < 64 fuel 64 {
            let kb = pf_r8(key, 32, j / 2);
            let ob = b_lvk[j / 2];
            if j % 2 == 0 {
                b_lvk[j / 2] = (kb & 240) | (ob & 15);
            } else {
                b_lvk[j / 2] = (ob & 240) | (kb & 15);
            }
            j = j + 1;
        }
        rlp_copy_from(buf, 917504, e, bufaddr(b_lvk), 32, 0, 32);
        if st == 0 {
            // an account: RLP[0, 1, sroot, codehash]
            pf_w8(buf, 917504, e + 40, 0xf8);
            pf_w8(buf, 917504, e + 41, 68);
            pf_w8(buf, 917504, e + 42, 0x80);
            pf_w8(buf, 917504, e + 43, 0x01);
            pf_w8(buf, 917504, e + 44, 0xa0);
            b_k32(mpt_sl(buf, 917504, e + 45, 32), h, i + 1000);
            pf_w8(buf, 917504, e + 77, 0xa0);
            b_k32(mpt_sl(buf, 917504, e + 78, 32), h, i + 2000);
            pf_w64(buf, 917504, e + 32, 70);
        } else {
            pf_w8(buf, 917504, e + 40, 0x88);
            pf_w64(buf, 917504, e + 41, b_mix(h ^ i) | 1);
            pf_w64(buf, 917504, e + 32, 9);
        }
        i = i + 1;
    }
    return i;
}

// No v2 tries behind the virtual tries: no bucket records.
@span(owner, 32) fn r3p_depth(st: u64, owner: u64) -> u64 {
    return 0;
}

@span(owner, 32, key, 32) fn r3p_cnt(st: u64, owner: u64, key: u64, d: u64) -> u64 {
    return 0;
}

// ---- the run ----

@trusted("raw syscall: clock_gettime(CLOCK_MONOTONIC) into its own 16-byte b_ts; nanoseconds") fn b_now() -> u64 {
    syscall6(228, 1, bufaddr(b_ts), 0, 0, 0, 0);
    return load64(bufaddr(b_ts)) * 1000000000 + load64(bufaddr(b_ts) + 8);
}

// The nonce writes of transaction i: seen[new] = expiry, ring[ptr] = new,
// seen[old] = 0 once the window is full.
@total fn b_nonce_tx(i: u64, ring: u64, window: u64) -> u64 {
    if ring == 0 {
        return 0;
    }
    if b_wsm == 1 {
        return b_nonce_ws(i, ring, window);
    }
    b_k32(bufaddr(b_key), 1, i);
    b_v32(bufaddr(b_val), i);
    r3_slot(r3_prod(0), bufaddr(b_non), bufaddr(b_key), bufaddr(b_val));
    b_k32(bufaddr(b_key), 2, i % ring);
    b_k32(bufaddr(b_val), 3, i);
    r3_slot(r3_prod(0), bufaddr(b_non), bufaddr(b_key), bufaddr(b_val));
    if i >= window {
        b_k32(bufaddr(b_key), 1, i - window);
        r3_slot(r3_prod(0), bufaddr(b_non), bufaddr(b_key), bufaddr(b_zero));
    }
    return 0;
}

// The same writes into the write set (WS 1), each with a new kid and row.
@total fn b_nonce_ws(i: u64, ring: u64, window: u64) -> u64 {
    if ring == 0 {
        return 0;
    }
    b_k32(bufaddr(b_key), 1, i);
    b_v32(bufaddr(b_val), i);
    b_ws_put(0, bufaddr(b_non), bufaddr(b_key), bufaddr(b_val), 1);
    b_k32(bufaddr(b_key), 2, i % ring);
    b_k32(bufaddr(b_val), 3, i);
    b_ws_put(0, bufaddr(b_non), bufaddr(b_key), bufaddr(b_val), 1);
    if i >= window {
        b_k32(bufaddr(b_key), 1, i - window);
        b_ws_put(0, bufaddr(b_non), bufaddr(b_key), bufaddr(b_zero), 1);
    }
    return 0;
}

@total fn b_balance(t: u64, h: u64, x: u64) -> u64 {
    b_k32(bufaddr(b_key), 10 + t, h);
    b_v32(bufaddr(b_val), x);
    if b_wsm == 1 {
        // interned before the measured blocks (b_ws_rows)
        return b_ws_put(b_bk[((t % BT) << 20) | (h % 1048576)], b_tk(t), bufaddr(b_key), bufaddr(b_val), 0);
    }
    r3_slot(r3_prod(0), b_tk(t), bufaddr(b_key), bufaddr(b_val));
    return 0;
}

// The balances' key-table rows, written once before the measured blocks
// (xe interns the hot balances ahead).
@total fn b_ws_rows(holders: u64) -> u64 {
    let h = 0;
    while h < holders && h < 1048576 fuel 1048576 {
        let t = 0;
        while t < BT fuel 4 {
            b_k32(bufaddr(b_key), 10 + t, h);
            let kid = b_newkid(bufaddr(b_key));
            b_bk[((t % BT) << 20) | (h % 1048576)] = kid;
            let ke = r3_kte(kid);
            rlp_copy_from(ke, 128, 0, b_tk(t), 32, 0, 32);
            rlp_copy_from(ke, 128, 32, bufaddr(b_key), 32, 0, 32);
            t = t + 1;
        }
        h = h + 1;
    }
    return 0;
}

var b_nts: [u8; 16];

@trusted("raw syscall: nanosleep of ns nanoseconds (below 1 s) on its own 16-byte b_nts") fn b_nap(ns: u64) -> u64 {
    if ns >= 1000000000 {
        return 0;
    }
    store64(bufaddr(b_nts), 0);
    store64(bufaddr(b_nts) + 8, ns);
    syscall6(35, bufaddr(b_nts), 0, 0, 0, 0, 0);
    return 0;
}

@total fn b_sort_lat(n: u64) -> u64 {
    let i = 1;
    while i < n && i < 4096 fuel 4096 {
        let x = b_lat[i];
        let j = i;
        while j > 0 && j < 4096 && b_lat[j - 1] > x fuel 4096 {
            b_lat[j] = b_lat[j - 1];
            j = j - 1;
        }
        if j < 4096 {
            b_lat[j] = x;
        }
        i = i + 1;
    }
    return 0;
}

// x * 1000 / n without overflow (n below 2^40).
@total fn b_milli(x: u64, n: u64) -> u64 {
    if n == 0 || n >= 1099511627776 {
        return 0;
    }
    let q = x / n;
    let rem = x % n;
    if q >= 1125899906842624 {
        return q;
    }
    return q * 1000 + rem * 1000 / n;
}

// x * 1000, saturating.
@total fn wmul_k(x: u64) -> u64 {
    if x >= 18446744073709551 {
        return 18446744073709551615;
    }
    return x * 1000;
}

@total fn b_put_ms(ns: u64) -> u64 {
    put_num(ns / 1000000);
    put('.');
    let f = (ns / 10000) % 100;
    if f < 10 {
        put('0');
    }
    put_num(f);
    return 0;
}

// Worker w's stat k since the first measured block, per transaction.
@total fn b_wd(w: u64, k: u64, ntx: u64) -> u64 {
    if ntx == 0 {
        return 0;
    }
    return wsub(r3_wstat(w, k), b_svw[((w & 15) << 4) | (k & 15)]) / ntx;
}

@total fn b_kv(c0: u64, c1: u64, c2: u64, v: u64) -> u64 {
    put(' ');
    put(c0);
    if c1 != 0 {
        put(c1);
    }
    if c2 != 0 {
        put(c2);
    }
    put('=');
    put_num(v);
    return 0;
}

// One line per worker: r3_bench worker=W ap= ah= p1= bar= p2= rt= cpu=
// (ns per transaction) rec= (records per 1000 transactions) skip= (all).
@total fn b_wline(w: u64, ntx: u64) -> u64 {
    put('r'); put('3'); put('_'); put('b'); put('e'); put('n'); put('c'); put('h');
    put(' '); put('w'); put('o'); put('r'); put('k'); put('e'); put('r'); put('='); put_num(w);
    b_kv('a', 'p', 0, b_wd(w, 4, ntx));
    b_kv('a', 'h', 0, b_wd(w, 9, ntx));
    b_kv('p', '1', 0, b_wd(w, 0, ntx));
    b_kv('b', 'a', 'r', b_wd(w, 1, ntx));
    b_kv('p', '2', 0, b_wd(w, 2, ntx));
    b_kv('r', 't', 0, b_wd(w, 3, ntx));
    b_kv('c', 'p', 'u', b_wd(w, 10, ntx));
    let rec = 0;
    if ntx > 0 {
        rec = wmul(wsub(r3_wstat(w, 15), b_svw[((w & 15) << 4) | 15]), 1000) / ntx;
    }
    b_kv('r', 'e', 'c', rec);
    put(' '); put('s'); put('k'); put('i'); put('p'); put('='); put_num(r3_wstat(w, 16));
    put(10);
    return 0;
}

// The workers' stat k summed.
@total fn b_ws(r: u64, k: u64) -> u64 {
    let s = 0;
    let w = 0;
    while w < r && w < 16 fuel 16 {
        s = wadd(s, r3_wstat(w, k));
        w = w + 1;
    }
    return s;
}

var b_words: [u8; 720] = "r3_bench block=| writes=| root_ms=| exec_ns_tx=|r3_bench R=| txs=| blocks=| ring=| window=| bloat=| holders=| flush=| root_ms_med=| p90=| max=| exec_ns_tx=| worker_us_tx apply=| ahead=| phase1=| phase2=| total=| hashes_tx=| reveals=| live_mib=| fill_s=| cpu_us_tx=| pace_ms=| deferred_tx=| visits_tx=| jobs_tx=| passes=| records_tx=| live_w_max_mib=| nodes leaf=| branch=| stub=| long=| rootb=| lazy=|";

@total fn b_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 720 && w < k fuel 720 {
        if b_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 720 && b_words[i] != '|' fuel 720 {
        put(b_words[i]);
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    let r = b_num(1, 4);
    let txs = b_num(2, 40000);
    let blocks = b_num(3, 10);
    let ring = b_num(4, 3000000);
    let window = b_num(5, 1000000);
    b_bloat = b_num(6, 0);
    let holders = b_num(7, 2000);
    let flush = b_num(8, 65536);
    b_seed = b_num(9, 1);
    let lag = b_num(10, 0);
    let pace = b_num(11, 0) % 100000;
    if argc() > 12 {
        r3_config_ahead(b_num(12, 5));
    }
    if argc() > 13 {
        r3_config_hot(b_num(13, 0));
    }
    if ring == 0 || holders == 0 || blocks > 4000 {
        return 2;
    }
    let wsmode = b_num(14, 0) & 1;
    if wsmode == 1 {
        // the write set before r3_start (its workers inherit it): a kid per
        // write of the measured blocks and per hot balance, with room for
        // uneven classes (the keys are uniform), faulted in now
        if txs > 16777216 || holders > 1048576 {
            return 2;
        }
        b_wm = wmul(txs, blocks);
        let need = wadd(wmul(2, wadd(wadd(wmul(3, b_wm), wmul(BT, holders)), wmul(4, blocks))), 4096);
        let sh = 4;
        while sh < 28 && (1 << sh) < need fuel 32 {
            sh = sh + 1;
        }
        b_kcap = 1 << sh;
        b_cn[0] = 1;
        let wsb = r3s_shm(40 * B_WSCAP);
        r3s_populate(wsb, 40 * B_WSCAP);
        let ktn = wmul(128, b_kcap);
        let ktb = r3s_shm(ktn);
        r3s_populate(ktb, ktn);
        if b_kcap < need || r3_ws_attach(wsb, B_WSCAP, ktb, b_kcap) != 0 {
            return 2;
        }
    }
    let t = 0;
    while t < BT fuel 4 {
        b_k32(b_tk(t), 100, t);
        t = t + 1;
    }
    b_k32(bufaddr(b_non), 200, 0);
    b_k32(bufaddr(b_fee), 201, 0);
    b_one[31] = 1;
    b_k32(bufaddr(b_code), 202, 0);
    let inl = 0;
    let rr = r;
    if r == 0 {
        inl = 1;
        rr = 1;
    }
    if r3_start(rr, inl, flush) != 0 {
        return 2;
    }
    let bn = 1;
    // the owners exist
    t = 0;
    while t < BT fuel 4 {
        r3_acct(r3_prod(0), b_tk(t), 1, bufaddr(b_zero), bufaddr(b_code), bufaddr(b_zero));
        t = t + 1;
    }
    r3_acct(r3_prod(0), bufaddr(b_non), 1, bufaddr(b_zero), bufaddr(b_code), bufaddr(b_zero));
    r3_acct(r3_prod(0), bufaddr(b_fee), 1, bufaddr(b_zero), bufaddr(b_code), bufaddr(b_zero));
    // fill: the ring and the window (each transaction's nonce writes)
    let tf = b_now();
    let i = 0;
    let fill = ring;
    if window > fill {
        fill = window;
    }
    let inb = 0;
    while i < fill && i < 1099511627776 fuel 1099511627776 {
        b_nonce_tx(i, ring, window);
        i = i + 1;
        inb = wadd(inb, 1);
        if inb >= 87381 {
            r3_close(r3_prod(0), bn);
            if r3_root(bn, bufaddr(b_root)) != 0 {
                return 3;
            }
            bn = wadd(bn, 1);
            inb = 0;
        }
    }
    // the hot balances
    let h = 0;
    while h < holders && h < 1048576 fuel 1048576 {
        t = 0;
        while t < BT fuel 4 {
            b_balance(t, h, wadd(h, 1));
            t = t + 1;
        }
        h = h + 1;
    }
    r3_close(r3_prod(0), bn);
    if r3_root(bn, bufaddr(b_root)) != 0 {
        return 3;
    }
    bn = wadd(bn, 1);
    let fill_ns = wsub(b_now(), tf);
    if wsmode == 1 {
        b_ws_rows(holders);
        b_i0 = i;
        b_wsm = 1;
    }
    // measured blocks
    let s0 = 0;
    while s0 < 16 fuel 16 {
        b_sv[s0] = b_ws(rr, s0);
        let w0 = 0;
        while w0 < rr && w0 < 16 fuel 16 {
            b_svw[(w0 << 4) | s0] = r3_wstat(w0, s0);
            w0 = w0 + 1;
        }
        s0 = s0 + 1;
    }
    let exec = 0;
    let writes = 0;
    let n = 0;
    let x = b_seed;
    while n < blocks && n < 4096 fuel 4096 {
        let te = b_now();
        let k = 0;
        let wb = 0;
        while k < txs && k < 10000000 fuel 10000000 {
            b_nonce_tx(i, ring, window);
            i = wadd(i, 1);
            wb = wadd(wb, 3);
            // 2.75 balance writes: sender, recipient, fee payer 3 of 4
            x = b_mix(x);
            let tok = x % BT;
            b_balance(tok, (x >> 8) % holders, x >> 3);
            b_balance(tok, (x >> 24) % holders, x >> 5);
            wb = wadd(wb, 2);
            if (x >> 40) % 4 != 0 {
                b_balance(0, (x >> 44) % holders, x >> 7);
                wb = wadd(wb, 1);
            }
            k = k + 1;
            if pace != 0 && k % 256 == 0 && txs > 0 {
                // where the block should be: k / txs of pace ms
                let due = (pace * 1000000 / txs) * k;
                let el = wsub(b_now(), te);
                if el < due {
                    b_nap(wsub(due, el));
                }
            }
        }
        let f = 0;
        while f < 3 fuel 3 {
            b_k32(bufaddr(b_key), 300, f);
            b_v32(bufaddr(b_val), wadd(n, f));
            if b_wsm == 1 {
                b_ws_put(0, bufaddr(b_fee), bufaddr(b_key), bufaddr(b_val), 1);
            } else {
                r3_slot(r3_prod(0), bufaddr(b_fee), bufaddr(b_key), bufaddr(b_val));
            }
            f = f + 1;
        }
        if b_wsm == 1 {
            b_ws_flush();
        }
        wb = wadd(wb, 3);
        let tc = b_now();
        exec = wadd(exec, wsub(tc, te));
        writes = wadd(writes, wb);
        r3_close(r3_prod(0), bn);
        if r3_root(bn, bufaddr(b_root)) != 0 {
            return 3;
        }
        let lat = wsub(b_now(), tc);
        b_lat[n] = lat;
        b_word(0);
        put_num(bn);
        b_word(1);
        put_num(wb);
        b_word(2);
        b_put_ms(lat);
        b_word(3);
        if txs > 0 {
            put_num(wsub(tc, te) / txs);
        }
        put(10);
        bn = wadd(bn, 1);
        n = n + 1;
    }
    let ntx = 1;
    if txs < 1099511627776 && blocks < 4096 {
        ntx = txs * blocks;
    }
    if ntx == 0 {
        ntx = 1;
    }
    r3_stop(r3_prod(0));
    let live = b_ws(rr, 7);
    let cpu = wsub(b_ws(rr, 10), b_sv[10]);
    let dfr = wsub(b_ws(rr, 11), b_sv[11]);
    let vis = wsub(b_ws(rr, 12), b_sv[12]);
    let jbs = wsub(b_ws(rr, 13), b_sv[13]);
    let pss = wsub(b_ws(rr, 14), b_sv[14]);
    let rcs = wsub(b_ws(rr, 15), b_sv[15]);
    let ap = wsub(b_ws(rr, 4), b_sv[4]);
    let ah = wsub(b_ws(rr, 9), b_sv[9]);
    let p1 = wsub(b_ws(rr, 0), b_sv[0]);
    let p2 = wadd(wsub(b_ws(rr, 2), b_sv[2]), wsub(b_ws(rr, 3), b_sv[3]));
    let hs = wsub(b_ws(rr, 5), b_sv[5]);
    let rv = wsub(b_ws(rr, 6), b_sv[6]);
    b_sort_lat(n);
    // per worker, ns per transaction of each phase over the measured
    // blocks (store/r3.tl r3_wstat: apply 4, hash-ahead 9, phase 1 0,
    // barrier 1, phase 2 2, root 3, process CPU 10), records applied per
    // transaction and write-set entries skipped by kind
    let wk = 0;
    while wk < rr && wk < 16 fuel 16 {
        b_wline(wk, ntx);
        wk = wk + 1;
    }
    b_word(4);
    put_num(r);
    b_word(5);
    put_num(txs);
    b_word(6);
    put_num(blocks);
    b_word(7);
    put_num(ring);
    b_word(8);
    put_num(window);
    b_word(9);
    put_num(b_bloat);
    b_word(10);
    put_num(holders);
    b_word(11);
    put_num(flush);
    b_word(12);
    if n > 0 {
        b_put_ms(b_lat[(n / 2) % 4096]);
        b_word(13);
        b_put_ms(b_lat[(n / 10) * 9 + (n % 10) * 9 / 10]);
        b_word(14);
        b_put_ms(b_lat[wsub(n, 1) % 4096]);
    }
    b_word(15);
    put_num(exec / ntx);
    b_word(16);
    b_put_ms(b_milli(ap, ntx));
    b_word(17);
    b_put_ms(b_milli(ah, ntx));
    b_word(18);
    b_put_ms(b_milli(p1, ntx));
    b_word(19);
    b_put_ms(b_milli(p2, ntx));
    b_word(20);
    b_put_ms(b_milli(wadd(wadd(ap, ah), wadd(p1, p2)), ntx));
    b_word(21);
    put_num(hs / ntx);
    b_word(22);
    put_num(rv);
    b_word(23);
    put_num(live / 8192);
    b_word(24);
    put_num(fill_ns / 1000000000);
    b_word(25);
    b_put_ms(b_milli(cpu, ntx));
    b_word(26);
    put_num(pace);
    b_word(27);
    put_num(dfr / ntx);
    b_word(28);
    b_put_ms(b_milli(wmul_k(vis), ntx));
    b_word(29);
    b_put_ms(b_milli(wmul_k(jbs), ntx));
    b_word(30);
    put_num(pss);
    b_word(31);
    b_put_ms(b_milli(wmul_k(rcs), ntx));
    put(' '); put('w'); put('s'); put('='); put_num(wsmode);
    put(' '); put('w'); put('s'); put('_'); put('w'); put('a'); put('i'); put('t'); put('s'); put('='); put_num(b_wbad);
    // the last root's first 8 bytes: WS 0 and 1 must agree
    put(' '); put('r'); put('o'); put('o'); put('t'); put('8'); put('='); put_num(pf_r64(bufaddr(b_root), 32, 0));
    // memory: the largest worker's live units (MiB), and live nodes by
    // kind over every worker (store/r3.tl r3_wstat 17..21; 22 lazy children)
    let lmax = 0;
    let wm = 0;
    while wm < rr && wm < 16 fuel 16 {
        if r3_wstat(wm, 7) > lmax {
            lmax = r3_wstat(wm, 7);
        }
        wm = wm + 1;
    }
    b_word(32);
    put_num(lmax / 8192);
    let kq = 0;
    while kq < 6 fuel 6 {
        b_word(33 + kq);
        put_num(b_ws(rr, 17 + kq));
        kq = kq + 1;
    }
    put(10);
    flush();
    return 0;
}

unitless b_put_ms "prints nanoseconds as milliseconds and returns 0, not a time";

// r3's eviction (store/r3.tl r3_evict): this provider keeps one view, so
// it refuses to move it and nothing is evicted.
@total fn r3p_advance(view: u64) -> u64 {
    return 1;
}
unitless r3p_advance.view "the provider's own view token (disk3: a store generation; the test driver: a slot index), not a quantity";
