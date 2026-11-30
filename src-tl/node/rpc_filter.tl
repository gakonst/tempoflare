// Polling filters for the follower's JSON-RPC (node/rpc.tl), as reth serves
// them (crates/rpc/rpc/src/eth/filter.rs): eth_newFilter,
// eth_newBlockFilter, eth_newPendingTransactionFilter, eth_getFilterChanges,
// eth_getFilterLogs and eth_uninstallFilter.
//
// A filter is a slot of FLT_MAX: its kind, its id (a random u128 written as
// a quantity, reth's EthSubscriptionIdProvider), the next block it reports
// (reth's filter.block: the head at install, then the head + 1 after each
// poll that found a new block), its last poll time and, for a log filter,
// the filter object's JSON (parsed again at each poll with node/rpc.tl's
// rpc_filter). reth's quirks are kept: a poll before a new block answers
// [] without draining or touching the poll time; the first poll of a block
// filter reports the head it was installed at; a log filter's fromBlock /
// toBlock, when given, bound every poll (a past toBlock turns later polls
// into "invalid block range params"); "pending" counts as absent (no
// pending block). Filters not polled for FLT_TTL seconds are dropped at the
// next filter call (reth sweeps every 5 minutes); a full table drops the
// least recently polled.
//
// Pending transaction filters read a ring of the hashes the mempool calls
// rpc_pending_add with (each filter keeps its position; at most FLTQ_BUF
// hashes between polls, the rest dropped, like reth's 2048-slot channel).
//
// Ids come from splitmix64 with a fixed seed while the follower only
// answers J lines (so recorded fixtures replay), and from getrandom once it
// listens over HTTP (rh_lfd).

@deterministic;

const FLT_MAX = 1024;
const FLT_JCAP = 16384;
const FLT_IDB = 16384;         // FLT_MAX * 16: flt_id's bytes
const FLT_JB = 16777216;       // FLT_MAX * FLT_JCAP: flt_json's bytes
const FLT_TTL = 300;
const FLT_NONE = 18446744073709551615;
// A filter slot's kind (flt_kind; Free = an unused slot).
enum FilterKind {
    Free,
    Log,
    Block,
    Pending,
    PendingFull,
}
const FLTQ_CAP = 65536;
const FLTQ_RB = 2097152;       // FLTQ_CAP * 32: fltq_ring's bytes
const FLTQ_TB = 524288;        // FLTQ_CAP * 8: fltq_tx's bytes
const FLTQ_BUF = 2048;
const FLT_MAX_RANGE = 100000;

var flt_kind: [u64; FLT_MAX];   // 0: free
var flt_block: [u64; FLT_MAX];
var flt_poll: [u64; FLT_MAX];
var flt_pseq: [u64; FLT_MAX];
var flt_jlen: [u64; FLT_MAX];
var flt_id: u64;               // FLT_MAX x 16: the id, big-endian
var flt_json: u64;             // FLT_MAX x FLT_JCAP
var flt_s: u64;
var flt_seeded: u64;           // 1: fixed seed, 2: random
var flt_ts: [u8; 16];
var flt_rnd: [u8; 16];
var flt_idb: [u8; 48];
var flt_idn: u64;
var flt_msg: [u8; 192];
var fltq_ring: u64;             // FLTQ_CAP x 32
var fltq_seq: u64;
var fltq_tx: u64;               // FLTQ_CAP x 8: the pooled tx's handle (node/rpc_pool.tl rpc_pending_tx_json)

var rn_newFilter: [u8; 16] = "eth_newFilter";
var rn_newBlockFilter: [u8; 24] = "eth_newBlockFilter";
var rn_newPendingFilter: [u8; 32] = "eth_newPendingTransactionFilter";
var rn_filterChanges: [u8; 24] = "eth_getFilterChanges";
var rn_filterLogs: [u8; 24] = "eth_getFilterLogs";
var rn_uninstallFilter: [u8; 24] = "eth_uninstallFilter";
var rm_nofilter: [u8; 24] = "filter not found";
var rm_nomore: [u8; 16] = "No more params";
var rm_maxrange: [u8; 40] = "query exceeds max block range 100000";
var rm_bothhash: [u8; 96] = "cannot specify both blockHash and fromBlock/toBlock, choose one or the other at line 1 column ";
var rm_fl_beyond: [u8; 64] = "block range extends beyond current head block: requested ";
var rm_head: [u8; 8] = ", head ";
var rm_nohash: [u8; 32] = "block not found: hash 0x";
var rm_expbool: [u8; 48] = "\", expected a boolean at line 1 column ";
var rm_invstr: [u8; 32] = "invalid type: string \"";
var rk_pending_flt: [u8; 8] = "pending";

@once @total fn flt_init() -> u64 {
    if flt_id != 0 {
        return 0;
    }
    flt_id = nd_mmap(FLT_IDB);
    flt_json = nd_mmap(FLT_JB);
    fltq_ring = nd_mmap(FLTQ_RB);
    fltq_tx = nd_mmap(FLTQ_TB);
    return 0;
}

// the world seam: thin syscall wrappers a simulation world replaces
world rpc_filter_os { clock: flt_now; rand: flt_getrandom; }

fn flt_now() -> u64 {
    syscall6(228, 1, bufaddr(flt_ts), 0, 0, 0, 0);
    return load64(bufaddr(flt_ts));
}

// 16 random bytes into flt_rnd.
// getrandom(2) is a typed syscall (16 bytes into a 16-byte global), so
// this is checked, not @trusted.
@total fn flt_getrandom() -> u64 {
    return syscall6(318, bufaddr(flt_rnd), 16, 0, 0, 0, 0);
}

// splitmix64
@total fn flt_rand() -> u64 {
    if flt_seeded != 2 && rh_lfd != 0 {
        flt_getrandom();
        flt_s = load64(bufaddr(flt_rnd)) ^ load64(bufaddr(flt_rnd) + 8);
        flt_seeded = 2;
    }
    if flt_seeded == 0 {
        flt_s = 7640891576956012809;
        flt_seeded = 1;
    }
    flt_s = wadd(flt_s, 11400714819323198485);
    let z = flt_s;
    z = wmul(z ^ (z >> 30), 13787848793156543929);
    z = wmul(z ^ (z >> 27), 10723151780598845931);
    return z ^ (z >> 31);
}

@total fn flt_best() -> u64 {
    if rs_have == 0 {
        return 0;
    }
    return rs_head;
}

// The 16-byte id of slot i (flt_init mapped flt_id first; halts otherwise).
@halts("unreviewed") @span(return, 16) @pre(i < FLT_MAX) fn flt_ida(i: u64) -> u64 {
    if flt_id != 0 {
        return mem_sl(flt_id, FLT_IDB, i * 16, 16);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(flt_idb), 48, 0, 16);
}

// The id of slot i as reth writes it (a quantity) into flt_idb / flt_idn.
@total @pre(i < FLT_MAX) fn flt_fmt(i: u64) -> u64 {
    let a = flt_ida(i);
    flt_idb[0] = '0';
    flt_idb[1] = 'x';
    let o = 2;
    let k = 0;
    while k < 16 && load8(a + k) == 0 fuel 16 {
        k = k + 1;
    }
    if k == 16 {
        flt_idb[2] = '0';
        flt_idn = 3;
        return 0;
    }
    let first = 1;
    while k < 16 && o < 46 fuel 16 {
        let b = load8(a + k);
        let h = b >> 4;
        if first == 0 || h != 0 {
            flt_idb[o] = hex_nib(h);
            o = o + 1;
        }
        flt_idb[o] = hex_nib(b & 15);
        o = o + 1;
        first = 0;
        k = k + 1;
    }
    flt_idn = o;
    return 0;
}

// The slot whose id is the JSON value a..a+n (a string, compared exactly
// as reth's FilterId map does), or FLT_NONE.
@total @span(a, n) fn flt_find(a: u64, n: u64) -> u64 {
    if n < 2 || load8(a) != '"' {
        return FLT_NONE;
    }
    let k = n - 2;
    let i = 0;
    while i < FLT_MAX fuel FLT_MAX {
        if flt_kind[i] != FilterKind.Free {
            flt_fmt(i);
            if flt_idn == k && k <= 48 {
                if mem_eq(bufaddr(flt_idb), mem_sl(a, n, 1, k), k) == 1 {
                    return i;
                }
            }
        }
        i = i + 1;
    }
    return FLT_NONE;
}

// Drops the filters not polled for FLT_TTL seconds.
@total fn flt_sweep() -> u64 {
    let now = flt_now();
    let i = 0;
    while i < FLT_MAX fuel FLT_MAX {
        let t = flt_poll[i];
        if flt_kind[i] != FilterKind.Free && now >= t {
            if now - t >= FLT_TTL {
                flt_kind[i] = FilterKind.Free;
            }
        }
        i = i + 1;
    }
    return 0;
}

// A free slot (the least recently polled one when the table is full).
@total fn flt_alloc() -> u64 {
    let i = 0;
    let old = 0;
    while i < FLT_MAX fuel FLT_MAX {
        if flt_kind[i] == FilterKind.Free {
            return i;
        }
        if flt_poll[i] < flt_poll[old] {
            old = i;
        }
        i = i + 1;
    }
    return old;
}

// Installs a filter of kind k (jn <= FLT_JCAP bytes of filter JSON at jo);
// answers its id.
@total @span(jo, jn) @pre(jn <= FLT_JCAP) fn flt_install(k: FilterKind, jo: u64, jn: u64) -> u64 {
    let i = flt_alloc();
    if i >= FLT_MAX {
        return rpc_inv(); // never: flt_alloc answers a slot
    }
    flt_kind[i] = k;
    flt_block[i] = flt_best();
    flt_poll[i] = flt_now();
    flt_pseq[i] = fltq_seq;
    flt_jlen[i] = jn;
    if jn > 0 {
        ex_copy_s(flt_obj(i, jn), jo, jn);
    }
    let hi = flt_rand();
    let lo = flt_rand();
    let a = flt_ida(i);
    let j = 0;
    while j < 8 fuel 8 {
        span_st8(a, 16, j, (hi >> (56 - 8 * j)) & 255);
        span_st8(a, 16, 8 + j, (lo >> (56 - 8 * j)) & 255);
        j = j + 1;
    }
    return rj_qty_be(a, 16);
}

@total fn flt_no_more() -> u64 {
    rpc_inv();
    rpc_set_data(bufaddr(rm_nomore), 14);
    rpc_edata_str = 1;
    return 1;
}

// A serde error as Invalid params data: flt_msg[0..n).
@total fn flt_serde(n: u64) -> u64 {
    rpc_inv();
    if n > 192 {
        n = 192; // never: the flt_put_* writers stop at 192
    }
    rpc_set_data(bufaddr(flt_msg), n);
    rpc_edata_str = 1;
    return 1;
}

// The NUL-terminated literal in the cap-byte array s into flt_msg at o
// (cut at 192); the offset past it.
@total @span(s, cap) fn flt_put_lit(o: u64, s: u64, cap: u64) -> u64 {
    if o >= 192 {
        return o;
    }
    let i = 0;
    let x = o;
    while i < cap && x < 192 && load8(s + i) != 0 fuel 192 {
        flt_msg[x] = load8(s + i);
        i = i + 1;
        x = x + 1;
    }
    return x;
}

// v in decimal into flt_msg at o (left out when it does not fit in 192);
// the offset past it.
@total fn flt_put_dec(o: u64, v: u64) -> u64 {
    let d = 1;
    let t = v;
    while t >= 10 && d < 24 fuel 24 {
        t = t / 10;
        d = d + 1;
    }
    if o > 192 || d > 192 - o {
        return o; // never: messages are far shorter
    }
    let k = d;
    while k > 0 fuel 24 {
        k = k - 1;
        let x = o + k;
        if x < 192 {
            flt_msg[x] = '0' + v % 10;
        }
        v = v / 10;
    }
    return o + d;
}

// flt_msg[0..m) as the error message of code -c.
@total fn flt_fail_msg(c: u64, m: u64) -> u64 {
    if m > 192 {
        m = 192; // never: the flt_put_* writers stop at 192
    }
    return rpc_fail_buf(1, c, bufaddr(flt_msg), m);
}

// A filter's fromBlock / toBlock (the JSON value a..a+n) as reth converts
// it: 1 with flt_tv set, 0 for none (pending), 2 when malformed.
var flt_tv: u64;
@total @span(a, n) fn flt_tag(a: u64, n: u64) -> u64 {
    if n > 268435456 {
        return 2; // never: values lie in a request body
    }
    if rq_is_str(a, n, rk_pending_flt) == 1 {
        return 0;
    }
    if n == 4 && load8(a) == 'n' {
        return 0;
    }
    if n > 0 && load8(a) == '{' {
        return 2;
    }
    rpc_sel_tag(a, n);
    if rpc_bad == 1 {
        return 2;
    }
    flt_tv = rpc_sel_num;
    return 1;
}

// Key k of the filter object o[0..n]: 1 with its value's span in
// flt_voff / flt_vn (inside o), 0 when absent or malformed.
var flt_voff: u64;
var flt_vn: u64;
@total @span(o, n) fn flt_get(o: u64, n: u64, k: u64) -> u64 {
    if rq_get(o, n, k) != 1 {
        return 0;
    }
    let off = rq_voff;
    let vn = rq_vn;
    if off > n || vn > n - off {
        return 0; // never: rq_get's value lies inside o
    }
    flt_voff = off;
    flt_vn = vn;
    return 1;
}

// The value flt_get found in o[0..n]: its first m = flt_vn bytes.
@total @span(o, n, return, m) fn flt_val(o: u64, n: u64, m: u64) -> u64 {
    return mem_sl(o, n, flt_voff, m);
}

// flt_tag of key k of o[0..n]: 3 when absent.
@total @span(o, n) fn flt_tag_of(o: u64, n: u64, k: u64) -> u64 {
    if flt_get(o, n, k) == 0 {
        return 3;
    }
    let vn = flt_vn;
    return flt_tag(flt_val(o, n, vn), vn);
}
// Checks a filter object o[0..n] the way alloy's Filter deserializer does
// (the cases the fixture covers); 0 when good, else the error is set.
@total @span(o, n) fn flt_check(o: u64, n: u64) -> u64 {
    if rpc_filter(o, n) != 0 {
        return rpc_inv();
    }
    let tf = flt_tag_of(o, n, rk_fromBlock);
    if tf == 2 {
        return rpc_inv();
    }
    let tt = flt_tag_of(o, n, rk_toBlock);
    if tt == 2 {
        return rpc_inv();
    }
    if flt_get(o, n, rk_blockHash) == 1 {
        let vn = flt_vn;
        if rs_tmp == 0 || vn > 268435456 {
            return rpc_inv(); // never: rpc_init maps rs_tmp; values lie in a request body
        }
        if rq_hex(flt_val(o, n, vn), vn, rs_tmp, 32) != 32 {
            return rpc_inv();
        }
        if tf != 3 || tt != 3 {
            let m = flt_put_lit(0, bufaddr(rm_bothhash), 96);
            let col = n;
            let oe = wadd(o, n);
            if rpc_req_base != 0 && oe > rpc_req_base {
                col = oe - rpc_req_base;
            }
            m = flt_put_dec(m, col);
            return flt_serde(m);
        }
    }
    return 0;
}

@total fn m_new_filter() -> u64 {
    flt_init();
    flt_sweep();
    if rpc_np < 1 {
        return flt_no_more();
    }
    let n = rpc_pl[0];
    let o = rq_param(0, n);
    if n == 0 || load8(o) != '{' {
        return rpc_inv();
    }
    if n > FLT_JCAP {
        return rpc_inv();
    }
    if flt_check(o, n) != 0 {
        return 1;
    }
    return flt_install(FilterKind.Log, o, n);
}

@total fn m_new_block_filter() -> u64 {
    flt_init();
    flt_sweep();
    return flt_install(FilterKind.Block, bufaddr(flt_ts), 0);
}

// eth_newPendingTransactionFilter [full]: true for whole transactions.
@total fn m_new_pending_filter() -> u64 {
    flt_init();
    flt_sweep();
    let k = FilterKind.Pending;
    if rpc_np >= 1 {
        let n = rpc_pl[0];
        let a = rq_param(0, n);
        if n == 4 && load8(a) == 't' {
            k = FilterKind.PendingFull;
        } else if n == 5 && load8(a) == 'f' {
            k = FilterKind.Pending;
        } else if n == 4 && load8(a) == 'n' {
            k = FilterKind.Pending;
        } else if n >= 2 && load8(a) == '"' {
            let m = flt_put_lit(0, bufaddr(rm_invstr), 32);
            let j = 1;
            while j + 1 < n && j < 100 && m < 100 fuel 100 {
                flt_msg[m] = load8(a + j);
                m = m + 1;
                j = j + 1;
            }
            m = flt_put_lit(m, bufaddr(rm_expbool), 48);
            let col = n;
            let ae = wadd(a, n);
            if rpc_req_base != 0 && ae > rpc_req_base {
                col = ae - rpc_req_base;
            }
            m = flt_put_dec(m, col);
            return flt_serde(m);
        } else {
            return rpc_inv();
        }
    }
    return flt_install(k, bufaddr(flt_ts), 0);
}

// The logs of blocks from..to (inclusive) that pass rpc_filter's filter.
@total fn flt_logs_range(from: u64, to: u64) -> u64 {
    if to < from {
        return rpc_fail(1, 32602, rm_badrange, 32);
    }
    let span = to - from;
    if span > FLT_MAX_RANGE {
        return rpc_fail(1, 32602, rm_maxrange, 40);
    }
    rj_arr();
    let k = 0;
    while k <= span fuel 100001 {
        let s = rs_slot(wadd(from, k)); // from + k <= to
        if s != RS_NONE {
            rpc_logs_block(s);
        }
        k = k + 1;
    }
    rj_end_arr();
    return 0;
}

@total fn flt_beyond(t: u64, best: u64) -> u64 {
    let m = flt_put_lit(0, bufaddr(rm_fl_beyond), 64);
    m = flt_put_dec(m, t);
    m = flt_put_lit(m, bufaddr(rm_head), 8);
    m = flt_put_dec(m, best);
    return flt_fail_msg(32602, m);
}

// A blockHash filter's block (o[0..n] has one): answers its logs, or
// reth's -32001.
@total @span(o, n) fn flt_logs_hash(o: u64, n: u64) -> u64 {
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps rs_tmp
    }
    if flt_get(o, n, rk_blockHash) == 1 {
        let vn = flt_vn;
        if vn <= 268435456 && rs_tmp != 0 {
            rq_hex(flt_val(o, n, vn), vn, rs_tmp, 32);
        }
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: as above (calls may store rs_tmp as far as check0 knows)
    }
    let s = rs_by_hash(rs_tmp);
    if s == RS_NONE {
        let m = flt_put_lit(0, bufaddr(rm_nohash), 32);
        let i = 0;
        while i < 32 && m < 190 && rs_tmp != 0 fuel 32 {
            let b = span_ld8(rs_tmp, 256, i);
            flt_msg[m] = hex_nib(b >> 4);
            flt_msg[m + 1] = hex_nib(b & 15);
            m = m + 2;
            i = i + 1;
        }
        return flt_fail_msg(32001, m);
    }
    rj_arr();
    rpc_logs_block(s);
    rj_end_arr();
    return 0;
}

// The filter JSON of log filter slot i: its first n bytes (halts past the
// table; flt_init mapped it first).
@halts("unreviewed") @span(return, n) @pre(i < FLT_MAX && n <= FLT_JCAP) fn flt_obj(i: u64, n: u64) -> u64 {
    if flt_json != 0 {
        return mem_sl(flt_json, FLT_JB, i * FLT_JCAP, n);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(flt_msg), 192, 0, n);
}

// The log filter of slot i over its changes since start (getFilterChanges).
@total @pre(i < FLT_MAX) fn flt_log_changes(i: u64, start: u64, best: u64) -> u64 {
    let n = flt_jlen[i];
    if n > FLT_JCAP {
        return rpc_inv(); // never: flt_install keeps at most FLT_JCAP
    }
    let o = flt_obj(i, n);
    rpc_filter(o, n);
    if rq_get(o, n, rk_blockHash) == 1 {
        return flt_logs_hash(o, n);
    }
    let from = start;
    let to = best;
    if flt_tag_of(o, n, rk_fromBlock) == 1 {
        from = flt_tv;
    }
    if flt_tag_of(o, n, rk_toBlock) == 1 {
        to = flt_tv;
    }
    if from > to {
        return rpc_fail(1, 32602, rm_badrange, 32);
    }
    if to > best {
        return flt_beyond(to, best);
    }
    return flt_logs_range(from, to);
}

// The log filter of slot i over its whole range (getFilterLogs: reth's
// logs_for_filter, without a pending block).
@total @pre(i < FLT_MAX) fn flt_log_all(i: u64) -> u64 {
    let n = flt_jlen[i];
    if n > FLT_JCAP {
        return rpc_inv(); // never: flt_install keeps at most FLT_JCAP
    }
    let o = flt_obj(i, n);
    rpc_filter(o, n);
    if rq_get(o, n, rk_blockHash) == 1 {
        return flt_logs_hash(o, n);
    }
    let best = flt_best();
    let pf = 0;
    let from = best;
    let to = best;
    if flt_get(o, n, rk_fromBlock) == 1 {
        let vn = flt_vn;
        let v = flt_val(o, n, vn);
        if vn <= 268435456 && rq_is_str(v, vn, rk_pending_flt) == 1 {
            pf = 1;
        } else if flt_tag(v, vn) == 1 {
            from = flt_tv;
        }
    }
    let tnum = 0;
    let tother = 0;
    if flt_get(o, n, rk_toBlock) == 1 {
        let wn = flt_vn;
        let w = flt_val(o, n, wn);
        if wn <= 268435456 && rq_is_str(w, wn, rk_pending_flt) == 0 && flt_tag(w, wn) == 1 {
            to = flt_tv;
            if wn >= 2 && load8(w) == '"' && load8(w + 1) == '0' {
                tnum = 1;
            } else {
                tother = 1;
            }
        }
    }
    // a pending fromBlock with a toBlock tag other than pending: always empty
    if pf == 1 && tother == 1 {
        rj_arr();
        rj_end_arr();
        return 0;
    }
    if (tnum == 1 || tother == 1) && to > best {
        return flt_beyond(to, best);
    }
    if from > to {
        return rpc_fail(1, 32602, rm_badrange, 32);
    }
    return flt_logs_range(from, to);
}

// The pending hashes (or transactions) slot i has not reported.
@total @pre(i < FLT_MAX) fn flt_drain(i: u64) -> u64 {
    if fltq_ring == 0 {
        return rpc_inv(); // never: flt_init maps it
    }
    if fltq_tx == 0 {
        return rpc_inv(); // never: flt_init maps it
    }
    let s = flt_pseq[i];
    flt_pseq[i] = fltq_seq;
    if wsub(fltq_seq, s) > FLTQ_CAP {
        s = fltq_seq;
    }
    let c = wsub(fltq_seq, s);
    if c > FLTQ_BUF {
        c = FLTQ_BUF;
    }
    rj_arr();
    let j = 0;
    while j < c fuel FLTQ_BUF {
        let r = wadd(s, j) % FLTQ_CAP;
        if fltq_ring == 0 {
            return rpc_inv(); // never: checked above, and nothing unmaps it
        }
        let h = mem_sl(fltq_ring, FLTQ_RB, r * 32, 32);
        if flt_kind[i] == FilterKind.PendingFull {
            if fltq_tx == 0 {
                return rpc_inv(); // never: checked above, and nothing unmaps it
            }
            // handle 0: a promotion, which the full listener does not see
            let hd = span_ld64(fltq_tx, FLTQ_CAP, r);
            if hd != 0 {
                rpc_pending_tx_json(hd, h);
            }
        } else {
            rj_hex(h, 32);
        }
        j = j + 1;
    }
    rj_end_arr();
    return 0;
}

// The slot of param 0's filter id, or FLT_NONE.
@total fn flt_param_slot() -> u64 {
    let n = rpc_pl[0];
    return flt_find(rq_param(0, n), n);
}

@total fn m_filter_changes() -> u64 {
    flt_init();
    flt_sweep();
    if rpc_np < 1 {
        return flt_no_more();
    }
    let i = flt_param_slot();
    if i >= FLT_MAX {
        return rpc_fail(1, 32000, rm_nofilter, 24); // FLT_NONE
    }
    let best = flt_best();
    let start = flt_block[i];
    if start > best {
        rj_arr();
        rj_end_arr();
        return 0;
    }
    flt_block[i] = wadd(best, 1);
    flt_poll[i] = flt_now();
    let k = FilterKind(flt_kind[i]);
    if k == FilterKind.Block {
        rj_arr();
        let c = best - start;
        let j = 0;
        while j <= c && j < 1048576 fuel 1048576 {
            let s = rs_slot(wadd(start, j)); // start + j <= best
            if s != RS_NONE {
                rj_hex(mem_sl(rs_rec(s), 80, 32, 32), 32);
            }
            j = j + 1;
        }
        rj_end_arr();
        return 0;
    }
    if k == FilterKind.Log {
        return flt_log_changes(i, start, best);
    }
    return flt_drain(i);
}

@total fn m_filter_logs() -> u64 {
    flt_init();
    flt_sweep();
    if rpc_np < 1 {
        return flt_no_more();
    }
    let i = flt_param_slot();
    if i >= FLT_MAX {
        return rpc_fail(1, 32000, rm_nofilter, 24); // FLT_NONE
    }
    if flt_kind[i] != FilterKind.Log {
        return rpc_fail(1, 32000, rm_nofilter, 24);
    }
    flt_poll[i] = flt_now();
    return flt_log_all(i);
}

@total fn m_uninstall_filter() -> u64 {
    flt_init();
    flt_sweep();
    if rpc_np < 1 {
        return flt_no_more();
    }
    let i = flt_param_slot();
    if i >= FLT_MAX {
        return rj_bool(0); // FLT_NONE
    }
    flt_kind[i] = FilterKind.Free;
    return rj_bool(1);
}

// A transaction that entered the pending pool (h32: its hash; t: the
// pool's handle for rpc_pending_tx_json, 0 for a promotion, which full
// pending filters do not report), for pending filters.
@total @span(h32, 32) fn rpc_pending_add(h32: u64, t: u64) -> u64 {
    flt_init();
    if fltq_ring == 0 {
        return 0; // never: flt_init maps it
    }
    if fltq_tx == 0 {
        return 0; // never: flt_init maps it
    }
    let r = fltq_seq % FLTQ_CAP;
    span_st64(fltq_tx, FLTQ_CAP, r, t);
    if fltq_ring == 0 {
        return 0; // never: flt_init maps it
    }
    ex_copy_s(mem_sl(fltq_ring, FLTQ_RB, r * 32, 32), h32, 32);
    fltq_seq = wadd(fltq_seq, 1);
    // and to newPendingTransactions subscriptions (node/rpc_ws.tl)
    return rws_on_pending(h32, t);
}

// Called from rpc_dispatch (node/rpc.tl): 1 when m is a filter method, its
// answer's return in rpc_extra_ret.
@roots(report) @span(m, mn) fn rpc_filters(m: u64, mn: u64) -> u64 {
    if mn > 65536 {
        return 0; // no method name here is that long
    }
    if rq_eq(m, mn, rn_newFilter) == 1 { rpc_extra_ret = m_new_filter(); return 1; }
    if rq_eq(m, mn, rn_newBlockFilter) == 1 { rpc_extra_ret = m_new_block_filter(); return 1; }
    if rq_eq(m, mn, rn_newPendingFilter) == 1 { rpc_extra_ret = m_new_pending_filter(); return 1; }
    if rq_eq(m, mn, rn_filterChanges) == 1 { rpc_extra_ret = m_filter_changes(); return 1; }
    if rq_eq(m, mn, rn_filterLogs) == 1 { rpc_extra_ret = m_filter_logs(); return 1; }
    if rq_eq(m, mn, rn_uninstallFilter) == 1 { rpc_extra_ret = m_uninstall_filter(); return 1; }
    return 0;
}
