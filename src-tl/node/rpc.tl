// Ethereum JSON-RPC for the tl follower (drivers/node_follow.tl): a block
// store fed by every imported block, and the eth_* / tempo methods served
// from it and from the full state. Requests come as "J <json>" lines on the
// follower's input (answered on stdout as "rpc <json>" lines, in order with
// its blk lines) or over HTTP (node/rpc_http.tl, "H <port>" line).
//
// Store (rs_*): each imported block is one record in an mmap'd ring of
// RS_CAP bytes: a header, one RS_TX entry per tx (sender, hash, fee payer,
// receipt fields), the raw block (debug_getRawBlock bytes) and the
// receipts' log lists, most in node/rpc_logz.tl's compact form (a TIP-20
// transfer's two logs take about 45 of their 320 RLP bytes; "H <port>
// <bytes>" sets another size, before the
// RPC starts). RS_CAP is 6 GiB, about 720 devnet blocks of 16k transfers
// (8.5 MiB each: 11 minutes at 1 block/s), so a load run's blocks can be
// read back after it; the mapping is lazy, so a quiet chain touches only
// the bytes its blocks take. A validator maps it from a file (rs_fset,
// rs_fmap below), so its pages are reclaimable page cache. Blocks are
// found by number (slot number %
// RS_SLOTS) and by hash, txs by hash (open-addressed tables whose hits are
// checked against the record, so stale entries are harmless; the tx table
// has rs_txht = rs_cap / 512 cells, at least RS_TXHT, about one per
// stored transfer). The oldest records are evicted as the ring wraps
// (eth_getBlockByNumber then answers null for them); a block at or below
// the head (a reorg) drops every stored block above it.
//
// State methods (eth_getCode, eth_getStorageAt, eth_getTransactionCount,
// eth_call, eth_estimateGas) answer at the head only: the follower keeps
// one state, the head's. Any other block gets error -32000 "historical
// state unavailable" (the Rust node answers those from its archive).
// eth_getBalance answers tempo's NATIVE_BALANCE_PLACEHOLDER for any block,
// as the Rust node does.

@deterministic;

const RS_CAP = 6442450944;
const RS_MAX = 68719476736;  // rs_mem maps this many bytes (MAP_NORESERVE); rs_cap is at most it
const RS_SLOTS = 65536;
const RS_HDR = 80;           // number, ntx, rawlen, flags, hash @32, certificate offset (rel) @64 and length @72
const RS_TX = 128;           // per tx: sender 20 | hash 32 @32 | fee payer 20 @64 | status @88 | cum @96 | gas @104 | logs off @112 (rel) | logs len @120 ... first log index in rs_txlog
const RS_HT = 262144;        // block hash table
const RS_HTB = 2097152;      // its bytes (RS_HT u64 cells)
const RS_TXHT = 1048576;     // tx hash table cells at least (rs_txht)
const RS_PROBE = 16;
const RS_NONE = 18446744073709551615;
const RS_F_RCPT = 1;         // receipts recorded (executed)
const RS_F_ROOTS = 2;        // receipts, bloom and state roots matched

@mem_fill(rs_cap, 1, 0, "rs_alloc hands out ring offsets below rs_cap (a record that would pass it wraps to 0) and every read of rs_mem is at an offset it recorded: rs_mem is touched below rs_cap of its RS_MAX bytes") var rs_mem: u64;
@mem_input("rpc_ring") var rs_cap: u64;             // ring bytes (RS_CAP unless the H line names a size; at most RS_MAX)
var rs_head_off: Off;        // next write offset
var rs_num: [u64; RS_SLOTS]; // number + 1 of the record in the slot, 0 empty
var rs_off: [Off; RS_SLOTS];
var rs_len: [Len; RS_SLOTS];
var rs_fifo_s: [u64; RS_SLOTS];  // slots in write order (ring)
var rs_fifo_o: [u64; RS_SLOTS];  // their offsets when written
var rs_fifo_t: u64;          // oldest
@capacity(RS_SLOTS, evict) var rs_fifo_n: u64;
var rs_ht_key: u64;          // RS_HT u64 (first 8 bytes of the hash, | 1)
var rs_ht_num: u64;          // RS_HT u64: block number
var rs_txht: u64;            // tx hash table cells: rs_cap / 512, at least RS_TXHT
var rs_tx_key: u64;          // rs_txht u64
var rs_tx_num: u64;          // rs_txht u64: block number
var rs_tx_idx: u64;          // rs_txht u64: index in block
var rs_have: u64;            // a block is stored
var rs_head: u64;            // head (latest) block number
var rs_tmp: u64;             // 256 scratch
var rs_bloom: u64;           // 256 scratch
var rpc_on: u64;
var rpc_n_req: u64;
var rpc_n_err: u64;
var rpc_n_blocks: u64;

// The ring's backing. A validator (drivers/sx_validator.tl) names a file
// beside its journal (rs_fset: the journal's path + ".rpcring", in the
// datadir's run directory, which no state or root check reads), and
// rpc_init maps the ring's rs_cap bytes from it MAP_SHARED over the start
// of rs_mem (rs_fmap): its pages are then page cache the kernel writes back
// and may reclaim, not anonymous memory the cgroup holds until the process
// exits (at bloat75gf, 150k offered, MEM_CAP=24G the split mempool process
// held ~8.8 GB, most of it this ring). The file is made at startup,
// emptying any one a previous run left, and sized (sparse) to rs_cap;
// nothing on the block path maps or allocates. TL_RPC_RING_FILE=0, no
// path (the follower, the drivers) or a failed step keeps the ring
// anonymous, as before. node/val_glue.tl logs the size and backing
// ("node: rpc_ring <bytes> file <path>" or "... anonymous").
const RS_FPN = 4096;          // a path's bytes at most (rs_fset)
var rs_fpath: [u8; 4112];     // the file's path, 0-terminated; empty: anonymous
var rs_fback: u64;            // 1: rs_mem's first rs_cap bytes map rs_fpath's file
var rs_fsuf: [u8; 16] = ".rpcring";
var rs_k_file: [u8; 24] = "TL_RPC_RING_FILE=";

// The ring's file: the path at base (0-terminated within its n bytes, at
// most RS_FPN) and ".rpcring"; before rpc_init only.
@total @span(base, n) fn rs_fset(base: u64, n: u64) -> u64 {
    if n > RS_FPN || rpc_on == 1 {
        return 0;
    }
    let i = 0;
    while i < n && i < RS_FPN && load8(base + i) != 0 fuel 4096 {
        rs_fpath[i] = load8(base + i);
        i = i + 1;
    }
    if i == 0 || i == n {
        rs_fpath[0] = 0;
        return 0;
    }
    let j = 0;
    while j < 8 fuel 8 {
        rs_fpath[i + j] = rs_fsuf[j];
        j = j + 1;
    }
    rs_fpath[i + 8] = 0;
    return 0;
}

// rs_fpath's file, made empty (O_TRUNC: what a previous run left goes),
// then with mk 1 sized (sparse) to n bytes and mapped over [at, at + n)
// (rs_fdmap); with mk 0 only emptied when it exists. 1 when the range maps
// the file, else 0 with the range still mapped. The ring's seam.
world rpc_ring_os { disk: rs_fmap, rs_fdmap; }
@total fn rs_fmap(at: u64, n: u64, mk: u64) -> u64 {
    if mk != 1 {
        // O_RDWR | O_TRUNC | O_CLOEXEC
        let e = syscall6(2, bufaddr(rs_fpath), 524802, 0, 0, 0, 0);
        if slt(e, 0) == 0 {
            syscall6(3, e, 0, 0, 0, 0, 0);
        }
        return 0;
    }
    // O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600
    let fd = syscall6(2, bufaddr(rs_fpath), 524866, 384, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let ok = 0;
    if syscall6(77, fd, n, 0, 0, 0, 0) == 0 {
        ok = rs_fdmap(at, n, fd);
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return ok;
}

@trusted("mmap(2) MAP_SHARED | MAP_FIXED of fd, a file of at least n bytes, over [at, at + n), a range this process mapped read-write (rs_mem's first rs_cap bytes): 1 when the range maps the file; else MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE over it again and 0, so the range stays mapped") fn rs_fdmap(at: u64, n: u64, fd: u64) -> u64 {
    if syscall6(9, at, n, 3, 17, fd, 0) == at { return 1; }
    syscall6(9, at, n, 3, 16434, 18446744073709551615, 0);
    return 0;
}

// rs_txht = rs_cap / 512 cells, at least RS_TXHT.
@total fn rs_txht_cells(cap: u64) -> u64 {
    let c = cap / 512;
    if c < RS_TXHT {
        return RS_TXHT;
    }
    return c;
}

@total @once fn rpc_init() -> u64 {
    if rpc_on == 1 {
        return 0;
    }
    rpc_on = 1;
    if rs_cap == 0 {
        rs_cap = RS_CAP;
    }
    if rs_cap > RS_MAX {
        rs_cap = RS_MAX;
    }
    rs_mem = nd_mmap(RS_MAX);
    nd_pool_note(rs_mem, RS_MAX, ND_P_RS_MEM);
    if rs_fpath[0] != 0 {
        rs_fback = rs_fmap(rs_mem, rs_cap, imp_env(bufaddr(rs_k_file), 17, 1));
    }
    rs_ht_key = nd_mmap(RS_HTB);
    rs_ht_num = nd_mmap(RS_HTB);
    rs_txht = rs_txht_cells(rs_cap);
    rs_tx_key = nd_mmap(rs_txht * 8);
    rs_tx_num = nd_mmap(rs_txht * 8);
    rs_tx_idx = nd_mmap(rs_txht * 8);
    rs_tmp = nd_alloc(256);
    rs_bloom = nd_alloc(256);
    imp_kept = nd_mmap(IMP_KEPT_REC);
    imp_kept_logs = nd_mmap(IMP_KEPT_CAP);
    nd_pool_note(imp_kept_logs, IMP_KEPT_CAP, ND_P_IMP_KEPT_LOGS);
    imp_keep = 1;
    // node/rpc_logz.tl's dictionary, index and buffers
    lz_dict = nd_mmap(LZ_DB);
    lz_ix = nd_mmap(LZ_HTB);
    lz_scr = nd_mmap(LZ_SCRB);
    lz_chk = nd_mmap(LZ_SCRB);
    lz_eb = nd_mmap(LZ_SCRB);
    lz_ib = nd_mmap(LZ_SCRB);
    lz_stage = nd_mmap(IMP_KEPT_CAP);
    lz_txw = nd_mmap(LZ_TXWB);
    lz_vall = imp_env(bufaddr(lz_k_chk), 16, 0);
    rj_init();
    rpc_err_init();
    return 0;
}

// The blocks the ring keeps (bytes 0) or their bytes (bytes 1).
@total fn rs_kept(bytes: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < rs_fifo_n fuel RS_SLOTS {
        let f = (rs_fifo_t + i) % RS_SLOTS;
        let s = rs_fifo_s[f];
        if s < RS_SLOTS {
            if rs_num[s] != 0 && rs_off[s] == rs_fifo_o[f] {
                if bytes == 1 {
                    n = wadd(n, rs_len[s]);
                } else {
                    n = wadd(n, 1);
                }
            }
        }
        i = i + 1;
    }
    return n;
}

// The oldest block the ring keeps, or RS_NONE.
@total fn rs_oldest() -> u64 {
    let i = 0;
    while i < rs_fifo_n fuel RS_SLOTS {
        let f = (rs_fifo_t + i) % RS_SLOTS;
        let s = rs_fifo_s[f];
        if s < RS_SLOTS {
            let v = rs_num[s];
            if v != 0 && rs_off[s] == rs_fifo_o[f] {
                return v - 1;
            }
        }
        i = i + 1;
    }
    return RS_NONE;
}

@total fn rs_fifo_push(s: u64, o: u64) -> u64 {
    if rs_fifo_n == RS_SLOTS {
        // the oldest entry's slot was reused long since (a slot holds one
        // number): drop it
        rs_fifo_t = (rs_fifo_t + 1) % RS_SLOTS;
        rs_fifo_n = rs_fifo_n - 1;
    }
    let i = (rs_fifo_t + rs_fifo_n) % RS_SLOTS;
    rs_fifo_s[i] = s;
    rs_fifo_o[i] = o;
    rs_fifo_n = rs_fifo_n + 1;
    return 0;
}

// Decodes the raw block at p (n bytes) into fresh pool slots after the
// current ones; returns the root slot or RS_NONE. The caller restores pn
// (rs_pool_mark / rs_pool_release) once done with it.
var rs_pn_save: u64;
@total fn rs_pool_mark() -> u64 {
    rs_pn_save = pn;
    return 0;
}
@total fn rs_pool_release() -> u64 {
    pn = rs_pn_save;
    return 0;
}
@total @span(p, n) fn rs_decode(p: u64, n: u64) -> u64 {
    let root = pool_alloc(1);
    if root == POOL {
        return RS_NONE;
    }
    let ce = codec_err;
    let cf = cap_full;
    codec_err = 0;
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, root, p, n);
    let ok = e == 0 && rd_end == wadd(p, n);
    codec_err = ce;
    cap_full = cf;
    if ok == 0 {
        return RS_NONE;
    }
    return root;
}

// The decoded block's transaction hashes when its seal or verification
// kept none (node/val_rpc.tl rs_hx_has): keccak256_many over the bytes each
// transaction came as (dec_tx_raw; its EIP-2718 encoding when it has none),
// RS_HXB at a time, into rs_hx (transaction k's at rs_hxp(k)). It replaced a
// re-encode and a keccak256 per transaction (docs/REAL_STATE.md, "xe leader
// at ~105k": 0.95 us/tx of L at finalize).
const RS_HXB = 256;                 // a keccak256_many batch
const RS_HXBYTES = 2097152;         // IMP_MAX_TX * 32
var rs_hx: [u8; RS_HXBYTES];
var rs_hx_src: [u8; 2048];          // RS_HXB words each: keccak256_many's arrays
var rs_hx_len: [u8; 2048];
var rs_hx_dst: [u8; 2048];

// Transaction k's hash in rs_hx.
@span(return, 32) @pre(k < IMP_MAX_TX) fn rs_hxp(k: u64) -> u64 {
    return mem_sl(bufaddr(rs_hx), RS_HXBYTES, 32 * k, 32);
}

@pre(m <= RS_HXB) fn rs_hx_flush(m: u64) -> u64 {
    if m > 0 {
        keccak256_many(m, bufaddr(rs_hx_src), bufaddr(rs_hx_len), bufaddr(rs_hx_dst));
    }
    return 0;
}

// The EIP-2718 envelope of slot t when it holds a transaction kept as its
// bytes (FieldKind.TxL, the block's list item): the item itself for a legacy one
// (a list), else the string's payload. 1 with it in rs_env_p / rs_env_n,
// else 0 (t is decoded, or its bytes do not read as an item).
var rs_env_p: u64;
var rs_env_n: u64;
fn rs_txl_env(t: u64) -> u64 {
    if t >= POOL || pk[t] != FieldKind.TxL {
        return 0;
    }
    let n = pl[t];
    let p = pool_span(t, n);
    let lim = wadd(p, n);
    if rlp_hdr(p, lim) != 0 || rd_end != lim {
        return 0;
    }
    if rd_list == 1 {
        rs_env_p = p;
        rs_env_n = n;
        return 1;
    }
    rs_env_p = rd_off;
    rs_env_n = wsub(lim, rd_off);
    return 1;
}

// Whether the 0x76 transaction kept as its bytes in slot t carries a fee
// payer signature (S_TEMPO field T_FEE_PAYER is not the empty string 0x80,
// as dec_field's FieldKind.OptStruct reads it): 1 yes, 0 no, 2 when its bytes do
// not read as one (the caller decodes it). It walks the field headers
// only, where a decode built every field and call of every transaction.
fn rs_txl_fp(t: u64) -> u64 {
    if rs_txl_env(t) == 0 {
        return 2;
    }
    let n = pl[t];
    let p = pool_span(t, n);
    let lim = wadd(p, n);
    let o = wsub(rs_env_p, p);
    if rs_env_p < p || o >= n || mem_ld8(p, n, o) != 0x76 {
        return 2;
    }
    let f = wadd(rs_env_p, 1);
    if rlp_hdr(f, lim) != 0 || rd_list == 0 || rd_end != lim {
        return 2;
    }
    let le = rd_end;
    f = rd_off;
    let j = 0;
    while j < T_FEE_PAYER fuel 16 {
        if rlp_hdr(f, le) != 0 {
            return 2;
        }
        f = rd_end;
        j = j + 1;
    }
    let fo = wsub(f, p);
    if f < p || f >= le || fo >= n {
        return 2;
    }
    if mem_ld8(p, n, fo) == 0x80 {
        return 0;
    }
    return 1;
}

// The n transactions from pool slot base on, hashed into rs_hx.
@grant(decode) fn rs_txh(base: u64, n: u64) -> u64 {
    if n > IMP_MAX_TX {
        rt_fatal(99);                   // the caller checked it
        return 0;
    }
    let m = 0;                          // entries waiting for keccak256_many
    enc_init();
    let k = 0;
    while k < n && k < IMP_MAX_TX fuel IMP_MAX_TX {
        if m >= RS_HXB || wp >= ENC_CAP / 2 {
            // a full batch, or the encodings' buffer half full (a
            // transaction is far below ENC_CAP / 2): hash and start again
            rs_hx_flush(m);
            m = 0;
            enc_init();
        }
        let q = wadd(base, k);
        let r = dec_tx_raw(q);          // the bytes it came as, else its encoding
        if rs_txl_env(q) == 1 {
            // kept as its bytes (dec_lazy): its envelope inside them
            mem_st64(bufaddr(rs_hx_src), RS_HXB, m, rs_env_p);
            mem_st64(bufaddr(rs_hx_len), RS_HXB, m, rs_env_n);
        } else if r < POOL {
            let rn = pool_l(r);
            mem_st64(bufaddr(rs_hx_src), RS_HXB, m, pool_span(r, rn));
            mem_st64(bufaddr(rs_hx_len), RS_HXB, m, rn);
        } else {
            let o = wp;
            enc_tx_2718(q);
            if wp < o {
                rt_fatal(99);           // the writers only append
                return 0;
            }
            mem_st64(bufaddr(rs_hx_src), RS_HXB, m, wb + o);
            mem_st64(bufaddr(rs_hx_len), RS_HXB, m, wp - o);
        }
        mem_st64(bufaddr(rs_hx_dst), RS_HXB, m, rs_hxp(k));
        m = m + 1;
        k = k + 1;
    }
    rs_hx_flush(m);
    return 0;
}

// After the follower imported (or failed) a block from raw..raw+n, with its
// finalization certificate (cert, certlen; 0 when it came without one):
// store it.
@span(p, n, cert, certlen) fn rpc_after_block(p: u64, n: u64, cert: u64, certlen: u64) -> u64 {
    if rpc_on == 0 {
        return 0;
    }
    lz_pend_finish();
    rs_pool_mark();
    // its transactions kept as their bytes (node/codec.tl dec_lazy 1): the
    // header decoded, each transaction decoded below only when the store
    // needs its fields (a sender to recover, a fee payer)
    let dl = dec_lazy;
    dec_lazy = 1;
    let root = rs_decode(p, n);
    dec_lazy = dl;
    if root == RS_NONE {
        rs_pool_release();
        return 0;
    }
    let hdr = fld(root, 0);
    let num = imp_u(hdr, I_NUMBER);
    let txs = fld(root, B_TXS);
    if txs >= POOL {
        rs_pool_release();
        return 0; // never: fld gives a pool index
    }
    let ntx = pl[txs];
    if ntx > IMP_MAX_TX {
        rs_pool_release();
        return 0; // never: a decoded block holds at most IMP_MAX_TX transactions
    }
    let rc = 0;
    if imp_kept_num == wadd(num, 1) && imp_kept_n == ntx && imp_kept_over == 0 && imp_exec_reached >= 2 {
        rc = RS_F_RCPT;
        if imp_exec_reached == 3 {
            rc = RS_F_RCPT | RS_F_ROOTS;
        }
    }
    if rc == 0 {
        // no kept receipts: every sender recovered here, so every
        // transaction decoded now, before anything is stored (a block
        // that does not decode is not stored, as with a whole decode)
        let d = 0;
        while d < ntx && d < IMP_MAX_TX fuel IMP_MAX_TX {
            if dec_txl(wadd(pv[txs], d)) != 0 {
                rs_pool_release();
                return 0;
            }
            d = d + 1;
        }
    }
    let logs_n = 0;
    if rc != 0 {
        logs_n = imp_kept_used;
    }
    if logs_n > IMP_KEPT_CAP || imp_kept == 0 || imp_kept_logs == 0 {
        rs_pool_release();
        return 0; // never: the kept logs fit IMP_KEPT_CAP, rpc_init maps both
    }
    // the stored block again (a fetcher re-sending from an ancestor):
    // nothing changed, as reth sends nothing for a block already canonical
    imp_seal(root);
    let ss = num % RS_SLOTS;
    if rs_have == 1 && num <= rs_head && rs_num[ss] == wadd(num, 1) && mem_eq(rs_rec(ss) + 32, bufaddr(imp_hash), 32) == 1 && (rc == 0 || (load64(rs_rec(ss) + 24) & RS_F_RCPT) != 0) {
        rs_pool_release();
        return 0;
    }
    let lgo = RS_HDR + ntx * RS_TX + n;
    let total = lgo + logs_n + certlen;
    let o = rs_alloc(total);
    if o == RS_NONE {
        rs_pool_release();
        return 0;
    }
    // a reorg or a re-sent block: drop it and everything above it
    if rs_have == 1 && num <= rs_head {
        rws_on_reorg(num, rs_head);
        rjm_reorgs = wadd(rjm_reorgs, 1);
        let m = num;
        let c = 0;
        while m <= rs_head && c < RS_SLOTS fuel RS_SLOTS {
            let ds = m % RS_SLOTS;
            if rs_num[ds] == wadd(m, 1) {
                rs_num[ds] = 0;
                rjc_drop(ds);
            }
            m = wadd(m, 1);
            c = c + 1;
        }
    }
    let s = num % RS_SLOTS;
    if rs_mem == 0 {
        rs_pool_release();
        return 0; // never: rpc_init maps it
    }
    // the record: o..o + total of the ring (rs_alloc keeps it inside; halts otherwise)
    let rec = mem_sl(rs_mem, RS_MAX, o, total);
    store64(rec, num);
    store64(rec + 8, ntx);
    store64(rec + 16, n);
    store64(rec + 24, rc);
    imp_seal(root);
    mem_copy(rec + 32, bufaddr(imp_hash), 32);
    let raw2 = mem_sl(rec, total, RS_HDR + ntx * RS_TX, n);
    mem_copy(raw2, p, n);
    if rc != 0 && lz_stage != 0 {
        mem_copy(mem_sl(rec, total, lgo, logs_n), mem_sl(imp_kept_logs_m(), IMP_KEPT_CAP, 0, logs_n), logs_n);
    }
    store64(rec + 64, lgo + logs_n);
    store64(rec + 72, certlen);
    if certlen > 0 {
        mem_copy(mem_sl(rec, total, lgo + logs_n, certlen), cert, certlen);
    }
    // the block decoded once: its slots point into p, which the caller
    // keeps for the call, and nothing below keeps a span past it. The
    // transactions' hashes: those its seal or verification kept (rs_hx_has:
    // node/val_rpc.tl, the pool's for this digest), else hashed here once
    let kept = rs_hx_has(rec + 32, ntx);
    if kept == 0 {
        rs_txh(pv[txs], ntx);
    }
    let k = 0;
    while k < ntx && k < IMP_MAX_TX fuel IMP_MAX_TX {
        let t = wadd(pv[txs], k);
        if t >= POOL {
            break; // never: the block's tx slots
        }
        let e = mem_sl(rec, total, RS_HDR + k * RS_TX, RS_TX);
        let i = 0;
        while i < 16 fuel 16 {                  // RS_TX / 8 words
            store64(e + i * 8, 0);
            i = i + 1;
        }
        if kept == 1 {
            rs_hx_at(k, e + 32);
        } else {
            mem_copy(e + 32, rs_hxp(k), 32);
        }
        if rc != 0 && imp_kept != 0 {
            // the follower recovered the senders while executing
            let kr = mem_sl(imp_kept, IMP_MAX_TX * 32, k * 32, 32);
            mem_copy(e, imp_senders + k * 32, 20);
            store64(e + 88, load64(kr));
            store64(e + 96, load64(kr + 8));
            store64(e + 104, load64(kr + 16));
            store64(e + 112, wadd(lgo, load64(kr + 24)));
            let le = logs_n;
            if k + 1 < ntx {
                le = load64(mem_sl(imp_kept, IMP_MAX_TX * 32, (k + 1) * 32, 32) + 24);
            }
            store64(e + 120, wsub(le, load64(kr + 24)));
        } else {
            recover_sender(t, e);
        }
        mem_copy(e + 64, e, 20);
        // a 0x76 transaction's fee payer: kept as its bytes, it is decoded
        // only when its fee payer field is not empty (rs_txl_fp)
        let ty = po[t];
        let fpv = 1;
        if pk[t] == FieldKind.TxL {
            ty = pv[t];
            if TxType(ty) == TxType.Tempo {
                fpv = rs_txl_fp(t);
                if fpv != 0 && dec_txl(t) != 0 {
                    fpv = 0;            // never: it executed in this block
                }
            }
        }
        if fpv != 0 && TxType(ty) == TxType.Tempo {
            let fp = fld(pv[t], T_FEE_PAYER);
            if fp < POOL && pp[fp] == 1 {
                if rs_tmp != 0 && tx_fee_payer_hash(t, e, rs_tmp) == 0 {
                    if rs_tmp != 0 && sh_r != 0 && sh_s != 0 {
                        secp256k1_recover(rs_tmp, sh_recid, sh_r, sh_s, e + 64);
                    }
                }
            }
        }
        rs_tx_put(e + 32, num, k);
        k = k + 1;
    }
    rs_pool_release();
    rjc_drop(s);
    rs_num[s] = wadd(num, 1);
    rs_off[s] = o;
    rs_len[s] = total;
    rs_fifo_push(s, o);
    rs_ht_put(rec + 32, num);
    rs_head = num;
    rs_have = 1;
    rpc_n_blocks = wadd(rpc_n_blocks, 1);
    rpool_on_block();
    rws_on_block(s);
    // its lists encoded later (node/rpc_logz.tl lz_pend_step)
    if rc != 0 && logs_n > 0 {
        lz_pend_set(s, num);
    }
    return 0;
}

// ---- errors -----------------------------------------------------------------
var rpc_ecode: u64;          // magnitude
var rpc_eneg: u64;           // 1: the code is negative
var rpc_emsg: u64;           // arena 4096
var rpc_emsg_n: u64;
var rpc_edata: u64;          // arena 65536 (bytes, written as hex)
var rpc_edata_n: u64;
var rpc_edata_on: u64;
var rpc_edata_str: u64;      // 1: the data is a string, 2: raw JSON, else bytes
var rpc_req_base: u64;       // the request body's first byte (rpc_call.tl's serde error columns)
const RPC_EDATA_CAP = 16777216;

@total fn rpc_err_init() -> u64 {
    if rpc_emsg == 0 {
        rpc_emsg = nd_alloc(4096);
        rpc_edata = nd_mmap(RPC_EDATA_CAP);
    }
    return 0;
}

// The error message and data buffers (rpc_err_init maps both before any
// request; halts on 0).
@halts("unreviewed") @span(return, 4096) fn rpc_emsg_mem() -> u64 {
    if rpc_emsg == 0 {
        rt_fatal(99);
    }
    return mem_sl(rpc_emsg, 4096, 0, 4096);
}

@halts("unreviewed") @span(return, RPC_EDATA_CAP) fn rpc_edata_mem() -> u64 {
    if rpc_edata == 0 {
        rt_fatal(99);
    }
    return mem_sl(rpc_edata, RPC_EDATA_CAP, 0, RPC_EDATA_CAP);
}

// Whether the error message is "Invalid params" (0 before any error).
@total fn rpc_emsg_is_inv() -> u64 {
    let en = rpc_emsg_n;
    if rpc_emsg == 0 || en > 4096 {
        return 0;
    }
    return rq_eq(mem_sl(rpc_emsg, 4096, 0, en), en, rm_inv);
}

@total @span(a, n) fn rpc_fail_buf(neg: u64, code: u64, a: u64, n: u64) -> u64 {
    rpc_eneg = neg;
    rpc_ecode = code;
    let m = n;
    if m > 4096 {
        m = 4096;
    }
    mem_copy(rpc_emsg, a, m);
    rpc_emsg_n = m;
    return 1;
}

// lit: a NUL-terminated message in a cap-byte array (callers pass the
// array's size).
@total @span(lit, cap) fn rpc_fail(neg: u64, code: u64, lit: u64, cap: u64) -> u64 {
    let n = 0;
    while n < cap && n < 4096 && load8(lit + n) != 0 fuel 4096 {
        n = n + 1;
    }
    if n > cap {
        return 1;
    }
    return rpc_fail_buf(neg, code, lit, n);
}

// Error data as raw JSON (rpc_call.tl: a serde error's detail).
@total fn rpc_set_data_json(a: u64, n: u64) -> u64 {
    rpc_set_data(a, n);
    rpc_edata_str = 2;
    return 0;
}

@total fn rpc_set_data(a: u64, n: u64) -> u64 {
    if n > RPC_EDATA_CAP {
        n = RPC_EDATA_CAP;
    }
    mem_copy(rpc_edata, a, n);
    rpc_edata_n = n;
    rpc_edata_on = 1;
    rpc_edata_str = 0;
    return 0;
}

var rm_inv: [u8; 16] = "Invalid params";
var rm_nometh: [u8; 24] = "Method not found";
var rm_invreq: [u8; 24] = "Invalid request";
var rm_parse: [u8; 16] = "Parse error";
var rm_hist: [u8; 32] = "historical state unavailable";
var rm_nostate: [u8; 32] = "state unavailable";
var rm_unknown_block: [u8; 24] = "unknown block";
var rm_toobig: [u8; 24] = "Response is too big";       // jsonrpsee's (-32008), whatever the cap
var rm_toobig_d: [u8; 40] = "Exceeded max limit of 167772160";

@total fn rpc_inv() -> u64 {
    return rpc_fail(1, 32602, rm_inv, 16);
}

// ---- keys -------------------------------------------------------------------
var rk_jsonrpc: [u8; 8] = "jsonrpc";
var rk_v20: [u8; 4] = "2.0";
var rk_id: [u8; 4] = "id";
var rk_result: [u8; 8] = "result";
var rk_error: [u8; 8] = "error";
var rk_code: [u8; 8] = "code";
var rk_message: [u8; 8] = "message";
var rk_data: [u8; 8] = "data";
var rk_method: [u8; 8] = "method";
var rk_params: [u8; 8] = "params";
var rk_hash: [u8; 8] = "hash";
var rk_parentHash: [u8; 16] = "parentHash";
var rk_sha3Uncles: [u8; 16] = "sha3Uncles";
var rk_miner: [u8; 8] = "miner";
var rk_stateRoot: [u8; 16] = "stateRoot";
var rk_transactionsRoot: [u8; 24] = "transactionsRoot";
var rk_receiptsRoot: [u8; 16] = "receiptsRoot";
var rk_logsBloom: [u8; 16] = "logsBloom";
var rk_difficulty: [u8; 16] = "difficulty";
var rk_number: [u8; 8] = "number";
var rk_gasLimit: [u8; 16] = "gasLimit";
var rk_gasUsed: [u8; 8] = "gasUsed";
var rk_timestamp: [u8; 16] = "timestamp";
var rk_extraData: [u8; 16] = "extraData";
var rk_mixHash: [u8; 8] = "mixHash";
var rk_nonce: [u8; 8] = "nonce";
var rk_baseFeePerGas: [u8; 16] = "baseFeePerGas";
var rk_withdrawalsRoot: [u8; 16] = "withdrawalsRoot";
var rk_blobGasUsed: [u8; 16] = "blobGasUsed";
var rk_excessBlobGas: [u8; 16] = "excessBlobGas";
var rk_parentBeaconBlockRoot: [u8; 24] = "parentBeaconBlockRoot";
var rk_requestsHash: [u8; 16] = "requestsHash";
var rk_blockAccessListHash: [u8; 24] = "blockAccessListHash";
var rk_mainBlockGeneralGasLimit: [u8; 32] = "mainBlockGeneralGasLimit";
var rk_sharedGasLimit: [u8; 16] = "sharedGasLimit";
var rk_timestampMillisPart: [u8; 24] = "timestampMillisPart";
var rk_consensusContext: [u8; 24] = "consensusContext";
var rk_epoch: [u8; 8] = "epoch";
var rk_view: [u8; 8] = "view";
var rk_parentView: [u8; 16] = "parentView";
var rk_proposer: [u8; 16] = "proposer";
var rk_size: [u8; 8] = "size";
var rk_timestampMillis: [u8; 16] = "timestampMillis";
var rk_uncles: [u8; 8] = "uncles";
var rk_transactions: [u8; 16] = "transactions";
var rk_withdrawals: [u8; 16] = "withdrawals";
var rk_index: [u8; 8] = "index";
var rk_validatorIndex: [u8; 16] = "validatorIndex";
var rk_address: [u8; 8] = "address";
var rk_amount: [u8; 8] = "amount";
var rk_type: [u8; 8] = "type";
var rk_status: [u8; 8] = "status";
var rk_cumulativeGasUsed: [u8; 24] = "cumulativeGasUsed";
var rk_logs: [u8; 8] = "logs";
var rk_transactionHash: [u8; 16] = "transactionHash";
var rk_transactionIndex: [u8; 24] = "transactionIndex";
var rk_blockHash: [u8; 16] = "blockHash";
var rk_blockNumber: [u8; 16] = "blockNumber";
var rk_blockTimestamp: [u8; 16] = "blockTimestamp";
var rk_effectiveGasPrice: [u8; 24] = "effectiveGasPrice";
var rk_from: [u8; 8] = "from";
var rk_to: [u8; 4] = "to";
var rk_contractAddress: [u8; 16] = "contractAddress";
var rk_feeToken: [u8; 16] = "feeToken";
var rk_feePayer: [u8; 16] = "feePayer";
var rk_topics: [u8; 8] = "topics";
var rk_logIndex: [u8; 16] = "logIndex";
var rk_removed: [u8; 8] = "removed";
var rk_fromBlock: [u8; 16] = "fromBlock";
var rk_header: [u8; 8] = "header";
var rk_body: [u8; 8] = "body";
var rk_ommers: [u8; 8] = "ommers";
var rk_block: [u8; 8] = "block";
var rk_digest: [u8; 8] = "digest";
var rk_certificate: [u8; 16] = "certificate";
var rk_height: [u8; 8] = "height";
var rk_finalized: [u8; 16] = "finalized";
var rk_notarized: [u8; 16] = "notarized";
var rk_toBlock: [u8; 8] = "toBlock";

// ---- method names -----------------------------------------------------------
var rn_chainId: [u8; 16] = "eth_chainId";
var rn_blockNumber: [u8; 16] = "eth_blockNumber";
var rn_getBlockByNumber: [u8; 24] = "eth_getBlockByNumber";
var rn_getBlockByHash: [u8; 24] = "eth_getBlockByHash";
var rn_txCountByNumber: [u8; 40] = "eth_getBlockTransactionCountByNumber";
var rn_txCountByHash: [u8; 40] = "eth_getBlockTransactionCountByHash";
var rn_getTxByHash: [u8; 32] = "eth_getTransactionByHash";
var rn_getTxByNumIdx: [u8; 48] = "eth_getTransactionByBlockNumberAndIndex";
var rn_getTxByHashIdx: [u8; 48] = "eth_getTransactionByBlockHashAndIndex";
var rn_getReceipt: [u8; 32] = "eth_getTransactionReceipt";
var rn_getBlockReceipts: [u8; 24] = "eth_getBlockReceipts";
var rn_getLogs: [u8; 16] = "eth_getLogs";
var rn_getBalance: [u8; 16] = "eth_getBalance";
var rn_getCode: [u8; 16] = "eth_getCode";
var rn_getStorageAt: [u8; 24] = "eth_getStorageAt";
var rn_getTxCount: [u8; 32] = "eth_getTransactionCount";
var rn_call: [u8; 16] = "eth_call";
var rn_estimateGas: [u8; 16] = "eth_estimateGas";
var rn_netVersion: [u8; 16] = "net_version";
var rn_syncing: [u8; 16] = "eth_syncing";
var rn_sha3: [u8; 16] = "web3_sha3";
var rn_unclesByNumber: [u8; 40] = "eth_getUncleCountByBlockNumber";
var rn_unclesByHash: [u8; 40] = "eth_getUncleCountByBlockHash";
var rn_rawBlock: [u8; 24] = "debug_getRawBlock";
var rn_rawHeader: [u8; 24] = "debug_getRawHeader";
var rn_rawTx: [u8; 32] = "debug_getRawTransaction";
var rn_rawReceipts: [u8; 24] = "debug_getRawReceipts";

var rt_latest: [u8; 8] = "latest";
var rt_finalized: [u8; 16] = "finalized";
var rt_safe: [u8; 8] = "safe";
var rt_pending: [u8; 8] = "pending";
var rt_earliest: [u8; 16] = "earliest";
var rt_requireCanonical: [u8; 24] = "requireCanonical";

// ---- JSON of blocks, receipts, logs ----------------------------------------
var rpc_root: u64;          // pool slot of the decoded block being written

// Decodes slot s's block (rs_pool_mark first); 1 on success, 0 on RS_NONE
// or a block that does not decode.
@total fn rpc_open(s: u64) -> u64 {
    if s == RS_NONE {
        return 0;
    }
    rpc_rs = s;
    let n = load64(rs_rec(s) + 16);
    rpc_root = rs_decode(rs_raw(s, n), n);
    return rpc_root != RS_NONE;
}


@total fn rpc_ts() -> Timestamp {
    return imp_u(fld(rpc_root, 0), I_TIMESTAMP);
}

@total fn rpc_basefee() -> u64 {
    let hdr = fld(rpc_root, 0);
    if imp_has(hdr, I_BASE_FEE) == 1 {
        return imp_u(hdr, I_BASE_FEE);
    }
    return 0;
}

// "to" of tx slot t into out20: 1 when it has one, 0 for a create.
@halts("unreviewed") fn rpc_tx_to(t: u64, out20: u64) -> u64 {
    if t >= POOL {
        rt_fatal(99);                   // never: t is a pool index (rpc_tx_slot)
        return 0;
    }
    let ty = TxType(po[t]);
    let s = pv[t];
    let f = 99;
    if ty == TxType.Legacy { f = 3; }
    if ty == TxType.Eip2930 { f = 4; }
    if ty == TxType.Eip1559 || ty == TxType.Eip7702 { f = 5; }
    if ty == TxType.Eip7702 {
        let ta = fld(s, 5);
        if ta >= POOL {
            rt_fatal(99);               // never: fld gives a pool index
            return 0;
        }
        mem_copy(out20, po[ta], 20);
        return 1;
    }
    if ty == TxType.Tempo {
        let calls = fld(s, 4);
        if calls >= POOL {
            rt_fatal(99);
            return 0;
        }
        if pl[calls] == 0 {
            return 0;
        }
        f = fld(pv[calls], 0);
        if f >= POOL {
            rt_fatal(99);
            return 0;
        }
        if pp[f] == 0 {
            return 0;
        }
        mem_copy(out20, po[f], 20);
        return 1;
    }
    let tf = fld(s, f);
    if tf >= POOL {
        rt_fatal(99);
        return 0;
    }
    if pp[tf] == 0 {
        return 0;
    }
    mem_copy(out20, po[tf], 20);
    return 1;
}

// The n bytes at address a inside the open block's record (rpc_open's
// rpc_rs), where every log rpc_logs_of walks lies; halts outside it.
@halts("unreviewed") @span(return, n) fn rpc_lg_at(a: u64, n: u64) -> u64 {
    // or in rs_logs' decoded copy (node/rpc_logz.tl)
    if lz_scr != 0 && a >= lz_scr {
        let zo = a - lz_scr;
        if zo <= LZ_SCRB && n <= LZ_SCRB - zo {
            return mem_sl(lz_scr, LZ_SCRB, zo, n);
        }
    }
    let s = rpc_rs;
    if s < RS_SLOTS {
        let l = rs_len[s];
        let b = rs_at(s, 0, l);
        if a >= b {
            let o = a - b;
            if o <= l && n <= l - o {
                return mem_sl(b, l, o, n);
            }
        }
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rs_halt), 128, 0, n);
}

// One log (RLP [address, [topics], data] at p..lim) as JSON.
@halts("unreviewed") fn rpc_log_json(p: u64, lim: u64, k: u64, li: u64) -> u64 {
    rlp_list(p, lim);
    let le = rd_end;
    rlp_fixed(rd_off, le, 20);
    let a = rd_off;
    let te0 = rd_end;
    rlp_list(te0, le);
    let t = rd_off;
    let te = rd_end;
    rj_obj();
    rj_key(rk_address); rj_hex(rpc_lg_at(a, 20), 20);
    rj_key(rk_topics);
    rj_arr();
    let j = 0;
    while t < te && j < 1048576 fuel 1048576 {
        rlp_fixed(t, te, 32);
        rj_hex(rpc_lg_at(rd_off, 32), 32);
        t = rd_end;
        j = j + 1;
    }
    rj_end_arr();
    rlp_str(te, le);
    let dn = rd_len;
    if dn > 268435456 {
        rt_fatal(99);                   // never: a log's data is far smaller
        return 0;
    }
    rj_key(rk_data); rj_hex(rpc_lg_at(rd_off, dn), dn);
    rj_key(rk_blockHash); rj_hex(rpc_hdr() + 32, 32);
    rj_key(rk_blockNumber); rj_qty(load64(rpc_hdr()));
    rj_key(rk_blockTimestamp); rj_qty(rpc_ts());
    rj_key(rk_transactionHash); rj_hex(rpc_txe(k) + 32, 32);
    rj_key(rk_transactionIndex); rj_qty(k);
    rj_key(rk_logIndex); rj_qty(li);
    rj_key(rk_removed); rj_bool(rpc_log_removed);
    rj_end_obj();
    return 0;
}
var rpc_log_removed: u64;    // 1 while node/rpc_ws.tl sends a reorg's dropped logs

// Logs of tx k: the list span (rpc_lg, rpc_lg_end); its log count.
var rpc_lg: u64;
var rpc_lg_end: u64;
@total fn rpc_logs_of(k: u64) -> u64 {
    let e = rpc_txe(k);
    // the record's list, or its decoded copy (halts past the record's end)
    let n = rs_logs_len(rpc_rs, e);
    let b = rs_logs_at(rpc_rs, e, n);
    rpc_lg = b;
    rpc_lg_end = b;
    if n == 0 {
        return 0;
    }
    if rlp_list(b, wadd(b, n)) != 0 {
        return 0;
    }
    rpc_lg = rd_off;
    rpc_lg_end = rd_end;
    let q = rd_off;
    let c = 0;
    while q < rpc_lg_end && c < 1048576 fuel 1048576 {
        if rlp_list(q, rpc_lg_end) != 0 {
            return c;
        }
        q = rd_end;
        c = c + 1;
    }
    return c;
}

// Tx k's log count (no decode).
@total fn rpc_nlogs(k: u64) -> u64 {
    return rs_lcount(rpc_rs, rpc_txe(k));
}

// The block-wide index of tx k's first log.
@total fn rpc_first_log(k: u64) -> u64 {
    let c = 0;
    let i = 0;
    // k is a tx index, so i < IMP_MAX_TX never stops it
    while i < k && i < IMP_MAX_TX fuel IMP_MAX_TX {
        c = wadd(c, rpc_nlogs(i));
        i = i + 1;
    }
    return c;
}

var rpc_to20b: [u8; 32];
@halts("unreviewed") fn rpc_receipt_json(k: u64, first_log: u64) -> u64 {
    if rs_bloom == 0 || rs_tmp == 0 {
        rt_fatal(99);                   // never: rpc_init maps both
        return 0;
    }
    let e = rpc_txe(k);
    let t = rpc_tx_slot(k);
    if t >= POOL {
        rt_fatal(99);                   // never: rpc_tx_slot gives a pool index
        return 0;
    }
    let bf = rpc_basefee();
    let ep = rpc_eff_price(t, bf);
    let gas = load64(e + 104);
    rj_obj();
    rj_key(rk_type); rj_qty(po[t]);
    rj_key(rk_status); rj_qty(load64(e + 88));
    rj_key(rk_cumulativeGasUsed); rj_qty(load64(e + 96));
    let nl = rpc_logs_of(k);
    rj_key(rk_logs);
    rj_arr();
    let q = rpc_lg;
    let qe = rpc_lg_end;
    let last = 0;
    let i = 0;
    while i < nl fuel 1048576 {
        rlp_list(q, qe);
        let next = rd_end;
        last = q;
        rpc_log_json(q, qe, k, wadd(first_log, i));
        q = next;
        i = i + 1;
    }
    rj_end_arr();
    // the receipt's own bloom
    if rs_bloom == 0 {
        rt_fatal(99);
        return 0;
    }
    i = 0;
    while i < 256 fuel 256 {
        store8(rs_bloom + i, 0);
        i = i + 1;
    }
    let ln = rs_logs_len(rpc_rs, e);
    let lp = rs_logs_at(rpc_rs, e, ln);
    if ln > 0 {
        imp_logs_bloom(rs_bloom, lp, ln);
    }
    rj_key(rk_logsBloom);
    if rs_bloom == 0 {
        rt_fatal(99);
        return 0;
    }
    rj_hex(rs_bloom, 256);
    rj_key(rk_transactionHash); rj_hex(e + 32, 32);
    rj_key(rk_transactionIndex); rj_qty(k);
    rj_key(rk_blockHash); rj_hex(rpc_hdr() + 32, 32);
    rj_key(rk_blockNumber); rj_qty(load64(rpc_hdr()));
    rj_key(rk_gasUsed); rj_qty(gas);
    rj_key(rk_effectiveGasPrice); rj_qty(ep);
    rj_key(rk_from); rj_hex(e, 20);
    rj_key(rk_to);
    let has_to = rpc_tx_to(t, bufaddr(rpc_to20b));
    if has_to == 1 {
        rj_hex(bufaddr(rpc_to20b), 20);
    } else {
        rj_null();
    }
    rj_key(rk_contractAddress);
    if has_to == 0 {
        enc_init();
        let ls = enc_list_begin();
        enc_str(e, 20);
        let nf = fld(pv[t], rpc_f_nonce(TxType(po[t])));
        if nf >= POOL {
            rt_fatal(99);               // never: fld gives a pool index
            return 0;
        }
        enc_u64(pv[nf]);
        enc_list_end(ls);
        keccak256(wb, wp, rs_tmp);
        if rs_tmp == 0 {
            rt_fatal(99);
            return 0;
        }
        rj_hex(mem_sl(rs_tmp, 256, 12, 20), 20);
    } else {
        rj_null();
    }
    if ep != 0 && gas != 0 && nl > 0 {
        rlp_list(last, qe);
        rlp_fixed(rd_off, rd_end, 20);
        rj_key(rk_feeToken); rj_hex(rpc_lg_at(rd_off, 20), 20);
    }
    rj_key(rk_feePayer); rj_hex(e + 64, 20);
    rj_end_obj();
    return 0;
}
// ---- methods ----------------------------------------------------------------
// Each writes one result value and returns 0, or sets the error and
// returns 1. rq_param(i, n) (node/rpc_leaf.tl): the params' elements.

@total fn m_block_by(by_hash: u64) -> u64 {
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
    if rjc_block(s, rpc_bool_param(1)) == 1 {
        return 0;
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    rpc_block_json(rpc_bool_param(1));
    rs_pool_release();
    return 0;
}

@total fn m_count_by(by_hash: u64) -> u64 {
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
    return rj_qty(load64(rs_rec(s) + 8));
}

@total fn m_uncles_by(by_hash: u64) -> u64 {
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
    let om = fld(rpc_root, B_OMMERS);
    if om >= POOL {
        rs_pool_release();
        return rj_null(); // never: fld gives a pool index
    }
    rj_qty(pl[om]);
    rs_pool_release();
    return 0;
}

// Writes the tx object of tx k of slot s.
@total fn rpc_tx_at(s: u64, k: u64) -> u64 {
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    if k >= load64(rpc_hdr() + 8) {
        rs_pool_release();
        return rj_null();
    }
    rpc_tx_obj(k);
    rs_pool_release();
    return 0;
}

fn m_tx_by_hash() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    let n0 = rpc_pl[0];
    if rq_hex(rq_param(0, n0), n0, rs_tmp, 32) != 32 {
        return rpc_inv();
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    let s = rs_tx_by_hash(mem_sl(rs_tmp, 256, 0, 32));
    if s == RS_NONE {
        if rpool_tx_by_hash(rs_tmp) == 1 {
            return 0;
        }
        return rj_null();
    }
    return rpc_tx_at(s, rs_found_idx);
}

@total fn m_tx_by_idx(by_hash: u64) -> u64 {
    if rpc_np < 2 {
        return rpc_inv();
    }
    let s = rpc_sel0(by_hash);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    let n1 = rpc_pl[1];
    let k = rq_qty(rq_param(1, n1), n1);
    if rq_bad == 1 {
        return rpc_inv();
    }
    if s == RS_NONE {
        return rj_null();
    }
    return rpc_tx_at(s, k);
}

@total fn m_receipt() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    let n0 = rpc_pl[0];
    if rq_hex(rq_param(0, n0), n0, rs_tmp, 32) != 32 {
        return rpc_inv();
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    let s = rs_tx_by_hash(mem_sl(rs_tmp, 256, 0, 32));
    if s == RS_NONE {
        return rj_null();
    }
    if (load64(rs_rec(s) + 24) & RS_F_RCPT) == 0 {
        return rj_null();
    }
    let k = rs_found_idx;
    if rjc_receipt(s, k) == 1 {
        return 0;
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    rpc_receipt_json(k, rpc_first_log(k));
    rs_pool_release();
    return 0;
}

@total fn m_block_receipts() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let s = 0;
    let n0 = rpc_pl[0];
    if n0 == 68 && load8(rq_param(0, n0) + 1) == '0' {
        // a bare block hash
        s = rpc_sel_hashv(rq_param(0, n0), n0);
    } else {
        s = rpc_sel_tag(rq_param(0, n0), n0);
    }
    if rpc_bad == 1 {
        return rpc_inv();
    }
    if s == RS_NONE {
        return rj_null();
    }
    if (load64(rs_rec(s) + 24) & RS_F_RCPT) == 0 {
        return rj_null();
    }
    if rjc_receipts(s) == 1 {
        return 0;
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    rj_arr();
    let ntx = load64(rpc_hdr() + 8);
    let li = 0;
    let k = 0;
    while k < ntx && k < IMP_MAX_TX fuel IMP_MAX_TX {
        rpc_receipt_json(k, li);
        li = wadd(li, rpc_nlogs(k));
        k = k + 1;
    }
    rj_end_arr();
    rs_pool_release();
    return 0;
}

// eth_getLogs filter: addresses and topic sets.
const RPC_FA = 64;
const RPC_FAB = 1280;        // RPC_FA * 20
const RPC_FTB = 2048;        // 4 * 16 * 32
var rpc_fa: u64;             // RPC_FA x 20
var rpc_fa_n: u64;
var rpc_ft: u64;             // 4 x 16 x 32
var rpc_ft_n: [u64; 4];      // 0: any
var rpc_ft_k: u64;           // topic positions given
var rpc_f_ok: u64;           // 1 once rpc_filter has read a filter (rpc_fa / rpc_ft are mapped at startup)

// Element i of the last rq_elems over a[0..n]: its first m bytes (they
// lie in a; halts otherwise).
@total @span(a, n, return, m) fn rpc_fel(a: u64, n: u64, i: u64, m: u64) -> u64 {
    if i >= 64 {
        return mem_sl(a, n, n + 1, m); // never: halts (rq_elems keeps 64)
    }
    let e = rq_eo[i];
    if e < a {
        return mem_sl(a, n, n + 1, m); // never: halts (elements lie in a)
    }
    return mem_sl(a, n, e - a, m);
}

// Reads a topics filter entry (null, a hash, or a list of hashes, the JSON
// value a[0..n]) into position j; 1 when malformed.
@total @span(a, n) fn rpc_topic_pos(j: u64, a: u64, n: u64) -> u64 {
    if j >= 4 || n > 268435456 {
        return 1; // never: 4 positions, a request body
    }
    if rpc_ft == 0 {
        return 1; // never: rpc_filter maps it
    }
    rpc_ft_n[j] = 0;
    if n == 4 && load8(a) == 'n' {
        return 0;
    }
    if n > 0 && load8(a) == '[' {
        let c = rq_elems(a, n);
        if c == 4294967295 || c > 16 {
            return 1;
        }
        return rpc_topic_list(j, c, a, n);
    }
    if rpc_ft == 0 {
        return 1; // never: as above (the guard is again here: calls may store rpc_ft as far as check0 knows)
    }
    if rq_hex(a, n, mem_sl(rpc_ft, RPC_FTB, j * 512, 32), 32) != 32 {
        return 1;
    }
    rpc_ft_n[j] = 1;
    return 0;
}

// The c <= 16 hashes of the list a[0..n] rq_elems just read into position j.
@total @span(a, n) fn rpc_topic_list(j: u64, c: u64, a: u64, n: u64) -> u64 {
    if j >= 4 || c > 16 {
        return 1; // never: rpc_topic_pos checked them
    }
    if rpc_ft == 0 {
        return 1; // never: rpc_filter maps it
    }
    let i = 0;
    let m = 0;
    while i < c fuel 16 {
        let en = rq_en[i];
        if en > n || en > 268435456 {
            return 1; // never: elements lie in a
        }
        let e = rpc_fel(a, n, i, en);
        if en == 4 && load8(e) == 'n' {
            // a null inside the list matches anything
            rpc_ft_n[j] = 0;
            return 0;
        }
        if rpc_ft == 0 {
            return 1; // never: as above
        }
        if rq_hex(e, en, mem_sl(rpc_ft, RPC_FTB, j * 512 + m * 32, 32), 32) != 32 {
            return 1;
        }
        m = m + 1;
        i = i + 1;
    }
    rpc_ft_n[j] = m;
    return 0;
}

// The c <= RPC_FA addresses of the list a[0..n] rq_elems just read, into
// rpc_fa; 1 when one is malformed.
@total @span(a, n) fn rpc_addr_list(c: u64, a: u64, n: u64) -> u64 {
    if c > RPC_FA {
        return 1; // never: rpc_filter checked it
    }
    let i = 0;
    while i < c fuel RPC_FA {
        let en = rq_en[i];
        if en > n {
            return 1; // never: elements lie in a
        }
        let e = rpc_fel(a, n, i, en);
        if rpc_fa == 0 {
            return 1; // never: rpc_filter maps it
        }
        if rq_hex(e, en, mem_sl(rpc_fa, RPC_FAB, i * 20, 20), 20) != 20 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// rpc_fa and rpc_ft, at startup (node/val_glue.tl nd_warm) or on first use.
@once @total fn rpc_fbuf() -> u64 {
    if rpc_fa == 0 {
        rpc_fa = nd_alloc(RPC_FAB);
        rpc_ft = nd_alloc(RPC_FTB);
    }
    return 0;
}

// Reads the filter object o[0..n] (eth_getLogs, a log filter or a logs
// subscription) into rpc_fa / rpc_ft; 1 when malformed.
var rpc_tp_o: [u64; 4];      // topic position j: its offset in the topics value
var rpc_tp_n: [u64; 4];
@total @span(o, n) fn rpc_filter(o: u64, n: u64) -> u64 {
    rpc_fbuf();
    rpc_f_ok = 1;
    rpc_fa_n = 0;
    rpc_ft_k = 0;
    if rpc_fa == 0 {
        return 1; // never: rpc_fbuf maps it
    }
    if rpc_ft == 0 {
        return 1; // never: rpc_fbuf maps it
    }
    if rq_get(o, n, rk_address) == 1 {
        let ao = rq_voff;
        let an = rq_vn;
        if ao > n || an > n - ao || an > 268435456 {
            return 1; // never: rq_get's value lies in o
        }
        let a = mem_sl(o, n, ao, an);
        if an > 0 && load8(a) == '[' {
            let c = rq_elems(a, an);
            if c == 4294967295 || c > RPC_FA {
                return 1;
            }
            if rpc_addr_list(c, a, an) != 0 {
                return 1;
            }
            rpc_fa_n = c;
        } else if an == 4 && load8(a) == 'n' {
            rpc_fa_n = 0;
        } else {
            if rpc_fa == 0 {
                return 1; // never: as above
            }
            if rq_hex(a, an, mem_sl(rpc_fa, RPC_FAB, 0, 20), 20) != 20 {
                return 1;
            }
            rpc_fa_n = 1;
        }
    }
    if rq_get(o, n, rk_topics) == 1 {
        let bo = rq_voff;
        let a2n = rq_vn;
        if bo > n || a2n > n - bo || a2n > 268435456 {
            return 1; // never: rq_get's value lies in o
        }
        let a2 = mem_sl(o, n, bo, a2n);
        if a2n == 4 && load8(a2) == 'n' {
            return 0;
        }
        let c2 = rq_elems(a2, a2n);
        if c2 == 4294967295 || c2 > 4 {
            return 1;
        }
        let j = 0;
        while j < c2 fuel 4 {
            let e = rq_eo[j];
            let en = rq_en[j];
            if e < a2 {
                return 1; // never: elements lie in a2
            }
            let eo = e - a2;
            if eo > a2n || en > a2n - eo {
                return 1; // never: elements lie in a2
            }
            rpc_tp_o[j] = eo;
            rpc_tp_n[j] = en;
            j = j + 1;
        }
        j = 0;
        while j < c2 fuel 4 {
            let to = rpc_tp_o[j];
            let tn = rpc_tp_n[j];
            if to > a2n || tn > a2n - to {
                return 1; // never: checked as they were stored
            }
            if rpc_topic_pos(j, mem_sl(a2, a2n, to, tn), tn) != 0 {
                return 1;
            }
            j = j + 1;
        }
        rpc_ft_k = c2;
    }
    return 0;
}

// Whether the log at p..lim passes the filter.
@total fn rpc_log_match(p: u64, lim: u64) -> u64 {
    rlp_list(p, lim);
    let le = rd_end;
    rlp_fixed(rd_off, le, 20);
    let a = rd_off;
    let te0 = rd_end;
    if rpc_fa_n > 0 {
        if rpc_fa == 0 {
            return 0;                   // never: rpc_filter maps it first
        }
        let hit = 0;
        let i = 0;
        while i < rpc_fa_n && i < RPC_FA fuel RPC_FA {
            if mem_eq(rpc_fa + i * 20, rpc_lg_at(a, 20), 20) == 1 {
                hit = 1;
                break;
            }
            i = i + 1;
        }
        if hit == 0 {
            return 0;
        }
    }
    rlp_list(te0, le);
    let t = rd_off;
    let te = rd_end;
    let j = 0;
    while j < rpc_ft_k && j < 4 fuel 4 {
        if rpc_ft_n[j] > 0 {
            if t >= te || rpc_ft == 0 {
                return 0;               // rpc_ft: never 0, rpc_filter maps it first
            }
            rlp_fixed(t, te, 32);
            let tv = rpc_lg_at(rd_off, 32);
            let hit2 = 0;
            let m = 0;
            while m < rpc_ft_n[j] && m < 16 fuel 16 {
                if mem_eq(rpc_ft + (j * 16 + m) * 32, tv, 32) == 1 {
                    hit2 = 1;
                    break;
                }
                m = m + 1;
            }
            if hit2 == 0 {
                return 0;
            }
        }
        if t < te {
            rlp_fixed(t, te, 32);
            t = rd_end;
        }
        j = j + 1;
    }
    return 1;
}

// The logs of slot s that pass the filter.
@total fn rpc_logs_block(s: u64) -> u64 {
    if (load64(rs_rec(s) + 24) & RS_F_RCPT) == 0 {
        return 0;
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return 0;
    }
    let ntx = load64(rpc_hdr() + 8);
    if ntx > IMP_MAX_TX {
        rs_pool_release();
        return 0; // never: a block holds at most IMP_MAX_TX transactions
    }
    let li = 0;
    let k = 0;
    while k < ntx fuel IMP_MAX_TX {
        let nl = rpc_logs_of(k);
        let q = rpc_lg;
        let qe = rpc_lg_end;
        let i = 0;
        while i < nl fuel 1048576 {
            rlp_list(q, qe);
            let next = rd_end;
            if rpc_log_match(q, qe) == 1 {
                rpc_log_json(q, qe, k, wadd(li, i)); // a log index: far below 2^64
            }
            q = next;
            i = i + 1;
        }
        li = wadd(li, nl);
        k = k + 1;
    }
    rs_pool_release();
    return 0;
}

var rm_badrange: [u8; 32] = "invalid block range params";
const RPC_MAX_RANGE = 100000;
fn m_logs() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    let o = rq_param(0, n0);
    if n0 == 0 || load8(o) != '{' {
        return rpc_inv();
    }
    if rpc_filter(o, n0) != 0 {
        return rpc_inv();
    }
    rjc_logs_begin();
    if rq_get(o, n0, rk_blockHash) == 1 {
        let ho = rq_voff;
        let hn = rq_vn;
        if ho > n0 || hn > n0 - ho {
            return rpc_inv(); // never: rq_get's value lies in o
        }
        let s = rpc_sel_hashv(mem_sl(o, n0, ho, hn), hn);
        if rpc_bad == 1 {
            return rpc_inv();
        }
        if s == RS_NONE {
            return rpc_fail(1, 32000, rm_unknown_block, 24);
        }
        rj_arr();
        if rjc_logs(s) == 0 {
            rpc_logs_block(s);
        }
        rj_end_arr();
        return 0;
    }
    if rs_have == 0 {
        rj_arr();
        rj_end_arr();
        return 0;
    }
    let from = rs_head;
    let to = rs_head;
    if rq_get(o, n0, rk_fromBlock) == 1 {
        let fo = rq_voff;
        let fln = rq_vn;
        if fo > n0 || fln > n0 - fo {
            return rpc_inv(); // never: rq_get's value lies in o
        }
        rpc_sel_tag(mem_sl(o, n0, fo, fln), fln);
        if rpc_bad == 1 {
            return rpc_inv();
        }
        from = rpc_sel_num;
    }
    if rq_get(o, n0, rk_toBlock) == 1 {
        let tof = rq_voff;
        let tn = rq_vn;
        if tof > n0 || tn > n0 - tof {
            return rpc_inv(); // never: rq_get's value lies in o
        }
        rpc_sel_tag(mem_sl(o, n0, tof, tn), tn);
        if rpc_bad == 1 {
            return rpc_inv();
        }
        to = rpc_sel_num;
    }
    if from > to {
        return rpc_fail(1, 32602, rm_badrange, 32);
    }
    if to > rs_head {
        to = rs_head;
    }
    if from > rs_head {
        rj_arr();
        rj_end_arr();
        return 0;
    }
    if wsub(to, from) > RPC_MAX_RANGE {
        return rpc_fail(1, 32602, rm_badrange, 32);
    }
    rj_arr();
    let b = from;
    let c = 0;
    while b <= to && c <= RPC_MAX_RANGE fuel 100001 {
        let s = rs_slot(b);
        if s != RS_NONE {
            if rjc_logs(s) == 0 {
                rpc_logs_block(s);
            }
        }
        b = wadd(b, 1);
        c = c + 1;
    }
    rj_end_arr();
    return 0;
}

// tempo's NATIVE_BALANCE_PLACEHOLDER (4242...42, 76 digits) as a word.
var rpc_native_dec: [u8; 80] = "4242424242424242424242424242424242424242424242424242424242424242424242424242";
var rpc_nat_w: [u8; 32];
var rpc_nat_ok: u64;
@total fn rpc_native_word() -> u64 {
    if rpc_nat_ok == 1 {
        return 0;
    }
    let i = 0;
    while i < 32 fuel 32 {
        rpc_nat_w[i] = 0;
        i = i + 1;
    }
    let k = 0;
    while k < 80 fuel 80 {
        let ch = rpc_native_dec[k];
        if ch < '0' {
            break;
        }
        let carry = ch - '0';
        let t = 0;
        while t < 32 fuel 32 {
            let j = 31 - t;
            if carry > 255 {
                return 0; // never: a carry is at most 9
            }
            let v = rpc_nat_w[j] * 10 + carry;
            rpc_nat_w[j] = v & 255;
            carry = v >> 8;
            t = t + 1;
        }
        k = k + 1;
    }
    rpc_nat_ok = 1;
    return 0;
}

@total fn m_balance() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    let n0 = rpc_pl[0];
    if rq_hex(rq_param(0, n0), n0, rs_tmp, 20) != 20 {
        return rpc_inv();
    }
    if rpc_np >= 2 {
        let n1 = rpc_pl[1];
        rpc_sel_tag(rq_param(1, n1), n1);
        if rpc_bad == 1 {
            return rpc_inv();
        }
    }
    rpc_native_word();
    return rj_qty_be(rpc_nat_w, 32);
}

// The state block argument (param i, default latest) must be the head.
fn rpc_head_state(i: u64) -> u64 {
    if rs_have == 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    if i < rpc_np && i < 64 {
        let ni = rpc_pl[i];
        let s = rpc_sel_id(rq_param(i, ni), ni);
        if rpc_bad == 1 {
            return rpc_inv();
        }
        if s == RS_NONE && (rpc_sel_hash == 1 || rpc_sel_num > rs_head) {
            return rh_nf();
        }
        if rpc_sel_num != rs_head {
            return rh_goto(s, rpc_sel_num);
        }
    }
    return 0;
}

// reth's -32001 "block not found: <number>" / "block not found: hash <hash>"
// for the block rpc_sel_id did not find.
fn rh_nf() -> u64 {
    pf_buf_init();
    let m = pf_cat(0, rm_pf_nf, 24);
    if rpc_sel_hash == 1 {
        m = pf_cat(m, rm_pf_hash, 8);
        if rs_tmp != 0 {
            m = pf_cat_hex(m, mem_sl(rs_tmp, 256, 0, 32), 32);
        }
    } else {
        m = pf_cat_qty(m, rpc_sel_num);
    }
    return pf_fail(1, 32001, m);
}

// Historical state. A state read or call at an older block within
// PF_WINDOW of the head (eth_getBalance, eth_getCode, eth_getStorageAt,
// eth_getTransactionCount, eth_call, eth_estimateGas, eth_createAccessList,
// trace_call, trace_callMany, debug_traceCall) runs on the state positioned
// at that block, as eth_getProof does (node/rpc_proof.tl's seam: pf_goto
// writes the history ring's before values back and checks the header's
// root; the witness build answers unavailable), with that block's env in
// imp_env (so the call's simulated block is the one after it, with its
// number, timestamp, base fee and fork). rpc_one goes back to the head after
// each request (rh_home). Anything the history does not reach answers
// "historical state unavailable", as before.
var rh_on: u64;
var rh_env: [u8; 256];          // the head's env, put back by rh_home
var rh_hf: u64;
var rpc_n_hist: u64;            // requests answered at an older block (stats)

// Positions the state at block b (slot s): 0 done, else 1 with the error set.
fn rh_goto(s: u64, b: u64) -> u64 {
    if b == rs_head {
        return 0;
    }
    if rh_on == 1 || s == RS_NONE || b > rs_head || rs_head - b > PF_WINDOW {
        return rpc_fail(1, 32000, rm_hist, 32);
    }
    let save = pn;
    if rpc_open(s) == 0 {
        pn = save;
        return rpc_fail(1, 32000, rm_hist, 32);
    }
    let hdr = fld(rpc_root, 0);
    let sr = fld(imp_inner(hdr), 3);
    if sr >= POOL || pl[sr] != 32 || pf_ready() != 0 || pf_goto(b, pool_span(sr, 32)) != 0 {
        pn = save;
        return rpc_fail(1, 32000, rm_hist, 32);
    }
    mem_copy(bufaddr(rh_env), imp_env, BE_SIZE);
    rh_hf = if_state_hf;
    imp_block_env(hdr);
    pn = save;
    rh_on = 1;
    rpc_n_hist = wadd(rpc_n_hist, 1);
    return 0;
}

fn rh_home() -> u64 {
    if rh_on == 1 {
        mem_copy(imp_env, bufaddr(rh_env), BE_SIZE);
        if_state_hf = rh_hf;
        rh_on = 0;
    }
    return pf_home();
}

var rpc_a20: [u8; 32];
var rpc_w1: [u8; 32];
var rpc_w2: [u8; 32];
@total fn rpc_addr0() -> u64 {
    if rpc_np < 1 {
        return 1;
    }
    let n0 = rpc_pl[0];
    if rq_hex(rq_param(0, n0), n0, bufaddr(rpc_a20), 20) != 20 {
        return 1;
    }
    return 0;
}

fn m_code() -> u64 {
    if rpc_addr0() != 0 {
        return rpc_inv();
    }
    if rpc_head_state(1) != 0 {
        return 1;
    }
    if rpc_acct_known(bufaddr(rpc_a20)) == 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    if state_account(bufaddr(rpc_a20), bufaddr(rpc_w1), bufaddr(rpc_w2)) != IfRes.Ok {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    if state_code(bufaddr(rpc_w2)) != IfRes.Ok {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    // the code (state_code's if_code_len bytes at if_code) through the
    // error data buffer, which no answer uses
    let cl = if_code_len;
    if cl > RPC_EDATA_CAP {
        return rpc_fail(1, 32000, rm_nostate, 32); // never: code is far smaller
    }
    let cb = rpc_edata_mem();
    mem_copy(cb, if_code, cl);
    return rj_hex(mem_sl(cb, RPC_EDATA_CAP, 0, cl), cl);
}

fn m_storage() -> u64 {
    if rpc_addr0() != 0 || rpc_np < 2 {
        return rpc_inv();
    }
    let n1 = rpc_pl[1];
    if rq_word(rq_param(1, n1), n1, bufaddr(rpc_w1)) != 0 {
        return rpc_inv();
    }
    if rpc_head_state(2) != 0 {
        return 1;
    }
    if rpc_slot_known(bufaddr(rpc_a20), bufaddr(rpc_w1)) == 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    if state_sload(bufaddr(rpc_a20), bufaddr(rpc_w1), bufaddr(rpc_w2)) != IfRes.Ok {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    return rj_hex(bufaddr(rpc_w2), 32);
}

fn m_tx_count() -> u64 {
    if rpc_addr0() != 0 {
        return rpc_inv();
    }
    if rpc_head_state(1) != 0 {
        return 1;
    }
    if rpc_acct_known(bufaddr(rpc_a20)) == 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    if state_account(bufaddr(rpc_a20), bufaddr(rpc_w1), bufaddr(rpc_w2)) != IfRes.Ok {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    let n1 = rpc_pl[1];
    if rpc_np >= 2 && rq_is_str(rq_param(1, n1), n1, rt_pending) == 1 {
        return rj_qty(rpool_pending_nonce(bufaddr(rpc_a20), if_nonce));
    }
    return rj_qty(if_nonce);
}

fn m_call(est: u64) -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    let o = rq_param(0, n0);
    if n0 == 0 || load8(o) != '{' {
        return rpc_inv();
    }
    // state and block overrides (node/rpc_override.tl)
    if rpc_np > 2 {
        let n2 = rpc_pl[2];
        if ro_parse_state(rq_param(2, n2), n2, rq_param(2, n2)) != 0 {
            return 1;
        }
    }
    if rpc_np > 3 {
        let n3 = rpc_pl[3];
        if ro_parse_block(rq_param(3, n3), n3, rq_param(3, n3)) != 0 {
            return 1;
        }
    }
    if rpc_head_state(1) != 0 {
        return 1;
    }
    if est == 1 {
        return rpc_eth_estimate(o, n0);
    }
    return rpc_eth_call(o, n0);
}

@total fn m_sha3() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    let n0 = rpc_pl[0];
    let d = rpc_edata_mem();
    let n = rq_hex(rq_param(0, n0), n0, d, 65536);
    if n == 4294967295 {
        return rpc_inv();
    }
    keccak256(d, n, rs_tmp);
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    return rj_hex(rs_tmp, 32);
}

var rpc_dec: [u8; 24];
@total fn m_net_version() -> u64 {
    let v = imp_chain;
    let k = 0;
    if v == 0 {
        rpc_dec[0] = '0';
        k = 1;
    }
    while v > 0 && k < 24 fuel 24 {
        rpc_dec[k] = '0' + v % 10;
        v = v / 10;
        k = k + 1;
    }
    let i = 0;
    while i < k / 2 && i < 12 fuel 12 {
        let j = wsub(wsub(k, 1), i);
        if j < 24 {
            let c = rpc_dec[i];
            rpc_dec[i] = rpc_dec[j];
            rpc_dec[j] = c;
        }
        i = i + 1;
    }
    return rj_str(bufaddr(rpc_dec), k);
}

@total fn m_raw_block(header_only: u64) -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    let s = rpc_sel_tag(rq_param(0, n0), n0);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    if s == RS_NONE {
        if rpc_sel_pend == 1 {
            return rpc_fail(1, 32001, rm_blocknf, 16);
        }
        return rj_null();
    }
    let rec = rs_rec(s);
    if header_only == 0 {
        let rn = load64(rec + 16);
        if rn > 268435456 {
            return rj_null(); // never: a stored block is far smaller
        }
        return rj_hex(rs_raw(s, rn), rn);
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    enc_init();
    enc_field(DEC_DEP, fld(rpc_root, 0));
    let n = wp;
    if n > ENC_CAP {
        rs_pool_release();
        return rj_null(); // never: enc keeps wp <= ENC_CAP
    }
    rj_hex(enc_at(0, n), n);
    rs_pool_release();
    return 0;
}

@grant(decode) fn m_raw_tx() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    let n0 = rpc_pl[0];
    if rq_hex(rq_param(0, n0), n0, rs_tmp, 32) != 32 {
        return rpc_inv();
    }
    if rs_tmp == 0 {
        return rpc_inv(); // never: rpc_init maps it
    }
    let s = rs_tx_by_hash(mem_sl(rs_tmp, 256, 0, 32));
    if s == RS_NONE {
        return rj_null();
    }
    let k = rs_found_idx;
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    enc_init();
    enc_tx_2718(rpc_tx_slot(k));
    let n = wp;
    if n > ENC_CAP {
        rs_pool_release();
        return rj_null(); // never: enc keeps wp <= ENC_CAP
    }
    rj_hex(enc_at(0, n), n);
    rs_pool_release();
    return 0;
}

// ---- tempo_forkSchedule -------------------------------------------------------
// crates/node/src/rpc/fork_schedule.rs: every scheduled Tempo fork (node
// ordinal 1 = T0 .. 19 = T15, import.tl imp_hf_ts) with its activation
// time, whether the head's timestamp reached it, and, once active, its
// EIP-2124 fork id: CRC32 of the genesis hash then each distinct activation
// time after genesis up to it, as big-endian u64s. The genesis hash is
// block 0's when the store holds it, else presto's or moderato's.
var rf_names: [u8; 80] = "T0 T1 T1A T1B T1C T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12 T13 T14 T15 ";
var rn_forkSchedule: [u8; 24] = "tempo_forkSchedule";
var rk_schedule: [u8; 16] = "schedule";
var rk_name: [u8; 8] = "name";
var rk_activationTime: [u8; 16] = "activationTime";
var rk_active: [u8; 8] = "active";
var rk_forkId: [u8; 8] = "forkId";
var rm_nogenesis: [u8; 32] = "genesis hash unknown";
var rf_gh: [u8; 32];
var rf_b8: [u8; 8];
var rf_crc: u64;

@total @span(a, n) @pre(n <= 64) fn rf_crc_bytes(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        rf_crc = rf_crc ^ load8(a + i);
        let k = 0;
        while k < 8 fuel 8 {
            if (rf_crc & 1) == 1 {
                rf_crc = (rf_crc >> 1) ^ 0xedb88320;
            } else {
                rf_crc = rf_crc >> 1;
            }
            k = k + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Fork id after the activations up to ts (genesis timestamp 0).
@total fn rf_fork_id(ts: Timestamp) -> u64 {
    rf_crc = 0xffffffff;
    rf_crc_bytes(bufaddr(rf_gh), 32);
    let last = 0;
    let done = 0;
    // distinct activation times in increasing order
    let nd = 0;
    while nd < 32 && done == 0 fuel 32 {
        nd = nd + 1;
        let next = HF_NEVER;
        let f = 1;
        while f < HF_N fuel HF_N {
            let t = imp_hf_ts[f];
            if t != HF_NEVER && t > last && t <= ts && t < next {
                next = t;
            }
            f = f + 1;
        }
        if next == HF_NEVER {
            done = 1;
        } else {
            let i = 0;
            while i < 8 fuel 8 {
                rf_b8[i] = (next >> (56 - 8 * i)) & 255;
                i = i + 1;
            }
            rf_crc_bytes(bufaddr(rf_b8), 8);
            last = next;
        }
    }
    return rf_crc ^ 0xffffffff;
}

// The word w of rf_names (from 0) as a string value.
@total fn rf_name(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && k < 80 && i < 79 fuel 80 {
        let u = 0;
        while u < 8 && i < 79 && rf_names[i] != ' ' fuel 8 {
            i = i + 1;
            u = u + 1;
        }
        i = i + 1;
        k = k + 1;
    }
    let j = i;
    let u2 = 0;
    while u2 < 8 && j < 79 && rf_names[j] != ' ' fuel 8 {
        j = j + 1;
        u2 = u2 + 1;
    }
    if i > j || j > 80 {
        return rj_null(); // never: the names are words of rf_names
    }
    let len = j - i;
    return rj_str(mem_sl(bufaddr(rf_names), 80, i, len), len);
}

@total fn m_fork_schedule() -> u64 {
    let s0 = rs_slot(0);
    if s0 != RS_NONE {
        mem_copy(bufaddr(rf_gh), rs_rec(s0) + 32, 32);
    } else if imp_chain == 4217 || imp_chain == 42431 {
        let i = 0;
        while i < 32 fuel 32 {
            let b = hex_val(imp_gh_presto[2 * i]) * 16 + hex_val(imp_gh_presto[2 * i + 1]);
            if imp_chain == 42431 {
                b = hex_val(imp_gh_moderato[2 * i]) * 16 + hex_val(imp_gh_moderato[2 * i + 1]);
            }
            rf_gh[i] = b & 255; // valid hex constants: b < 256
            i = i + 1;
        }
    } else {
        return rpc_fail(1, 32000, rm_nogenesis, 32);
    }
    if rs_have == 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    rs_pool_mark();
    if rpc_open(rs_slot(rs_head)) == 0 {
        rs_pool_release();
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    let hts = rpc_ts();
    rs_pool_release();
    rj_obj();
    rj_key(rk_schedule);
    rj_arr();
    let act = 0;
    let f = 1;
    while f < HF_N fuel HF_N {
        let t = imp_hf_ts[f];
        if t != HF_NEVER {
            rj_obj();
            rj_key(rk_name); rf_name(f - 1);
            rj_key(rk_activationTime); rj_num(t);
            rj_key(rk_active); rj_bool(t <= hts);
            if t <= hts {
                act = f;
                let id = rf_fork_id(t);
                let i = 0;
                while i < 4 fuel 4 {
                    rf_b8[i] = (id >> (24 - 8 * i)) & 255;
                    i = i + 1;
                }
                rj_key(rk_forkId); rj_hex(bufaddr(rf_b8), 4);
            }
            rj_end_obj();
        }
        f = f + 1;
    }
    rj_end_arr();
    rj_key(rk_active);
    if act == 0 {
        rj_null();
    } else {
        rf_name(act - 1);
    }
    rj_end_obj();
    return 0;
}

// ---- consensus_getFinalization / consensus_getLatest --------------------------
// crates/node/src/rpc/consensus: a block's finalization certificate (the
// follower's Z line for it) with the epoch and view its proposal names
// (commonware varints at its start, then the parent view and the digest),
// the digest, the certificate as bare hex and the block (rpc_block_json
// form 2). "latest" is the highest stored block with a certificate; a block
// finalized only through a descendant has none, as on the Rust node (error
// 503, data "certificate").
var rn_getFinalization: [u8; 32] = "consensus_getFinalization";
var rn_getLatest: [u8; 24] = "consensus_getLatest";
var rm_nocert: [u8; 96] = "the consensus subservice was not available, but the request can be retried later";
var rm_certw: [u8; 16] = "certificate";
var rf_p: u64;

// The varint at offset rf_p of the cl bytes at c (rf_p moves past it).
@total @span(c, cl) fn rf_varint(c: u64, cl: u64) -> u64 {
    let v = 0;
    let sh = 0;
    let q = rf_p;
    let t = 0;
    while q < cl && t < 10 fuel 10 {
        let b = load8(c + q);
        q = q + 1;
        rf_p = q;
        if sh < 57 {
            v = v | ((b & 127) << sh);
        } else {
            v = v | ((b & 1) << 63);
        }
        if (b & 128) == 0 {
            return v;
        }
        sh = sh + 7;
        if sh > 63 {
            return v;
        }
        t = t + 1;
    }
    return v;
}

@total fn rpc_no_cert() -> u64 {
    rpc_fail(0, 503, rm_nocert, 96);
    let n = 0;
    while n < 16 && rm_certw[n] != 0 fuel 16 {
        n = n + 1;
    }
    rpc_set_data(bufaddr(rm_certw), n);
    rpc_edata_str = 1;
    return 1;
}

// The certified block object of slot s (it has a certificate).
@total fn rpc_certified(s: u64) -> u64 {
    let rec = rs_rec(s);
    let co = load64(rec + 64);
    let cl = load64(rec + 72);
    let c = rs_at(s, co, cl);
    rf_p = 0;
    let ep = rf_varint(c, cl);
    let vw = rf_varint(c, cl);
    rf_varint(c, cl);
    rj_obj();
    rj_key(rk_epoch); rj_num(ep);
    rj_key(rk_view); rj_num(vw);
    rj_key(rk_digest);
    let dp = rf_p;
    if dp <= cl && cl - dp >= 32 {
        rj_hex(mem_sl(c, cl, dp, 32), 32);
    } else {
        rj_hex(rec + 32, 32);
    }
    rj_key(rk_certificate);
    rj_pre();
    rj_b('"');
    let i = 0;
    while i < cl && i < 1048576 fuel 1048576 {
        rj_nib(load8(c + i) >> 4);
        rj_nib(load8(c + i) & 15);
        i = i + 1;
    }
    rj_b('"');
    rj_key(rk_block);
    rs_pool_mark();
    if rpc_open(s) == 1 {
        rpc_block_json(2);
    } else {
        rj_null();
    }
    rs_pool_release();
    rj_end_obj();
    return 0;
}

// The highest stored block with a certificate (within RS_SLOTS of the head).
@total fn rpc_latest_cert() -> u64 {
    if rs_have == 0 {
        return RS_NONE;
    }
    let b = rs_head;
    let k = 0;
    while k < RS_SLOTS fuel RS_SLOTS {
        let s = rs_slot(b);
        if s != RS_NONE && load64(rs_rec(s) + 72) > 0 {
            return s;
        }
        if b == 0 {
            return RS_NONE;
        }
        b = b - 1;
        k = k + 1;
    }
    return RS_NONE;
}

@total fn m_get_finalization() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let n = rpc_pl[0];
    let a = rq_param(0, n);
    let s = RS_NONE;
    if rq_is_str(a, n, rt_latest) == 1 {
        s = rpc_latest_cert();
    } else if n > 0 && load8(a) == '{' && rq_get(a, n, rk_height) == 1 {
        let vo = rq_voff;
        let vn = rq_vn;
        if vo > n || vn > n - vo {
            return rpc_inv(); // never: rq_get's value lies in a
        }
        let d = mem_sl(a, n, vo, vn);
        let v = 0;
        let i = 0;
        while i < vn && i < 24 fuel 24 {
            let ch = load8(d + i);
            if ch < '0' || ch > '9' || v > 1844674407370955160 {
                return rpc_inv();
            }
            v = v * 10 + (ch - '0');
            i = i + 1;
        }
        s = rs_slot(v);
    } else {
        return rpc_inv();
    }
    if s == RS_NONE || load64(rs_rec(s) + 72) == 0 {
        return rpc_no_cert();
    }
    return rpc_certified(s);
}

@total fn m_get_latest() -> u64 {
    let s = rpc_latest_cert();
    rj_obj();
    rj_key(rk_finalized);
    if s == RS_NONE {
        rj_null();
    } else {
        rpc_certified(s);
    }
    rj_key(rk_notarized); rj_null();
    rj_end_obj();
    return 0;
}

// Tempo's own methods (rpc_extra: 1 when it handled m, rpc_extra_ret its
// status).
var rpc_extra_ret: u64;
@roots(report) @span(m, mn) @pre(mn <= 65536) fn rpc_extra(m: u64, mn: u64) -> u64 {
    if rq_eq(m, mn, rn_forkSchedule) == 1 {
        rpc_extra_ret = m_fork_schedule();
        return 1;
    }
    if rq_eq(m, mn, rn_getFinalization) == 1 {
        rpc_extra_ret = m_get_finalization();
        return 1;
    }
    if rq_eq(m, mn, rn_getLatest) == 1 {
        rpc_extra_ret = m_get_latest();
        return 1;
    }
    // a validator's own methods (node/val_rpc.tl; node/rpc_sink_none.tl's
    // answers none)
    if mn <= 65536 && pl_sink_more(m, mn) == 1 {
        return 1;
    }
    return rpc_more(m, mn);
}

// ---- dispatch -----------------------------------------------------------------
@roots(report) @span(m, mn) fn rpc_dispatch(m: u64, mn: u64) -> u64 {
    if mn > 65536 {
        return rpc_fail(1, 32601, rm_nometh, 24); // no method name is this long
    }
    // a validator's front worker (node/rpc_pool.tl rfr_dispatch)
    if rfr_ph != 0 { return rfr_dispatch(m, mn); }
    if rq_eq(m, mn, rn_chainId) == 1 { return rj_qty(imp_chain); }
    if rq_eq(m, mn, rn_blockNumber) == 1 {
        if rs_have == 0 { return rj_qty(0); }
        return rj_qty(rs_head);
    }
    if rq_eq(m, mn, rn_getBlockByNumber) == 1 { return m_block_by(0); }
    if rq_eq(m, mn, rn_getBlockByHash) == 1 { return m_block_by(1); }
    if rq_eq(m, mn, rn_txCountByNumber) == 1 { return m_count_by(0); }
    if rq_eq(m, mn, rn_txCountByHash) == 1 { return m_count_by(1); }
    if rq_eq(m, mn, rn_unclesByNumber) == 1 { return m_uncles_by(0); }
    if rq_eq(m, mn, rn_unclesByHash) == 1 { return m_uncles_by(1); }
    if rq_eq(m, mn, rn_getTxByHash) == 1 { return m_tx_by_hash(); }
    if rq_eq(m, mn, rn_getTxByNumIdx) == 1 { return m_tx_by_idx(0); }
    if rq_eq(m, mn, rn_getTxByHashIdx) == 1 { return m_tx_by_idx(1); }
    if rq_eq(m, mn, rn_getReceipt) == 1 { return m_receipt(); }
    if rq_eq(m, mn, rn_getBlockReceipts) == 1 { return m_block_receipts(); }
    if rq_eq(m, mn, rn_getLogs) == 1 { return m_logs(); }
    if rq_eq(m, mn, rn_getBalance) == 1 { return m_balance(); }
    if rq_eq(m, mn, rn_getCode) == 1 { return m_code(); }
    if rq_eq(m, mn, rn_getStorageAt) == 1 { return m_storage(); }
    if rq_eq(m, mn, rn_getTxCount) == 1 { return m_tx_count(); }
    if rq_eq(m, mn, rn_call) == 1 { return m_call(0); }
    if rq_eq(m, mn, rn_estimateGas) == 1 { return m_call(1); }
    if rq_eq(m, mn, rn_getProof) == 1 { return m_get_proof(); }
    if rq_eq(m, mn, rn_createAccessList) == 1 { return m_create_access_list(); }
    if rq_eq(m, mn, rn_netVersion) == 1 { return m_net_version(); }
    if rq_eq(m, mn, rn_syncing) == 1 { return rj_bool(0); }
    if rq_eq(m, mn, rn_sha3) == 1 { return m_sha3(); }
    if rq_eq(m, mn, rn_rawBlock) == 1 { return m_raw_block(0); }
    if rq_eq(m, mn, rn_rawHeader) == 1 { return m_raw_block(1); }
    if rq_eq(m, mn, rn_rawTx) == 1 { return m_raw_tx(); }
    if rpc_filters(m, mn) == 1 { return rpc_extra_ret; }
    if rpc_pool(m, mn) == 1 { return rpc_extra_ret; }
    if rpc_ws_methods(m, mn) == 1 { return rpc_extra_ret; }
    if rpc_gas_dispatch(m, mn) == 1 { return rpc_gas_ret; }
    if rpc_extra(m, mn) == 1 { return rpc_extra_ret; }
    if rpc_trace_dispatch(m, mn) == 1 { return rpc_extra_ret; }   // node/rpc_trace.tl
    return rpc_fail(1, 32601, rm_nometh, 24);
}

// One request object at a..ae, appended to the response.
var rpc_null_id: [u8; 8] = "null";
@span(a, n) @pre(n <= 268435456) fn rpc_one(a: u64, n: u64) -> u64 {
    rpc_n_req = wadd(rpc_n_req, 1);
    let pi = rq_ws_i(a, n, 0);
    let ok = 0;
    if pi < n && load8(a + pi) == '{' {
        ok = 1;
    }
    rj_obj();
    rj_key(rk_jsonrpc); rj_strz(rk_v20);
    rj_key(rk_id);
    let idw = 0;
    if ok == 1 && rq_get(a, n, rk_id) == 1 {
        let io = rq_voff;
        let il = rq_vn;
        if io <= n && il <= n - io && il <= 67108864 {
            rj_json(mem_sl(a, n, io, il), il);
            idw = 1;
        }
    }
    if idw == 0 {
        rj_json(bufaddr(rpc_null_id), 4);
    }
    let mark = rj_n;
    rpc_eneg = 0;
    rpc_ecode = 0;
    rpc_edata_on = 0;
    let r = 1;
    let mo = 0;
    let mv = 0;
    if ok == 1 && rq_get(a, n, rk_method) == 1 {
        mo = rq_voff;
        mv = rq_vn;
    }
    if ok == 0 || mv < 2 || mo > n || mv > n - mo {
        rpc_fail(1, 32600, rm_invreq, 24);
    } else if mo >= n || load8(a + mo) != '"' {
        rpc_fail(1, 32600, rm_invreq, 24);
    } else {
        let mn = mv - 2;
        let m = mem_sl(a, n, mo + 1, mn);
        rpc_np = 0;
        let pok = 1;
        let po0 = 0;
        let pn0 = 0;
        if rq_get(a, n, rk_params) == 1 {
            po0 = rq_voff;
            pn0 = rq_vn;
            if po0 > n || pn0 > n - po0 || pn0 == 0 {
                pok = 0; // never: rq_get's value lies in a
                po0 = 0;
                pn0 = 0;
            }
        }
        let pn = pn0;
        let pp = mem_sl(a, n, po0, pn);
        if pn > 0 {
            if load8(pp) == '[' {
                pok = rpc_params(pp, pn);
            } else if pn != 4 || load8(pp) != 'n' {
                pok = 0;
            }
        }
        if pok == 0 {
            rpc_inv();
        } else {
            rj_key(rk_result);
            ro_reset();
            // node/rpc_memo.tl: a kept answer, else dispatch and keep it
            if rjm_try(m, mn, pp, pn) == 1 {
                r = 0;
            } else {
                let p0 = rj_n;
                r = rpc_dispatch(m, mn);
                if r == 0 {
                    rjm_put(p0);
                }
            }
            rjm_kc = 0;
            rh_home();
        }
    }
    if rj_full == 1 {
        rj_full = 0;
        r = 1;
        rpc_fail(1, 32008, rm_toobig, 24);
        rpc_set_data(bufaddr(rm_toobig_d), 31);
        rpc_edata_str = 1;
    }
    if r != 0 {
        rpc_n_err = wadd(rpc_n_err, 1);
        rj_n = mark;
        rj_need = 1;
        rj_afterkey = 0;
        rj_key(rk_error);
        rj_obj();
        rj_key(rk_code);
        if rpc_eneg == 1 {
            rj_pre();
            rj_b('-');
            rj_afterkey = 1;
        }
        rj_num(rpc_ecode);
        let en = rpc_emsg_n;
        if en > 4096 {
            en = 4096; // never: rpc_fail_buf keeps 4096 at most
        }
        let em = en;
        rj_key(rk_message); rj_str(mem_sl(rpc_emsg_mem(), 4096, 0, em), em);
        if rpc_edata_on == 1 {
            let dn = rpc_edata_n;
            if dn > RPC_EDATA_CAP {
                dn = RPC_EDATA_CAP; // never: rpc_set_data keeps RPC_EDATA_CAP at most
            }
            let dl = dn;
            let dd = mem_sl(rpc_edata_mem(), RPC_EDATA_CAP, 0, dl);
            rj_key(rk_data);
            if rpc_edata_str == 1 {
                rj_str(dd, dl);
            } else if rpc_edata_str == 2 {
                rj_json(dd, dl);
            } else {
                rj_hex(dd, dl);
            }
        }
        rj_end_obj();
    }
    rj_end_obj();
    return 0;
}

// A request body a..a+n (one object or a batch) into rj/rj_n.
@span(a, n) fn rpc_handle(a: u64, n: u64) -> u64 {
    rj_init();
    rpc_req_base = 0;
    if n > 268435456 {
        // never: a request body is far smaller (rh_serve's RH_BUF)
        rpc_one(a, 0);
        return 0;
    }
    let pi = rq_ws_i(a, n, 0);
    if pi < n && load8(a + pi) == '[' {
        let c = rq_elems(a + pi, n - pi);
        if c == 4294967295 || c == 0 {
            rpc_one(a + pi, 0);
            return 0;
        }
        // a batch's raw transactions go to the sender recovery workers
        // first (node/rpc_pool.tl rpool_prefetch)
        rpool_prefetch(a + pi, n - pi);
        // rq_elems' arrays are reused by every request: walk the batch by
        // skipping value by value instead
        rj_arr();
        let q = rq_ws_i(a, n, pi + 1);
        let i = 0;
        while i < c && i < 1048576 fuel 1048576 {
            let ve = rq_skip_i(a, n, q);
            if ve < q || ve > n || q > n {
                break; // never: rq_elems read every element
            }
            let vn = ve - q;
            rpc_one(mem_sl(a, n, q, vn), vn);
            q = rq_ws_i(a, n, ve);
            if q < n && load8(a + q) == ',' {
                q = rq_ws_i(a, n, q + 1);
            }
            i = i + 1;
        }
        rj_end_arr();
        return 0;
    }
    rpc_one(a, n);
    return 0;
}

// A "J <json>" line (ip after the tag): answered as "rpc <json>" on stdout.
fn rpc_line() -> u64 {
    rpc_init();
    skip_sp();
    let s = ip;
    let e = s;
    while e < in_len && e < IN_CAP && inb[e] != '\n' fuel IN_CAP {
        e = e + 1;
    }
    ip = e;
    if s > e {
        return 0; // never: ip only moves forward
    }
    let len = e - s;
    rpc_handle(mem_sl(bufaddr(inb), IN_CAP, s, len), len);
    put('r'); put('p'); put('c'); put(' ');
    let m = rj_mem();
    let i = 0;
    while i < rj_n && i < RJ_CAP fuel RJ_CAP {
        put(load8(m + i));
        i = i + 1;
    }
    put('\n');
    flush();
    return 0;
}

unitless rpc_root "the pool slot of the decoded block (the root node of its decoded tree), not a trie root";
unitless m_block_by.by_hash "a 0/1 flag: select the block by hash rather than by number, not a hash";
unitless m_count_by.by_hash "a 0/1 flag: select the block by hash rather than by number, not a hash";
unitless m_uncles_by.by_hash "a 0/1 flag: select the block by hash rather than by number, not a hash";
unitless m_tx_by_idx.by_hash "a 0/1 flag: select the block by hash rather than by number, not a hash";
