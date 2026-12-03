// The Chain DO core's JSON-RPC (prefix tfr_): tempolang's own node RPC
// (node/rpc*.tl, the x86 follower's: eth_blockNumber, eth_getBlockByNumber,
// eth_getBalance, eth_call and the rest) answering the host's RPC event in
// the step it arrives, over the core's verified blocks and its state.
// scripts/cf-tlc.sh links it in place of src-tl/cf/norpc.tl when CF_NODE_RPC=1.
//
// - Blocks. Every block the follower imports goes into the RPC's block
//   store (node/rpc.tl rpc_after_block: its raw block, transactions,
//   receipts, logs and certificate, one record in a ring of TFR_RING bytes
//   in wasm memory), so the RPC serves only blocks this node executed and
//   checked. Each record is also written to the Durable Object's SQLite
//   (table TFR_T) in the step that imported it (tfr_flush, before the step's
//   pg_sync), the last TFR_KEEP blocks kept, and read back into the ring
//   when an instance boots (tfr_boot), so a restart serves the same blocks.
//   Records keep their log lists raw (rpc_logz's dictionary lives only in
//   memory, so no encoded record would survive a reboot).
// - State. eth_call, eth_getCode, eth_getStorageAt and the rest read the
//   head's state through node/iface.tl, the backend's bk_state_* (the cf
//   store over SQLite in a full-state core).
// - The planner calls tfr_rpc for a request it does not answer itself, and
//   tfr_flush before its pg_sync; follow.tl calls tfr_after_line after each
//   line through the follower, step.tl tfr_boot once the follower started.
//
//   pg table TFR_T   key "h"                       value le64 lowest, le64 highest stored block
//                   key number (8 B, big-endian)  value le64 record bytes, le64 parts
//                   key number, part (1 B)        value the record's bytes [part * TFR_PART, ...)

@kinds("record bytes, keys and part indexes compared as the numbers they are");

const TFR_T = 7;                        // the pg table (the store uses 1..5, nodes.tl 6)
const TFR_KEEP = 4096;                  // blocks kept in SQLite and restored at boot
const TFR_RING = 2097152;               // the RPC ring's bytes (rs_cap; node/rpc.tl's RS_MAX in wasm-tf)
const TFR_BOOTN = 1024;                // the newest stored blocks read back at boot (what the ring holds)
const TFR_PART = 1048576;               // TF_VAL_CAP: one row of a record
const TFR_PMAX = 64;                    // parts a record at most (64 MiB)
const TFR_QMAX = 256;                   // blocks imported between two flushes
const TFR_ERRN = 87;

var tfr_q: [u64; 256];                  // TFR_QMAX: block numbers to write
@capacity(TFR_QMAX, drop) var tfr_qn: u64;
var tfr_lost: u64;                      // blocks not written (queue full, record evicted or too big)
var tfr_seen: u64;                      // rpc_n_blocks at the last line
var tfr_lo: u64;                        // the lowest and highest block stored, tfr_lo > tfr_hi: none
var tfr_hi: u64;
var tfr_on: u64;                        // 1 once tfr_boot ran
var tfr_n_restored: u64;
var tfr_n_written: u64;
var tfr_k: [u8; 16];
var tfr_v: [u8; 16];
var tfr_err: [u8; 87] = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"response too large\"}}";

// The key of block num (part p, or the record's own row when p is TF_NONE)
// in tfr_k; its length.
@total fn tfr_key(num: u64, p: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        tfr_k[i] = (num >> ((7 - i) * 8)) & 255;
        i = i + 1;
    }
    if p == TF_NONE {
        return 8;
    }
    tfr_k[8] = p & 255;
    return 9;
}

@total fn tfr_meta_put() -> u64 {
    tfr_k[0] = 'h';
    tf_put_le64(bufaddr(tfr_v), tfr_lo);
    tf_put_le64(bufaddr(tfr_v) + 8, tfr_hi);
    return pg_put(TFR_T, bufaddr(tfr_k), 1, bufaddr(tfr_v), 16);
}

// Block num's rows deleted (its parts as its own row names them).
@total fn tfr_del(num: u64) -> u64 {
    let kl = tfr_key(num, TF_NONE);
    let n = pg_get(TFR_T, bufaddr(tfr_k), kl, bufaddr(tfr_v), 16);
    if n != 16 {
        return 0;
    }
    let parts = tf_le64(bufaddr(tfr_v) + 8);
    let p = 0;
    while p < parts && p < TFR_PMAX fuel TFR_PMAX {
        let pk = tfr_key(num, p);
        pg_del(TFR_T, bufaddr(tfr_k), pk);
        p = p + 1;
    }
    let k2 = tfr_key(num, TF_NONE);
    return pg_del(TFR_T, bufaddr(tfr_k), k2);
}

// After every line through the follower: a block it stored is queued for
// the next tfr_flush.
@total fn tfr_after_line() -> u64 {
    if tfr_on == 0 || rpc_n_blocks == tfr_seen {
        return 0;
    }
    tfr_seen = rpc_n_blocks;
    let n = tfr_qn;
    if n >= TFR_QMAX {
        tfr_lost = wadd(tfr_lost, 1);
        return 0;
    }
    tfr_q[n] = rs_head;
    tfr_qn = n + 1;
    return 0;
}

// One queued block's record written (a block at or below the highest
// stored, a reorg, first drops the stored ones from it up), the oldest
// past TFR_KEEP deleted.
@trusted("the RPC ring's record at rs_off/rs_len of its slot, inside rs_cap (checked above), read in parts of at most TFR_PART bytes") fn tfr_write(num: u64) -> u64 {
    let s = rs_slot(num);
    if s >= RS_SLOTS || rs_mem == 0 {
        tfr_lost = wadd(tfr_lost, 1);
        return 0;
    }
    let o = rs_off[s];
    let total = rs_len[s];
    let parts = wadd(total, TFR_PART - 1) / TFR_PART;
    if parts > TFR_PMAX || total > rs_cap || o > wsub(rs_cap, total) {
        tfr_lost = wadd(tfr_lost, 1);
        return 0;
    }
    if tfr_lo <= tfr_hi && num <= tfr_hi {
        let m = tfr_hi;
        let c = 0;
        while m >= num && c < TFR_KEEP fuel TFR_KEEP {
            tfr_del(m);
            if m == 0 {
                break;
            }
            m = m - 1;
            c = c + 1;
        }
        if num <= tfr_lo {
            tfr_lo = 1;
            tfr_hi = 0;
        } else {
            tfr_hi = num - 1;
        }
    }
    let rec = mem_sl(rs_mem, RS_MAX, o, total);
    let p = 0;
    while p < parts && p < TFR_PMAX fuel TFR_PMAX {
        let a = p * TFR_PART;
        let b = total - a;
        if b > TFR_PART {
            b = TFR_PART;
        }
        let pk = tfr_key(num, p);
        pg_put(TFR_T, bufaddr(tfr_k), pk, mem_sl(rec, total, a, b), b);
        p = p + 1;
    }
    tf_put_le64(bufaddr(tfr_v), total);
    tf_put_le64(bufaddr(tfr_v) + 8, parts);
    let kl = tfr_key(num, TF_NONE);
    pg_put(TFR_T, bufaddr(tfr_k), kl, bufaddr(tfr_v), 16);
    if tfr_lo > tfr_hi {
        tfr_lo = num;
    }
    tfr_hi = num;
    let d = 0;
    while wsub(tfr_hi, tfr_lo) >= TFR_KEEP && d < TFR_QMAX fuel TFR_QMAX {
        tfr_del(tfr_lo);
        tfr_lo = wadd(tfr_lo, 1);
        d = d + 1;
    }
    tfr_n_written = wadd(tfr_n_written, 1);
    return tfr_meta_put();
}

// The queued blocks written, in the step that imported them: the planner
// calls it before the step's pg_sync.
fn tfr_flush() -> u64 {
    let n = tfr_qn;
    let i = 0;
    while i < n && i < TFR_QMAX fuel TFR_QMAX {
        tfr_write(tfr_q[i]);
        i = i + 1;
    }
    tfr_qn = 0;
    return 0;
}

// Block num's record read back from its rows into the ring, stored as
// rpc_after_block stores a block (rs_link).
@trusted("the ring bytes rs_alloc gave (o + total <= rs_cap, checked above) filled in parts of at most TFR_PART bytes") fn tfr_load(num: u64) -> u64 {
    let kl = tfr_key(num, TF_NONE);
    if pg_get(TFR_T, bufaddr(tfr_k), kl, bufaddr(tfr_v), 16) != 16 {
        return 0;
    }
    let total = tf_le64(bufaddr(tfr_v));
    let parts = tf_le64(bufaddr(tfr_v) + 8);
    if total < RS_HDR || parts > TFR_PMAX || parts != wadd(total, TFR_PART - 1) / TFR_PART {
        return 0;
    }
    let o = rs_alloc(total);
    if o == RS_NONE || rs_mem == 0 || o > wsub(rs_cap, total) {
        return 0;
    }
    rs_drop_from(num);
    let rec = mem_sl(rs_mem, RS_MAX, o, total);
    let p = 0;
    while p < parts && p < TFR_PMAX fuel TFR_PMAX {
        let a = p * TFR_PART;
        let b = total - a;
        if b > TFR_PART {
            b = TFR_PART;
        }
        let pk = tfr_key(num, p);
        if pg_get(TFR_T, bufaddr(tfr_k), pk, mem_sl(rec, total, a, b), b) != b {
            return 0;
        }
        p = p + 1;
    }
    if load64(rec) != num {
        return 0;
    }
    rs_link(rec, o, total, 0);
    tfr_n_restored = wadd(tfr_n_restored, 1);
    return 1;
}

// Once the follower started (step.tl tfs_init): the RPC on, its ring
// TFR_RING bytes, its records raw, the newest TFR_BOOTN stored blocks read
// back and the head's env set from the newest of them.
fn tfr_boot() -> u64 {
    if rpc_on == RpcOn.Off {
        rs_cap = TFR_RING;
    }
    lz_noenc = LzEnc.Filer;    // before rpc_init: no encoder staging mapped
    rpc_init();
    tfr_lo = 1;
    tfr_hi = 0;
    tfr_qn = 0;
    tfr_k[0] = 'h';
    if pg_get(TFR_T, bufaddr(tfr_k), 1, bufaddr(tfr_v), 16) == 16 {
        tfr_lo = tf_le64(bufaddr(tfr_v));
        tfr_hi = tf_le64(bufaddr(tfr_v) + 8);
    }
    if tfr_lo <= tfr_hi {
        let m = tfr_lo;
        if wsub(tfr_hi, tfr_lo) >= TFR_BOOTN {
            m = wadd(wsub(tfr_hi, TFR_BOOTN), 1);
        }
        let c = 0;
        while m <= tfr_hi && c < TFR_KEEP fuel TFR_KEEP {
            tfr_load(m);
            m = wadd(m, 1);
            c = c + 1;
        }
    }
    // the head's env from the newest block read back (as node/rpc.tl
    // rh_goto positions an older one), so eth_call and the state methods
    // answer at it before the follower imports its next block
    if rs_have == RsHave.Stored {
        if fol_inited == 0 {
            imp_init(imp_sched_builtin(fol_chain));  // the core reads no V lines: mainnet's built-in schedule
            fol_inited = 1;
        }
        let hs = rs_slot(rs_head);
        let save = pn;
        if hs < RS_SLOTS && rpc_open(hs) != 0 {
            imp_block_env(fld(rpc_root, 0));
        }
        pn = save;
    }
    tfr_seen = rpc_n_blocks;
    tfr_on = 1;
    return 0;
}

// The RPC event's body (tf_inb[0..len), one request or a batch) answered
// by node/rpc.tl in one REPLY; 1 replied.
@trusted("node/rpc.tl's response buffer: rj_n of its RJ_CAP bytes, checked against RJ_CAP and the action buffer") fn tfr_rpc(len: u64) -> u64 {
    if len > TF_IN_CAP {
        return 0;
    }
    if tfr_on == 0 {
        tfr_boot();
    }
    rpc_handle(mem_sl(bufaddr(tf_inb), TF_IN_CAP, 0, len), len);
    let n = rj_n;
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 0;
    }
    if n > RJ_CAP || wadd(n, TF_HDR) > TF_OUT_BUF {
        tf_rec_mem(bufaddr(tfr_err), TFR_ERRN);
    } else {
        tf_rec_mem(mem_sl(rj_mem(), RJ_CAP, 0, n), n);
    }
    tf_rec_close();
    return 1;
}
